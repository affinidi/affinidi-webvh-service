//! Interactive setup wizard for generating a daemon config.toml.
//!
//! The daemon embeds control + server + witness + (optional) watcher in
//! a single process sharing one DID. Setup is therefore essentially
//! control's online wizard adapted for `DaemonConfig`, plus the
//! server-style local DID import since the daemon also hosts its own
//! root DID.

use std::path::PathBuf;

use std::sync::Arc;

use affinidi_tdk::secrets_resolver::secrets::Secret;
use dialoguer::{Confirm, Input, MultiSelect, Select};
use did_hosting_common::did::{DidDocumentOptions, build_did_document, create_log_entry};
use did_hosting_common::server::config::{
    AuthConfig, FeaturesConfig, IdentityConfig, IdentityMode, LogConfig, LogFormat, ServerConfig,
    StoreConfig, TransportSelection, VtaConfig,
};
use did_hosting_common::server::operator_messages::{
    SETUP_WINDOW_NOTE, WebvhDaemonMessages, existing_context_grant, offline_admin_steps,
};
use did_hosting_common::server::secret_store::{ServerSecrets, create_secret_store};
use did_hosting_common::server::setup_prompts;
use did_hosting_common::server::setup_recipe::split_origin_and_did_path;
use did_hosting_common::server::store::Store;
use did_hosting_common::server::store::{KS_ACL, KS_DIDS};
use did_hosting_common::server::vta_setup;
use serde::{Deserialize, Serialize};
use vta_sdk::client::VtaClient;
use vta_sdk::provision_client::{EphemeralSetupKey, OperatorMessages, ResolvedVta, resolve_vta};

use crate::config::{DaemonConfig, EnableConfig};

/// Phase 1 of the headless setup flow: mint an ephemeral did:key,
/// persist it (chmod 0600 on Unix) under `out_path`, and print the
/// `pnm contexts create` command the operator must run before phase 2.
pub async fn run_setup_phase1(
    out_path: &std::path::Path,
    context_id: &str,
) -> Result<(), Box<dyn std::error::Error>> {
    use std::io::stderr;
    let messages = WebvhDaemonMessages;
    let finalise = format!(
        "did-hosting-daemon setup --setup-key-file {}",
        out_path.display()
    );
    let mut writer = stderr();
    vta_sdk::provision_client::driver::run_phase1_init(
        &mut writer,
        out_path,
        context_id,
        &messages,
        Some(&finalise),
    )
    .await?;
    Ok(())
}

pub async fn run_wizard(
    config_path: Option<PathBuf>,
    preloaded_setup_key_file: Option<PathBuf>,
    force_reprovision: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    eprintln!();
    eprintln!("  DID Hosting Daemon — Setup Wizard");
    eprintln!("  ============================");
    eprintln!();
    eprintln!("  The daemon runs control + server + witness + (optional) watcher");
    eprintln!("  in a single process, sharing one DID identity and one listen");
    eprintln!("  port. Setup provisions the DID via VTA and writes a unified");
    eprintln!("  config.toml.");
    eprintln!();

    // Headless phase 2 (--setup-key-file) skips the mode prompt — the
    // operator already picked online when they ran phase 1.
    if preloaded_setup_key_file.is_none() {
        match prompt_vta_mode()? {
            VtaMode::Online => {}
            VtaMode::OfflineStart => {
                let (request, state) = prompt_offline_prepare_paths()?;
                return run_setup_offline_prepare(config_path, request, state, force_reprovision)
                    .await;
            }
            VtaMode::OfflineComplete => {
                let (bundle, digest, state) = prompt_offline_complete_inputs()?;
                return run_setup_offline_complete(bundle, digest, state).await;
            }
            VtaMode::SelfManaged => {
                return run_self_managed_setup(config_path, force_reprovision).await;
            }
        }
    }

    let default_path = config_path
        .as_ref()
        .map(|p| p.display().to_string())
        .unwrap_or_else(|| "config.toml".to_string());

    let output_path: String = Input::new()
        .with_prompt("Configuration file path")
        .default(default_path)
        .interact_text()?;
    let output_path = PathBuf::from(&output_path);

    if output_path.exists() {
        let overwrite = Confirm::new()
            .with_prompt(format!(
                "{} already exists. Overwrite?",
                output_path.display()
            ))
            .default(false)
            .interact()?;
        if !overwrite {
            eprintln!("Setup cancelled.");
            return Ok(());
        }
    }

    // Enabled services
    let (enable, mut features) = prompt_enable_and_features()?;

    // VTA DID + context, then discover-first provision via ephemeral
    // did:key. The online flow now owns the Public URL + DID-path
    // prompts so it can offer the operator a webvh-publication choice
    // (serverless self-host vs a registered hosting server) before the
    // URL var is built. Headless phase 2 supplies a pre-loaded setup
    // key, in which case the "Has the context been created?" confirm is
    // skipped.
    let messages: Arc<dyn OperatorMessages> = Arc::new(WebvhDaemonMessages);
    let preloaded_setup_key = match preloaded_setup_key_file.as_deref() {
        Some(path) => Some(EphemeralSetupKey::load_from(path)?),
        None => None,
    };
    // Everything is asked before the VTA mints: what it mints is in memory only
    // until the config and the secrets are written, with nothing in between.

    // Host / port / log / data
    let host = setup_prompts::prompt_listen_host("0.0.0.0")?;
    let port = setup_prompts::prompt_listen_port(8534)?;

    let log_levels = ["info", "debug", "warn", "error", "trace"];
    let log_level_idx = Select::new()
        .with_prompt("Log level")
        .items(log_levels)
        .default(0)
        .interact()?;
    let log_level = log_levels[log_level_idx].to_string();
    let log_format = setup_prompts::prompt_log_format()?;

    let data_dir: String = Input::new()
        .with_prompt("Data directory root")
        .default("data/daemon".to_string())
        .interact_text()?;
    let store_path = PathBuf::from(&data_dir).join("store");
    let witness_store_path = PathBuf::from(&data_dir).join("witness");

    // Secrets backend
    let secrets_config = did_hosting_common::server::secret_store::wizard::prompt_secrets_backend(
        "did-hosting-daemon-secrets",
        "webvh",
    )
    .await?;
    did_hosting_common::server::setup_recipe::check_before_provisioning(
        &secrets_config,
        &output_path,
        force_reprovision,
    )
    .await?;

    // Admin ACL (optional, captured as AdminChoice for reuse by offline flow)
    let admin = prompt_admin_choice()?;

    // The mediator selection happens inside `run_online_provision` so
    // it can drive the VTA template choice (did-hosting-control with mediator,
    // did-hosting-daemon without). DIDComm is enabled iff a mediator was set.
    let result = run_online_provision(messages, preloaded_setup_key).await?;
    let OnlineProvisionResult {
        outcome,
        mediator_did,
        transport,
        public_url,
        did_path,
        self_host,
    } = result;
    // Transport was selected inside `run_online_provision` (before the
    // round-trip, since it picks the DID template), gated on mediator
    // presence there. Its flags drive the listener protocols; with no
    // mediator both are false (HTTP-only).
    let (didcomm, tsp) = if mediator_did.is_some() {
        transport.as_flags()
    } else {
        (false, false)
    };
    (features.didcomm, features.tsp) = FeaturesConfig::transport_choice(didcomm, tsp);

    // JWT signing key
    let jwt_signing_key = vta_setup::generate_ed25519_multibase();
    eprintln!("  Generated JWT signing key.");

    // Build + write config
    let config = DaemonConfig {
        server: ServerConfig {
            host: host.clone(),
            port,
            trusted_proxies: Vec::new(),
            client_ipv6_prefix: did_hosting_common::server::config::default_client_ipv6_prefix(),
            trusted_proxy_cidrs: Vec::new(),
            resolve_cache: Default::default(),
            resolve_rate_limit: Default::default(),
        },
        log: LogConfig {
            level: log_level,
            format: log_format,
        },
        auth: AuthConfig::default(),
        secrets: secrets_config,
        server_did: Some(outcome.integration_did.clone()),
        mediator_did: did_hosting_common::server::vta_setup::configured_mediator(
            &outcome.integration_did,
            mediator_did.as_deref(),
        ),
        public_url: Some(public_url.clone()),
        did_hosting_url: Some(public_url.clone()),
        store: StoreConfig {
            data_dir: store_path,
            ..StoreConfig::default()
        },
        witness_store: StoreConfig {
            data_dir: witness_store_path,
            ..StoreConfig::default()
        },
        fjall: Default::default(),
        limits: did_hosting_server::config::LimitsConfig::default(),
        vta: VtaConfig {
            url: outcome.vta_url.clone(),
            did: Some(outcome.vta_did.clone()),
            // Written once the VTA confirms it.
            context_id: None,
        },
        registry: did_hosting_control::config::RegistryConfig::default(),
        replay: Default::default(),
        geoip: Default::default(),
        stats_flush: Default::default(),
        stats: Default::default(),
        features,
        identity: IdentityConfig::default(),
        enable,
        config_path: output_path.clone(),

        hosting: did_hosting_common::server::config::HostingConfig::default(),
    };

    // Persist via shared helper (same as offline flow path). Only
    // self-host (serverless) imports the daemon's own did.jsonl into
    // the local store: in server-managed mode the canonical host is
    // the remote hosting server, so the daemon does NOT self-host its
    // own DID (passing `None` skips the import — `did_path` is then
    // recorded for reference only).
    let log_entry = if self_host {
        outcome.did_log_entry.as_deref()
    } else {
        None
    };
    finalize_daemon_setup(
        &config,
        &output_path,
        ServerSecrets {
            signing_key: outcome.integration_signing_key_mb,
            key_agreement_key: outcome.integration_ka_key_mb,
            jwt_signing_key,
            vta_credential: Some(outcome.vta_credential_b64),
            retired: Vec::new(),
            operating_keys: outcome.integration_operating_keys.into(),
        },
        log_entry,
        &did_path,
        admin,
        Some(outcome.context),
    )
    .await?;

    eprintln!();
    eprintln!("  Setup complete!");
    eprintln!();
    eprintln!("  Daemon DID: {}", outcome.integration_did);
    eprintln!("  Admin DID:  {}", outcome.admin_did);
    eprintln!();
    eprintln!("  Start the daemon:");
    eprintln!("    did-hosting-daemon --config {}", output_path.display());
    eprintln!();

    Ok(())
}

/// Top-level identity-source choice for the `setup` wizard.
///
/// The first three variants drive a VTA-provisioned identity. `SelfManaged`
/// skips the VTA entirely — the daemon generates its own keys and self-hosts
/// its `did:webvh` identifier. Daemon-only in v1; see
/// `docs/self-managed-mode-spec.md`.
enum VtaMode {
    /// VTA reachable from this host — provision online via the SDK.
    Online,
    /// VTA is air-gapped — write a sealed bootstrap request to ferry
    /// to the VTA admin (phase 1 of 2).
    OfflineStart,
    /// Operator already has a sealed response back from the VTA admin
    /// — open it and finish setup (phase 2 of 2).
    OfflineComplete,
    /// No parent VTA — the daemon generates its own keys and DID.
    SelfManaged,
}

/// Top-level mode prompt — drives the dispatch in `run_wizard`.
fn prompt_vta_mode() -> Result<VtaMode, Box<dyn std::error::Error>> {
    let items = [
        "Online — VTA reachable from this host",
        "Offline — start a new sealed-bundle bootstrap (phase 1)",
        "Offline — complete a pending sealed-bundle bootstrap (phase 2)",
        "Self-managed (no VTA — daemon manages its own DID)",
    ];
    let idx = Select::new()
        .with_prompt("How will the daemon obtain its identity?")
        .items(items)
        .default(0)
        .interact()?;
    Ok(match idx {
        0 => VtaMode::Online,
        1 => VtaMode::OfflineStart,
        2 => VtaMode::OfflineComplete,
        _ => VtaMode::SelfManaged,
    })
}

/// Prompt for the two output paths the offline-prepare phase writes.
/// The ephemeral seed is no longer a file — it lives in the configured
/// secrets backend (keyring / AWS / GCP / plaintext-in-config).
fn prompt_offline_prepare_paths() -> Result<(PathBuf, PathBuf), Box<dyn std::error::Error>> {
    let request: String = Input::new()
        .with_prompt("Bootstrap request file path")
        .default("bootstrap-request.json".into())
        .interact_text()?;
    let state: String = Input::new()
        .with_prompt("Pending state file path")
        .default("setup-offline-state.toml".into())
        .interact_text()?;
    Ok((PathBuf::from(request), PathBuf::from(state)))
}

/// Prompt for the inputs the offline-complete phase consumes.
fn prompt_offline_complete_inputs() -> Result<(PathBuf, String, PathBuf), Box<dyn std::error::Error>>
{
    let bundle: String = Input::new()
        .with_prompt("ASCII-armored sealed bundle path")
        .interact_text()?;
    let digest: String = Input::new()
        .with_prompt("Expected SHA-256 digest (lowercase hex)")
        .interact_text()?;
    let state: String = Input::new()
        .with_prompt("Pending state file path (from phase 1)")
        .default("setup-offline-state.toml".into())
        .interact_text()?;
    Ok((PathBuf::from(bundle), digest, PathBuf::from(state)))
}

/// Where the daemon's own `did:webvh` is published, gathered from the
/// operator's discover-first choice. `server_id == None` is serverless
/// (the daemon self-hosts its own `did.jsonl`); a `Some` value names a
/// registered hosting server the DID is published on instead.
#[derive(Default)]
struct WebvhTarget {
    /// Registered hosting-server id (the `WEBVH_SERVER` var). `None` →
    /// serverless: the daemon self-hosts its own `did.jsonl`.
    server_id: Option<String>,
    /// Tenant domain on a multi-domain hosting server (the `WEBVH_DOMAIN`
    /// var). `None` → the server resolves its default.
    domain: Option<String>,
    /// Path label of `did:webvh:<scid>:<host>:<path>` under the selected
    /// hosting server (the `WEBVH_PATH` var). `None` → the server assigns
    /// one. Only meaningful in server-managed mode.
    path: Option<String>,
}

/// Everything the online flow gathered + provisioned, handed back to
/// `run_wizard` so it can build `DaemonConfig` and finalise.
struct OnlineProvisionResult {
    /// Flattened VTA round-trip result (minted DID, key material, etc.).
    outcome: vta_setup::OnlineProvisionOutcome,
    /// Mediator DID the operator chose, if any. Drives `features.didcomm`
    /// and selected the `did-hosting-control` vs `did-hosting-daemon` ask.
    mediator_did: Option<String>,
    /// Transport selection collected before the round-trip (it selected the
    /// DID template). Drives `features.didcomm` / `features.tsp`. `Both`
    /// when no mediator (HTTP-only — the flags are then both false anyway).
    transport: TransportSelection,
    /// The daemon's own reachable origin (`config.public_url` /
    /// `did_hosting_url`, WebAuthn RP). Independent of the DID's canonical
    /// host in server-managed mode.
    public_url: String,
    /// Serverless: the local sub-path the daemon self-hosts its DID under
    /// (folded into the `URL` var). Server-managed: the remote `WEBVH_PATH`
    /// label, recorded for reference only (no local import).
    did_path: String,
    /// `true` → serverless: the daemon self-hosts its own `did.jsonl`, so
    /// `run_wizard` imports the returned log locally. `false` →
    /// server-managed: the canonical host is the remote server; do NOT
    /// self-import.
    self_host: bool,
}

/// Run the discover-first online VTA provision-integration round-trip:
///
/// 1. Prompt for VTA DID + context.
/// 2. Mint (or load) an ephemeral did:key, print the operator's
///    `pnm contexts create` / `pnm acl create` command, and wait for them
///    to confirm the ACL is in place.
/// 3. Resolve the VTA (mediator + REST URL) up front.
/// 4. Mediator selection: use the VTA's discovered mediator, enter a
///    different one, or none. The choice drives the VTA template: with a
///    mediator we mint via `did-hosting-control` (DIDComm service); without
///    one via `did-hosting-daemon` (HTTP-only).
/// 5. Prompt the daemon's own **Public URL** (config / WebAuthn RP).
/// 6. Let the operator choose where the daemon's *own* DID is published:
///    - **Serverless** — the daemon self-hosts its `did.jsonl` at
///      `<public_url>/<did_path>/…`; `URL` var = `hosting_url_for(...)`.
///    - **Server-managed** — published on a registered hosting server
///      (redundancy / delegated hosting); `URL` var = the daemon's own
///      origin, and `WEBVH_SERVER`/`WEBVH_DOMAIN`/`WEBVH_PATH` are injected.
/// 7. Build the ask, inject any `WEBVH_*` vars, and drive
///    [`vta_setup::online_provision_flight`] (which honours the explicit
///    serverless/server choice rather than auto-picking a server).
async fn run_online_provision(
    messages: Arc<dyn OperatorMessages>,
    preloaded_setup_key: Option<EphemeralSetupKey>,
) -> Result<OnlineProvisionResult, Box<dyn std::error::Error>> {
    eprintln!();
    eprintln!("  Authenticating to the VTA.");
    eprintln!();
    let vta_did = setup_prompts::prompt_did("VTA DID (e.g. did:webvh:vta.example.com)", false)?;
    let context_id: String = Input::new()
        .with_prompt("Context ID")
        .default("did-hosting".to_string())
        .interact_text()?;

    let setup_key = match preloaded_setup_key {
        Some(key) => {
            eprintln!();
            eprintln!("  Using pre-loaded setup DID: {}", key.did);
            key
        }
        None => {
            let key = EphemeralSetupKey::generate()?;
            eprintln!();
            eprintln!("  Ephemeral setup DID: {}", key.did);
            eprintln!();
            eprintln!("  Run this on a workstation with PNM authenticated to the VTA");
            eprintln!("  to create the context and grant the setup DID admin access:");
            eprintln!();
            eprintln!(
                "    {}",
                messages.pnm_admin_command_hint(&context_id, &key.did)
            );
            eprintln!();
            eprintln!("  If the context already exists, `contexts create` fails with a");
            eprintln!("  409 Conflict — grant the setup DID admin access on it instead:");
            eprintln!();
            eprintln!("    {}", existing_context_grant(&context_id, &key.did));
            eprintln!();
            eprintln!("{SETUP_WINDOW_NOTE}");
            eprintln!();

            let proceed = Confirm::new()
                .with_prompt("Has the context been created?")
                .default(true)
                .interact()?;
            if !proceed {
                return Err("setup cancelled before VTA round-trip".into());
            }
            key
        }
    };

    // Resolve the VTA's transports up front. The mediator picker sources
    // its discovered mediator here, and the hosting-server picker connects
    // with the resolved transport. A resolution failure is non-fatal: we
    // fall back to a `None` resolved (mediator prompt degrades to manual
    // entry; the server picker degrades to serverless).
    let resolved: Option<ResolvedVta> = match resolve_vta(&vta_did).await {
        Ok(r) => Some(r),
        Err(e) => {
            eprintln!();
            eprintln!("  Could not resolve the VTA DID ({e}).");
            None
        }
    };

    eprintln!();
    // When the VTA advertises a mediator there are three genuine choices
    // (use it / enter a different one / none), so a Select earns its keep.
    // When it doesn't, a single "leave empty to skip" prompt suffices —
    // no point asking *whether* before asking *which*.
    let vta_mediator = resolved.as_ref().and_then(|r| r.mediator_did.clone());
    let mediator_did = match vta_mediator {
        Some(vm) => {
            let options = [
                format!("Use VTA's mediator ({vm})"),
                "Enter a different mediator DID".to_string(),
                "No mediator".to_string(),
            ];
            let idx = Select::new()
                .with_prompt("DIDComm mediator")
                .items(&options)
                .default(0)
                .interact()?;
            match idx {
                0 => Some(vm),
                1 => prompt_mediator_did()?,
                _ => None,
            }
        }
        None => prompt_mediator_did()?,
    };

    // Transport selection must be known before the VTA round-trip: it
    // selects the DID template (TSP-only advertises only `TSPTransport`).
    // Only meaningful with a mediator (both ride its socket); HTTP-only
    // nodes default to Both, which the builder ignores when no mediator.
    let transport = if mediator_did.is_some() {
        setup_prompts::prompt_transport_selection()?
    } else {
        TransportSelection::Both
    };

    // The daemon's OWN reachable URL — `config.public_url` / WebAuthn RP /
    // domain seed. This is independent of the DID's canonical host: in
    // serverless that host *is* this origin; in server-managed it's the
    // chosen hosting server's domain.
    eprintln!();
    eprintln!("  The public URL is where the daemon is reachable (API, UI,");
    eprintln!("  WebAuthn RP). When self-hosting, the embedded server also");
    eprintln!("  serves the daemon's DID document at <public-url>/<did-path>/did.jsonl.");
    eprintln!();
    let entered_url =
        setup_prompts::prompt_url("Public URL (e.g. https://webvh.example.com)", false)?;
    let (public_url, default_did_path) = split_origin_and_did_path(&entered_url);

    // Discover-first webvh publication choice: serverless (self-host) vs a
    // registered hosting server. Determines the `URL` var, whether we
    // self-import the log, and which `WEBVH_*` vars ride in the ask.
    let webvh = select_webvh_target(resolved.as_ref(), &setup_key).await?;
    let self_host = webvh.server_id.is_none();
    // Serverless: the DID-path is a local sub-path the shared builder folds
    // into the URL so the minted DID, the local import, and resolution all
    // agree. Server-managed: the canonical host is the remote server, so
    // `did_path` is kept for record only (no local import) and pins the
    // remote `WEBVH_PATH`.
    let did_path = match webvh.server_id {
        None => prompt_did_path(&default_did_path)?,
        Some(_) => webvh.path.clone().unwrap_or_else(|| ".well-known".into()),
    };

    // One ask packages the daemon's own DID. Serverless folds `did_path`
    // into the URL; server-managed keeps the daemon's origin as the document
    // URL and rides the publication on WEBVH_SERVER/DOMAIN/PATH. With a
    // mediator the DID also carries a DIDCommMessaging service.
    let remote = webvh
        .server_id
        .as_deref()
        .map(|server_id| vta_setup::WebvhRemoteTarget {
            server_id,
            domain: webvh.domain.as_deref(),
            path: webvh.path.as_deref(),
        });
    let shape = vta_setup::WebvhDidShape::Hosted {
        origin: &public_url,
        did_path: &did_path,
        mediator_did: mediator_did.as_deref(),
        transport,
        remote,
    };
    let mut ask = vta_setup::build_webvh_provision_ask(
        &context_id,
        &shape,
        Some(&format!("did-hosting-daemon setup — {context_id}")),
    );
    if self_host {
        ask = vta_setup::serve_own_log(ask);
    }

    eprintln!();
    eprintln!("  Provisioning daemon DID via VTA...");
    eprintln!();

    let outcome = vta_setup::online_provision_flight(vta_did, setup_key, ask, messages).await?;

    Ok(OnlineProvisionResult {
        outcome,
        mediator_did,
        transport,
        public_url,
        did_path,
        self_host,
    })
}

/// Collect the daemon DID's hosting target — registered hosting server,
/// tenant domain, and path — by enumerating the VTA's live catalogue.
///
/// The freshly-authorized ephemeral key connects to the VTA (REST when
/// advertised, otherwise DIDComm) and lists the registered hosting servers
/// along with their tenant domains so the operator picks from a live list.
/// If the VTA didn't resolve or the connection fails, the picker degrades
/// gracefully to serverless (`None`) with a printed note.
async fn select_webvh_target(
    resolved: Option<&ResolvedVta>,
    setup_key: &EphemeralSetupKey,
) -> Result<WebvhTarget, Box<dyn std::error::Error>> {
    eprintln!();
    eprintln!("  DID publication");
    eprintln!("  Choose where the daemon publishes its own did:webvh document:");
    eprintln!("    - Serverless (self-host) — this daemon serves its own did.jsonl");
    eprintln!("      at <public-url>/<did-path>/did.jsonl (the common default).");
    eprintln!("    - A registered hosting server — the DID is published there");
    eprintln!("      instead (redundancy / delegated hosting). The daemon's");
    eprintln!("      public URL stays its own reachable URL regardless.");
    eprintln!();

    // Connect over whichever transport the VTA advertises so we can offer
    // a live server/domain picker. Any failure here is non-fatal: we fall
    // back to serverless.
    let client = match resolved {
        Some(r) => match connect_setup_client(r, setup_key).await {
            Ok(c) => Some(c),
            Err(e) => {
                eprintln!("  Could not reach the VTA to list hosting servers ({e});");
                eprintln!("  defaulting to serverless (self-host).");
                None
            }
        },
        None => {
            eprintln!("  The VTA DID didn't resolve, so a hosting-server picker isn't");
            eprintln!("  available; defaulting to serverless (self-host).");
            None
        }
    };

    let Some(client) = client else {
        return Ok(WebvhTarget::default());
    };

    let server_id = prompt_webvh_server(&client).await?;
    let (domain, path) = match server_id.as_deref() {
        // A hosting server is selected: the `<path>` is a real label under
        // that server, so offer it (and the tenant-domain picker).
        Some(sid) => {
            let domain = prompt_webvh_domain(&client, sid).await?;
            let path = prompt_webvh_path(sid)?;
            (domain, path)
        }
        // Serverless: the daemon self-hosts at <host>/<did-path>/did.jsonl,
        // and the path is collected separately in `run_online_provision`.
        None => (None, None),
    };

    Ok(WebvhTarget {
        server_id,
        domain,
        path,
    })
}

/// Connect the ephemeral setup key to the VTA and return a client capable
/// of reading the hosting-server catalogue.
///
/// Prefers REST — the lightweight challenge-response flow (`auth_light`)
/// reads the catalogue without spinning up a mediator session. Falls back
/// to a DIDComm session against a DIDComm-only VTA so the picker still
/// works there.
///
/// A **TSP-only** VTA is not supported here and returns an error, which the
/// caller degrades to serverless. Before vta-sdk 0.20 this case could not be
/// distinguished: `resolve_vta` synthesised a REST URL from the VTA DID's own
/// domain when it found no `#vta-rest`, so a TSP-only VTA arrived looking like
/// a REST one and the REST leg below failed at the network call instead. 0.20
/// reports `ResolvedVta.tsp_mediator_did` and stops inventing the URL, so the
/// failure is now honest and immediate. Adding a TSP leg means routing the
/// catalogue reads over `vta_sdk`'s TSP transport — deliberately out of scope
/// for the dependency bump that surfaced this.
async fn connect_setup_client(
    resolved: &ResolvedVta,
    setup_key: &EphemeralSetupKey,
) -> Result<VtaClient, Box<dyn std::error::Error>> {
    if let Some(rest_url) = resolved.rest_url.as_deref() {
        // The REST URL comes from the VTA's DID document: finite timeouts,
        // and no redirect carries the signed challenge response elsewhere.
        let http = did_hosting_common::outbound_client()
            .map_err(|e| format!("could not build an HTTP client: {e}"))?;
        let auth = vta_sdk::auth_light::challenge_response_light(
            &http,
            rest_url,
            &setup_key.did,
            setup_key.private_key_multibase(),
            &resolved.vta_did,
        )
        .await
        .map_err(|e| format!("VTA REST authentication failed: {e}"))?;
        let client = VtaClient::new(rest_url);
        client.set_token_async(auth.access_token).await;
        return Ok(client);
    }

    if let Some(mediator_did) = resolved.mediator_did.as_deref() {
        return VtaClient::connect_didcomm(
            &setup_key.did,
            setup_key.private_key_multibase(),
            &resolved.vta_did,
            mediator_did,
            resolved.rest_url.clone(),
        )
        .await
        .map_err(|e| format!("VTA DIDComm connection failed: {e}").into());
    }

    if resolved.tsp_mediator_did.is_some() {
        return Err(
            "VTA advertises only a TSP transport, which the hosting-server \
                    picker does not speak; register the server manually"
                .into(),
        );
    }

    Err("VTA advertises neither a REST nor a DIDComm transport".into())
}

/// List the VTA's registered hosting servers and let the operator pick one
/// — or choose serverless (self-host at the daemon's own URL). An empty
/// catalogue or a listing error falls back to serverless (`None`).
async fn prompt_webvh_server(
    client: &VtaClient,
) -> Result<Option<String>, Box<dyn std::error::Error>> {
    let servers = match client.list_webvh_servers().await {
        Ok(body) => body.servers,
        Err(e) => {
            eprintln!("  Could not list hosting servers ({e}); defaulting to serverless.");
            return Ok(None);
        }
    };

    if servers.is_empty() {
        eprintln!("  No hosting servers are registered with this VTA — the daemon will");
        eprintln!("  self-host its did.jsonl (serverless).");
        return Ok(None);
    }

    let mut labels: Vec<String> = servers
        .iter()
        .map(|s| match s.label.as_deref() {
            Some(label) if !label.is_empty() => format!("{} — {label}  ({})", s.id, s.did),
            _ => format!("{}  ({})", s.id, s.did),
        })
        .collect();
    labels.push("Serverless — self-host did.jsonl on this daemon".to_string());

    let idx = Select::new()
        .with_prompt("Where should the daemon DID be published?")
        .items(&labels)
        .default(0)
        .interact()?;

    if idx == servers.len() {
        Ok(None)
    } else {
        Ok(Some(servers[idx].id.clone()))
    }
}

/// On a multi-domain hosting server, let the operator pick the tenant
/// domain the DID is allocated under. A 0-or-1-domain server (or a listing
/// error) returns `None` so the server resolves its own default.
async fn prompt_webvh_domain(
    client: &VtaClient,
    server_id: &str,
) -> Result<Option<String>, Box<dyn std::error::Error>> {
    let domains = match client.list_webvh_server_domains(server_id).await {
        Ok(d) => d,
        Err(e) => {
            eprintln!(
                "  Could not list hosting domains on `{server_id}` ({e}); using the \
                 server's default domain."
            );
            return Ok(None);
        }
    };

    // 0 or 1 domain → nothing meaningful to choose; let the server resolve
    // its default.
    if domains.domains.len() < 2 {
        return Ok(None);
    }

    let mut labels: Vec<String> = domains
        .domains
        .iter()
        .map(|d| {
            let default = if d.default_domain { " (default)" } else { "" };
            let disabled = if d.status == "disabled" {
                " [disabled]"
            } else {
                ""
            };
            match d.label.as_deref() {
                Some(l) if !l.is_empty() => format!("{}{default}{disabled} — {l}", d.name),
                _ => format!("{}{default}{disabled}", d.name),
            }
        })
        .collect();
    labels.push("Use the server's default domain".to_string());

    let default_idx = domains
        .domains
        .iter()
        .position(|d| d.default_domain)
        .unwrap_or(domains.domains.len());

    let idx = Select::new()
        .with_prompt(format!("Tenant domain on `{server_id}`"))
        .items(&labels)
        .default(default_idx)
        .interact()?;

    if idx == domains.domains.len() {
        Ok(None)
    } else {
        Ok(Some(domains.domains[idx].name.clone()))
    }
}

/// Prompt for the optional `<path>` label of the daemon DID under the
/// selected hosting server. Blank input → `None` (the server assigns one).
/// Only called in server-managed mode: serverless self-hosting collects
/// its path separately via [`prompt_did_path`].
fn prompt_webvh_path(server_id: &str) -> Result<Option<String>, Box<dyn std::error::Error>> {
    eprintln!();
    eprintln!("  Optional path label under the hosting server `{server_id}`. It becomes");
    eprintln!("  the trailing `<path>` of the daemon DID — e.g. `acme` yields a DID");
    eprintln!("  ending `:acme`. Leave blank to let the server assign one.");
    let raw: String = Input::new()
        .with_prompt("WebVH path (blank → server-assigned)")
        .default(String::new())
        .allow_empty(true)
        .interact_text()?;
    let trimmed = raw.trim();
    Ok(if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.to_string())
    })
}

// ---------------------------------------------------------------------------
// Self-managed setup (no VTA)
//
// The daemon generates its own Ed25519 + X25519 keys, builds a self-hosted
// `did:webvh` document, and persists everything via the same
// `finalize_daemon_setup` helper the VTA flows use. The wizard does not seed
// any admin into the ACL — admin enrolment happens post-start via
// `did-hosting-daemon invite --did <ADMIN_DID> --role admin` + passkey redemption.
// See docs/self-managed-mode-spec.md.
// ---------------------------------------------------------------------------

async fn run_self_managed_setup(
    config_path: Option<PathBuf>,
    force_reprovision: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    eprintln!();
    eprintln!("  Self-managed mode: the daemon generates its own keys and");
    eprintln!("  self-hosts a did:webvh identifier. No parent VTA is involved");
    eprintln!("  in the daemon's own identity. External tenant VTAs may still");
    eprintln!("  provision DIDs into this daemon over DIDComm at runtime.");
    eprintln!();
    eprintln!("  Daemon-only mode. Cannot be migrated to VTA-managed later.");
    eprintln!();

    // 0. Output config path (overwrite confirm).
    let default_path = config_path
        .as_ref()
        .map(|p| p.display().to_string())
        .unwrap_or_else(|| "config.toml".to_string());
    let output_path: String = Input::new()
        .with_prompt("Configuration file path")
        .default(default_path)
        .interact_text()?;
    let output_path = PathBuf::from(&output_path);

    if output_path.exists() {
        let overwrite = Confirm::new()
            .with_prompt(format!(
                "{} already exists. Overwrite?",
                output_path.display()
            ))
            .default(false)
            .interact()?;
        if !overwrite {
            eprintln!("Setup cancelled.");
            return Ok(());
        }
    }

    // 1. Enabled services + features.
    let (enable, mut features) = prompt_enable_and_features()?;

    // 2. Public URL + DID path (drive the did:webvh identifier).
    //    `public_url` is the bare origin; the DID path is prompted
    //    separately. Self-managed builds the DID document locally from
    //    (host, did_path), so the path is used directly — no URL folding.
    eprintln!();
    eprintln!("  The public URL is where the daemon is reachable. The daemon");
    eprintln!("  hosts its own DID document at <public-url>/<did-path>/did.jsonl.");
    eprintln!();
    let entered_url =
        setup_prompts::prompt_url("Public URL (e.g. https://webvh.example.com)", false)?;
    let (public_url, default_did_path) = split_origin_and_did_path(&entered_url);
    warn_if_insecure_public_url(&public_url);
    let did_path = prompt_did_path(&default_did_path)?;

    // 3. Mediator. Optional in name, but skipping it means the daemon's DID
    //    document will not advertise a DIDCommMessaging service — and the
    //    daemon then cannot be registered as a VTA-hosting webvh server
    //    (`vta webvh add-server` rejects DIDs with no DIDComm endpoint).
    //    Warn explicitly on the empty path and require a confirmation so
    //    operators don't end up with a DID that fails downstream VTA
    //    integration silently.
    eprintln!();
    eprintln!("  DIDComm mediator. Required if you want this daemon to:");
    eprintln!("    - receive inbound DIDComm from external VTAs (tenant DID provisioning), or");
    eprintln!("    - be registered as a DID hosting server with a VTA");
    eprintln!("      (`vta webvh add-server` requires a DIDCommMessaging endpoint).");
    eprintln!();
    // A single "leave empty to skip" prompt — no separate yes/no first.
    // An empty answer triggers an explicit warn-and-confirm since a
    // mediator-less DID document can't be registered with a VTA.
    let mediator_did = match prompt_mediator_did()? {
        Some(did) => Some(did),
        None => {
            eprintln!();
            eprintln!("  No mediator configured. Without a mediator, the generated DID");
            eprintln!("  document will not include a DIDCommMessaging service. This");
            eprintln!("  daemon will not be usable as a VTA hosting server, and external");
            eprintln!("  VTAs will not be able to send DIDComm messages to it.");
            eprintln!();
            let proceed = Confirm::new()
                .with_prompt("Continue without a mediator?")
                .default(false)
                .interact()?;
            if !proceed {
                eprintln!();
                eprintln!("  Setup cancelled. Re-run and supply a mediator DID when prompted.");
                return Ok(());
            }
            None
        }
    };

    // 3b. Transport selection. Both TSP and DIDComm ride the mediator
    //     socket, so this only applies when a mediator was configured; it
    //     drives both the listener protocols and which service entries the
    //     locally-built DID document advertises below.
    if mediator_did.is_some() {
        let (didcomm, tsp) = setup_prompts::prompt_transport_selection()?.as_flags();
        (features.didcomm, features.tsp) = FeaturesConfig::transport_choice(didcomm, tsp);
    }

    // 4. Host / port / log / data dir.
    let host = setup_prompts::prompt_listen_host("0.0.0.0")?;
    let port = setup_prompts::prompt_listen_port(8534)?;

    let log_levels = ["info", "debug", "warn", "error", "trace"];
    let log_level_idx = Select::new()
        .with_prompt("Log level")
        .items(log_levels)
        .default(0)
        .interact()?;
    let log_level = log_levels[log_level_idx].to_string();
    let log_format = setup_prompts::prompt_log_format()?;

    let data_dir: String = Input::new()
        .with_prompt("Data directory root")
        .default("data/daemon".to_string())
        .interact_text()?;
    let store_path = PathBuf::from(&data_dir).join("store");
    let witness_store_path = PathBuf::from(&data_dir).join("witness");

    // 5. Secrets backend.
    let secrets_config = did_hosting_common::server::secret_store::wizard::prompt_secrets_backend(
        "did-hosting-daemon-secrets",
        "webvh",
    )
    .await?;
    did_hosting_common::server::setup_recipe::check_before_provisioning(
        &secrets_config,
        &output_path,
        force_reprovision,
    )
    .await?;

    // 6. Generate keys locally.
    let signing = Secret::generate_ed25519(None, None);
    let ka = Secret::generate_x25519(None, None)?;
    let signing_pub_mb = signing.get_public_keymultibase()?;
    let ka_pub_mb = ka.get_public_keymultibase()?;
    let signing_priv_mb = signing.get_private_keymultibase()?;
    let ka_priv_mb = ka.get_private_keymultibase()?;
    let jwt_signing_key = vta_setup::generate_ed25519_multibase();
    eprintln!();
    eprintln!("  Generated Ed25519 signing key, X25519 key-agreement key, and JWT signing key.");

    // 7. Build the daemon's own DID document + signed log entry. It lists its
    // did:scid alias unless DAEMON_HOSTING_SCID_ALSO_KNOWN_AS says otherwise;
    // the written config records the same choice.
    let scid_also_known_as =
        did_hosting_common::server::config::scid_also_known_as_from_env("DAEMON", true)
            .map_err(|e| e.to_string())?;
    let host_encoded = did_hosting_common::did::encode_host(&public_url)
        .map_err(|e| format!("failed to encode host from public URL: {e}"))?;
    let doc = build_did_document(
        &host_encoded,
        &did_path,
        &signing_pub_mb,
        &DidDocumentOptions {
            key_agreement_multibase: Some(&ka_pub_mb),
            // Advertise each transport's service entry per the operator's
            // selection; both point at the same mediator socket.
            mediator_endpoint: if features.didcomm_on() {
                mediator_did.as_deref()
            } else {
                None
            },
            tsp_endpoint: if features.tsp_on() {
                mediator_did.as_deref()
            } else {
                None
            },
            omit_scid_alias: !scid_also_known_as,
        },
    );
    // A hosting daemon serves HTTP whatever else it speaks, so it always
    // advertises it. Without this a daemon set up with no mediator minted a DID
    // with no services, which no VTA could register (Keyring VTI-18).
    let mut doc = doc;
    did_hosting_common::did::add_webvh_hosting_service(&mut doc, &public_url);
    // The daemon's embedded control plane always serves Trust Tasks at
    // `<public_url>/api/trust-tasks` too. A VTA-provisioned DID gets a
    // `TrustTaskHTTPS` entry for free from the vta-sdk template; this
    // self-managed DID is built locally, so it needs the explicit sibling of
    // the VTI-18 fix above (the endpoint is the Trust-Task *base*, not the
    // request URL — see `add_trust_task_https_service`).
    let trust_task_base = format!("{public_url}/api");
    if did_hosting_common::did::is_https_or_loopback(&trust_task_base) {
        did_hosting_common::did::add_trust_task_https_service(&mut doc, &trust_task_base);
        if let Some(reason) =
            did_hosting_common::server::trust_tasks::send::peer_endpoint_refusal(&trust_task_base)
        {
            eprintln!(
                "  Note: other hosting nodes will not send Trust Tasks to {trust_task_base} \
                 ({reason}); they send only to https on a public host. Use a public https \
                 URL, or a mediator (TSP/DIDComm), for node-to-node traffic."
            );
        }
        // The console's login page, for wallet sign-in with a trigger link
        // (contract C4): the embedded control plane serves the UI at the
        // origin root. `https` only — a loopback-http dev daemon still gets
        // TrustTaskHTTPS, but its control plane does not serve wallet sign-in
        // (an `auth/oob` origin is `https://`), so it advertises no portal.
        let portal = format!("{}/login", public_url.trim_end_matches('/'));
        if did_hosting_common::did::is_sign_in_portal_url(&portal) {
            did_hosting_common::did::add_sign_in_portal_service(&mut doc, &portal);
        }
    } else {
        eprintln!(
            "  Public URL is not HTTPS (and not loopback) — skipping the TrustTaskHTTPS \
             service; a VTA must not be told to POST Trust Tasks over plaintext HTTP."
        );
    }
    let (_scid, jsonl) = create_log_entry(&doc, &signing)
        .await
        .map_err(|e| format!("failed to create DID log entry: {e}"))?;

    // 8. Build DaemonConfig with self-managed identity + empty VTA.
    let config = DaemonConfig {
        server: ServerConfig {
            host: host.clone(),
            port,
            trusted_proxies: Vec::new(),
            client_ipv6_prefix: did_hosting_common::server::config::default_client_ipv6_prefix(),
            trusted_proxy_cidrs: Vec::new(),
            resolve_cache: Default::default(),
            resolve_rate_limit: Default::default(),
        },
        log: LogConfig {
            level: log_level,
            format: log_format,
        },
        auth: AuthConfig::default(),
        secrets: secrets_config,
        // server_did is populated by finalize_daemon_setup after import.
        server_did: None,
        mediator_did: did_hosting_common::server::vta_setup::configured_mediator(
            doc["id"].as_str().unwrap_or_default(),
            mediator_did.as_deref(),
        ),
        public_url: Some(public_url.clone()),
        did_hosting_url: Some(public_url.clone()),
        store: StoreConfig {
            data_dir: store_path,
            ..StoreConfig::default()
        },
        witness_store: StoreConfig {
            data_dir: witness_store_path,
            ..StoreConfig::default()
        },
        fjall: Default::default(),
        limits: did_hosting_server::config::LimitsConfig::default(),
        vta: VtaConfig::default(),
        registry: did_hosting_control::config::RegistryConfig::default(),
        replay: Default::default(),
        geoip: Default::default(),
        stats_flush: Default::default(),
        stats: Default::default(),
        features,
        identity: IdentityConfig {
            mode: IdentityMode::SelfManaged,
            ..Default::default()
        },
        hosting: did_hosting_common::server::config::HostingConfig {
            scid_also_known_as,
            ..Default::default()
        },
        enable,
        config_path: output_path.clone(),
    };

    // 9. Persist via the shared finalize helper. AdminChoice::Skip leaves
    //    the ACL empty — admin enrolment is the operator's first action via
    //    `did-hosting-daemon invite` after the daemon is running.
    finalize_daemon_setup(
        &config,
        &output_path,
        ServerSecrets {
            signing_key: signing_priv_mb,
            key_agreement_key: ka_priv_mb,
            jwt_signing_key,
            vta_credential: None,
            retired: Vec::new(),
            operating_keys: Default::default(),
        },
        Some(&jsonl),
        &did_path,
        AdminChoice::Skip,
        None,
    )
    .await?;

    eprintln!();
    eprintln!("  Setup complete!");
    eprintln!();
    eprintln!("  Next steps:");
    eprintln!();
    eprintln!("    1. Start the daemon:");
    eprintln!(
        "         did-hosting-daemon --config {}",
        output_path.display()
    );
    eprintln!();
    eprintln!("    2. Mint your first admin enrolment invite (replace");
    eprintln!("       <ADMIN_DID> with the DID the admin will authenticate as):");
    eprintln!(
        "         did-hosting-daemon invite --did <ADMIN_DID> --role admin \\\n           --config {}",
        output_path.display()
    );
    eprintln!();
    eprintln!("    3. Open the printed enrolment URL in a browser, type the");
    eprintln!("       printed claim code, and bind a passkey to that DID.");
    eprintln!("       Subsequent admin login uses the passkey.");
    eprintln!();

    Ok(())
}

/// Emit a stderr warning when the operator-supplied public URL is plaintext
/// HTTP or points at localhost/loopback. Self-managed mode is permissive —
/// the wizard accepts these for dev workflows — but the warning makes it
/// hard to ship one of these into production by accident.
fn warn_if_insecure_public_url(url: &str) {
    let lower = url.to_ascii_lowercase();
    let is_http = lower.starts_with("http://");
    let is_loopback = lower.contains("://localhost")
        || lower.contains("://127.0.0.1")
        || lower.contains("://[::1]");

    if is_http || is_loopback {
        eprintln!();
        eprintln!("  ┌─ WARNING ──────────────────────────────────────────────");
        if is_http {
            eprintln!("  │ Public URL uses plaintext http://. DIDComm and DID");
            eprintln!("  │ resolution from peers will be unauthenticated in");
            eprintln!("  │ transit — only acceptable for development.");
        }
        if is_loopback {
            eprintln!("  │ Public URL points at localhost / loopback. The DID");
            eprintln!("  │ document will only resolve from this machine.");
        }
        eprintln!("  └────────────────────────────────────────────────────────");
        eprintln!();
    }
}

// ---------------------------------------------------------------------------
// Offline setup (air-gapped VTA)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(tag = "kind", content = "did", rename_all = "snake_case")]
enum AdminChoice {
    Did(String),
    Skip,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
struct PendingDaemonSetupState {
    config_output: PathBuf,
    /// Preparation was told that a service's keys may be replaced.
    #[serde(default)]
    force_reprovision: bool,
    enable: EnableConfig,
    features: FeaturesConfig,
    public_url: String,
    did_path: String,
    mediator_did: Option<String>,
    host: String,
    port: u16,
    log_level: String,
    log_format: LogFormat,
    data_dir: String,
    secrets: did_hosting_common::server::config::SecretsConfig,
    admin: AdminChoice,
}

pub async fn run_setup_offline_prepare(
    config_path: Option<PathBuf>,
    request_out: PathBuf,
    state_out: PathBuf,
    force_reprovision: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    eprintln!();
    eprintln!("  DID Hosting Daemon — Offline Setup (step 1/2)");
    eprintln!("  ========================================");
    eprintln!();

    let default_path = config_path
        .as_ref()
        .map(|p| p.display().to_string())
        .unwrap_or_else(|| "config.toml".to_string());
    let output_path: String = Input::new()
        .with_prompt("Configuration file path")
        .default(default_path)
        .interact_text()?;
    let config_output = PathBuf::from(&output_path);
    if config_output.exists() {
        let overwrite = Confirm::new()
            .with_prompt(format!(
                "{} already exists. Overwrite?",
                config_output.display()
            ))
            .default(false)
            .interact()?;
        if !overwrite {
            eprintln!("Setup cancelled.");
            return Ok(());
        }
    }

    let (enable, mut features) = prompt_enable_and_features()?;

    // `public_url` is the bare origin; the DID path is prompted separately
    // and folded into the hosting URL embedded in the bootstrap request, so
    // the VTA-minted DID and the phase-2 local import agree on the path.
    let entered_url =
        setup_prompts::prompt_url("Public URL (e.g. https://webvh.example.com)", false)?;
    let (public_url, default_did_path) = split_origin_and_did_path(&entered_url);
    let did_path = prompt_did_path(&default_did_path)?;

    eprintln!();
    eprintln!("  VTA context the integration will live in. Embedded in the");
    eprintln!("  bootstrap request as `contextHint` so the VTA admin can run");
    eprintln!("  `vta bootstrap provision-integration` without `--context`.");
    eprintln!();
    let context_id: String = Input::new()
        .with_prompt("VTA context ID")
        .default("did-hosting".to_string())
        .interact_text()?;

    eprintln!();
    eprintln!("  In the offline flow we can't auto-discover the VTA's mediator.");
    eprintln!();
    let mediator_did = prompt_mediator_did()?;
    // Transport selection — only meaningful with a mediator (both TSP and
    // DIDComm ride its socket). Drives both the listener protocols and the
    // DID template selected for the shape below (TSP-only advertises only
    // `TSPTransport`).
    if mediator_did.is_some() {
        let (didcomm, tsp) = setup_prompts::prompt_transport_selection()?.as_flags();
        (features.didcomm, features.tsp) = FeaturesConfig::transport_choice(didcomm, tsp);
    } else {
        features.didcomm = None;
        features.tsp = None;
    }

    let host = setup_prompts::prompt_listen_host("0.0.0.0")?;
    let port = setup_prompts::prompt_listen_port(8534)?;

    let log_levels = ["info", "debug", "warn", "error", "trace"];
    let log_level_idx = Select::new()
        .with_prompt("Log level")
        .items(log_levels)
        .default(0)
        .interact()?;
    let log_level = log_levels[log_level_idx].to_string();
    let log_format = setup_prompts::prompt_log_format()?;

    let data_dir: String = Input::new()
        .with_prompt("Data directory root")
        .default("data/daemon".to_string())
        .interact_text()?;

    let secrets = did_hosting_common::server::secret_store::wizard::prompt_secrets_backend(
        "did-hosting-daemon-secrets",
        "webvh",
    )
    .await?;
    did_hosting_common::server::setup_recipe::check_before_provisioning(
        &secrets,
        &config_output,
        force_reprovision,
    )
    .await?;
    let admin = prompt_admin_choice()?;

    // One ask packages the daemon's own DID (offline is serverless — no
    // remote target). The shared builder folds `did_path` into the URL and
    // selects `did-hosting-control` (HTTP + DIDComm) when a mediator is set,
    // else `did-hosting-daemon` (HTTP-only).
    let shape = vta_setup::WebvhDidShape::Hosted {
        origin: &public_url,
        did_path: &did_path,
        mediator_did: mediator_did.as_deref(),
        // Offline daemon derives transport from features (set from mediator
        // presence above); default Both if somehow unset with a mediator.
        transport: TransportSelection::from_flags(features.didcomm_on(), features.tsp_on())
            .unwrap_or(TransportSelection::Both),
        remote: None,
    };
    let ask = vta_setup::build_webvh_provision_ask(
        &context_id,
        &shape,
        Some(&format!("did-hosting-daemon setup — {context_id}")),
    );
    let info = vta_setup::write_offline_bootstrap_request(&request_out, &ask).await?;

    // Persist the ephemeral seed via the chosen secret store so it
    // survives until phase 2 — no on-disk seed file.
    let secret_store = create_secret_store(&secrets, &config_output)?;
    secret_store
        .set_bootstrap_seed(&info.seed, info.suite)
        .await?;

    let state = PendingDaemonSetupState {
        config_output: config_output.clone(),
        force_reprovision,
        enable,
        features,
        public_url,
        did_path,
        mediator_did,
        host,
        port,
        log_level,
        log_format,
        data_dir,
        secrets,
        admin,
    };
    let state_toml = toml::to_string_pretty(&state)?;
    if let Some(parent) = state_out.parent() {
        std::fs::create_dir_all(parent)?;
    }
    did_hosting_common::server::setup_recipe::write_setup_file(&state_out, &state_toml)?;

    eprintln!();
    eprintln!("  Offline setup step 1/2 complete.");
    eprintln!();
    eprintln!("  Request file:   {}", info.request_path.display());
    eprintln!("  State file:     {}", state_out.display());
    eprintln!("  Bootstrap seed: stored in the configured secrets backend");
    eprintln!();
    eprintln!("  Consumer DID:   {}", info.client_did);
    eprintln!("  Nonce:          {}", info.nonce);
    eprintln!();
    eprintln!("  Next steps:");
    eprintln!(
        "    1. Ferry {} to your VTA admin.",
        info.request_path.display()
    );
    eprintln!("{}", offline_admin_steps(&context_id));
    eprintln!("    4. They send back an ASCII-armored sealed bundle + SHA-256 digest.");
    eprintln!("    5. Run:");
    eprintln!(
        "         did-hosting-daemon setup-offline-complete \\\n           --bundle <bundle> --expect-digest <hex> --state {}",
        state_out.display()
    );
    eprintln!();

    Ok(())
}

pub async fn run_setup_offline_complete(
    bundle_path: PathBuf,
    expect_digest: String,
    state_path: PathBuf,
) -> Result<(), Box<dyn std::error::Error>> {
    eprintln!();
    eprintln!("  DID Hosting Daemon — Offline Setup (step 2/2)");
    eprintln!("  ========================================");
    eprintln!();

    let state_toml = std::fs::read_to_string(&state_path)?;
    let state: PendingDaemonSetupState = toml::from_str(&state_toml)?;

    let armor = std::fs::read_to_string(&bundle_path)?;

    // Read the seed back from the same secret store we wrote it to in
    // phase 1.
    let secret_store = create_secret_store(&state.secrets, &state.config_output)?;
    let seed = secret_store
        .get_bootstrap_seed()
        .await?
        .ok_or("bootstrap seed missing from secret store — phase 1 may not have run")?;
    let result = vta_setup::open_offline_bootstrap_response(&armor, &expect_digest, &seed)?;
    did_hosting_common::server::setup_recipe::check_before_completing(
        &state.secrets,
        &state.config_output,
        &result.signing_key_multibase,
        &result.operating_keys,
        state.force_reprovision,
    )
    .await?;

    eprintln!("  Sealed response opened.");
    eprintln!("  DID:          {}", result.did);
    eprintln!("  VTA DID:      {}", result.vta_did);
    if let Some(ref url) = result.vta_url {
        eprintln!("  VTA URL:      {url}");
    }
    eprintln!();

    let jwt_signing_key = vta_setup::generate_ed25519_multibase();
    eprintln!("  Generated JWT signing key.");

    let store_path = PathBuf::from(&state.data_dir).join("store");
    let witness_store_path = PathBuf::from(&state.data_dir).join("witness");

    let config = DaemonConfig {
        server: ServerConfig {
            host: state.host.clone(),
            port: state.port,
            trusted_proxies: Vec::new(),
            client_ipv6_prefix: did_hosting_common::server::config::default_client_ipv6_prefix(),
            trusted_proxy_cidrs: Vec::new(),
            resolve_cache: Default::default(),
            resolve_rate_limit: Default::default(),
        },
        log: LogConfig {
            level: state.log_level.clone(),
            format: state.log_format.clone(),
        },
        auth: AuthConfig::default(),
        secrets: state.secrets.clone(),
        server_did: Some(result.did.clone()),
        mediator_did: did_hosting_common::server::vta_setup::configured_mediator(
            &result.did,
            state.mediator_did.as_deref(),
        ),
        public_url: Some(state.public_url.clone()),
        did_hosting_url: Some(state.public_url.clone()),
        store: StoreConfig {
            data_dir: store_path,
            ..StoreConfig::default()
        },
        witness_store: StoreConfig {
            data_dir: witness_store_path,
            ..StoreConfig::default()
        },
        fjall: Default::default(),
        limits: did_hosting_server::config::LimitsConfig::default(),
        vta: VtaConfig {
            url: result.vta_url.clone(),
            did: Some(result.vta_did.clone()),
            context_id: None,
        },
        registry: did_hosting_control::config::RegistryConfig::default(),
        replay: Default::default(),
        geoip: Default::default(),
        stats_flush: Default::default(),
        stats: Default::default(),
        features: state.features.clone(),
        identity: IdentityConfig::default(),
        hosting: did_hosting_common::server::config::HostingConfig::default(),
        enable: state.enable.clone(),
        config_path: state.config_output.clone(),
    };

    finalize_daemon_setup(
        &config,
        &state.config_output,
        ServerSecrets {
            signing_key: result.signing_key_multibase,
            key_agreement_key: result.key_agreement_multibase,
            jwt_signing_key,
            vta_credential: None,
            retired: Vec::new(),
            operating_keys: result.operating_keys.into(),
        },
        result.log_entry.as_deref(),
        &state.did_path,
        state.admin.clone(),
        None,
    )
    .await?;

    // Drop the now-spent bootstrap seed from the secret store (the
    // secret store post-finalize, since `finalize_daemon_setup` may
    // rewrite the config.toml that the plaintext backend uses).
    let post_secret_store = create_secret_store(&config.secrets, &state.config_output)?;
    if let Err(e) = post_secret_store.clear_bootstrap_seed().await {
        eprintln!("  Warning: failed to clear bootstrap seed: {e}");
    }

    // Best-effort cleanup of the pending state file.
    if let Err(e) = std::fs::remove_file(&state_path) {
        eprintln!("  Warning: failed to remove state file: {e}");
    }

    eprintln!();
    eprintln!("  Setup complete!");
    eprintln!();
    eprintln!("  Daemon DID: {}", result.did);
    eprintln!();
    eprintln!("  Start the daemon:");
    eprintln!(
        "    did-hosting-daemon --config {}",
        state.config_output.display()
    );
    eprintln!();

    Ok(())
}

// ---------------------------------------------------------------------------
// Shared helpers
// ---------------------------------------------------------------------------

/// Prompt for which services are enabled and derive the matching
/// `FeaturesConfig`. Control always implies `http_listener=true`; a mediator
/// is handled separately downstream and drives `didcomm`.
fn prompt_enable_and_features() -> Result<(EnableConfig, FeaturesConfig), Box<dyn std::error::Error>>
{
    let service_items = &[
        "control  (management API + UI)",
        "server   (public DID hosting)",
        "witness  (witness proofs)",
        "watcher  (read-only mirror)",
    ];
    let defaults = &[true, true, true, false];
    let selected = MultiSelect::new()
        .with_prompt("Which services should the daemon run? (Space to toggle, Enter to confirm)")
        .items(service_items)
        .defaults(defaults)
        .interact()?;
    let enable = EnableConfig {
        control: selected.contains(&0),
        server: selected.contains(&1),
        witness: selected.contains(&2),
        watcher: selected.contains(&3),
    };

    let features = FeaturesConfig {
        // If control is on, the HTTP listener is on (the admin UI and
        // `POST /api/trust-tasks` depend on it). If only the server is
        // enabled, it still serves DID resolution and `/api/health`, so
        // default it on.
        http_listener: enable.control || enable.server,
        // The caller sets the transports once a mediator has been chosen.
        didcomm: None,
        ..Default::default()
    };

    Ok((enable, features))
}

fn prompt_admin_choice() -> Result<AdminChoice, Box<dyn std::error::Error>> {
    eprintln!();
    eprintln!("  Admin ACL entry — the daemon rejects authenticated API calls");
    eprintln!("  until at least one admin DID is enrolled.");
    eprintln!();
    let admin_options = &[
        "Enter an existing DID (e.g. operator DID)",
        "Generate a new did:key identity for the operator",
        "Skip (add later with did-hosting-daemon add-acl)",
    ];
    let admin_idx = Select::new()
        .with_prompt("Admin ACL entry")
        .items(admin_options)
        .default(0)
        .interact()?;
    Ok(match admin_idx {
        0 => {
            let did: String = setup_prompts::prompt_did("Admin DID", false)?;
            AdminChoice::Did(did)
        }
        1 => {
            let (did, sk) = vta_setup::generate_admin_did_key();
            eprintln!("  Generated admin did:key: {did}");
            eprintln!("  Private key (save this now — will not be re-shown): {sk}");
            AdminChoice::Did(did)
        }
        _ => AdminChoice::Skip,
    })
}

/// Prompt for the DID path the daemon publishes its own DID under,
/// defaulting to `default` (the path component of the public URL, or
/// `.well-known` when it has none). An empty entry normalises back to
/// `.well-known`.
fn prompt_did_path(default: &str) -> Result<String, Box<dyn std::error::Error>> {
    eprintln!();
    eprintln!("  The DID path is where the daemon publishes its own DID document,");
    eprintln!("  served at <public-url>/<did-path>/did.jsonl. Use `.well-known` for");
    eprintln!("  the host's root DID, or a sub-path such as `dids/daemon`.");
    eprintln!();
    let did_path: String = Input::new()
        .with_prompt("DID path on the server")
        .default(default.to_string())
        .interact_text()?;
    let trimmed = did_path.trim().trim_matches('/');
    Ok(if trimmed.is_empty() {
        ".well-known".to_string()
    } else {
        trimmed.to_string()
    })
}

/// Single-prompt mediator entry shared by every setup flow. Returns
/// `None` when the operator leaves it blank. Using `allow_empty` rather
/// than a `.default("")` avoids dialoguer's wrapped-line re-render of
/// long DIDs — the artifact that previously forced a two-step
/// Confirm-then-Input and made the wizard look like it asked for the
/// mediator twice.
fn prompt_mediator_did() -> Result<Option<String>, Box<dyn std::error::Error>> {
    let did = setup_prompts::prompt_did("Mediator DID (leave empty to skip)", true)?;
    let trimmed = did.trim();
    Ok(if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.to_string())
    })
}

/// Everything common to the online + offline finalisation: write
/// config.toml, persist secrets, import the daemon's root DID into the
/// local server store, bootstrap admin ACL.
async fn finalize_daemon_setup(
    config: &DaemonConfig,
    output_path: &std::path::Path,
    secrets: ServerSecrets,
    log_entry: Option<&str>,
    did_path: &str,
    admin: AdminChoice,
    context: Option<vta_setup::MintedContext>,
) -> Result<(), Box<dyn std::error::Error>> {
    let toml_str = toml::to_string_pretty(config)?;
    did_hosting_common::server::setup_recipe::write_setup_file(output_path, &toml_str)?;
    eprintln!("  Configuration written to {}", output_path.display());

    // Persist secrets via the configured backend. `create_secret_store`
    // takes the secrets sub-config + the config file path (used by
    // plaintext fallback to persist back into the toml).
    let secret_store = create_secret_store(&config.secrets, output_path)?;
    secret_store.set(&secrets).await?;
    let context = context.map(|context| context.saved(output_path));
    eprintln!("  Secrets stored in secret store.");

    // Import the daemon's own DID into the local server store, exactly
    // like `did-hosting-server setup` does — the daemon hosts its own DID.
    if let Some(log_entry) = log_entry {
        eprintln!();
        eprintln!("  Importing daemon DID into store at path '{did_path}'...");
        let store = Store::open(&config.store).await?;
        let dids_ks = store.keyspace(KS_DIDS)?;
        use did_hosting_server::bootstrap::{OwnDidImport, import_own_did, stale_own_did_message};
        // Fails setup rather than warning — see the recipe path, and Keyring
        // VTI-17: a warning here let a moved daemon report success while
        // serving its old DID.
        let did_id = match import_own_did(&store, &dids_ks, did_path, log_entry).await? {
            OwnDidImport::Imported(res) => {
                eprintln!("  Daemon DID imported!");
                eprintln!("  DID:  {}", res.did_id);
                eprintln!("  SCID: {}", res.scid);
                res.did_id
            }
            OwnDidImport::AlreadyPresent { did_id } => {
                eprintln!("  Daemon DID already present: {did_id}");
                did_id
            }
            OwnDidImport::HeldByAnother { existing, minted } => {
                return Err(stale_own_did_message(
                    "did-hosting-daemon",
                    did_path,
                    existing.as_deref(),
                    &minted,
                )
                .into());
            }
        };
        did_hosting_server::setup::update_server_did_in_config(output_path, &did_id)?;
        eprintln!("  server_did updated in {}", output_path.display());
    }

    // Admin ACL bootstrap — the daemon's control plane store is shared
    // with the server store (same StoreConfig), so we insert into the
    // same `acl` keyspace the control plane reads on startup.
    if let AdminChoice::Did(admin_did) = admin {
        let store = Store::open(&config.store).await?;
        let acl_ks = store.keyspace(KS_ACL)?;
        let entry = did_hosting_common::server::acl::AclEntry {
            did: admin_did.clone(),
            role: did_hosting_common::server::acl::Role::Admin,
            label: Some("Setup wizard admin".into()),
            created_at: did_hosting_common::server::auth::session::now_epoch(),
            max_total_size: None,
            max_did_count: None,

            domains: did_hosting_common::server::domain::DomainScope::All,
        };
        did_hosting_common::server::acl::store_acl_entry(&acl_ks, &entry).await?;
        store.persist().await?;
        eprintln!("  Admin ACL entry added for {admin_did}");
    }

    // Trust the provisioning VTA to publish. When this deployment was
    // provisioned by a VTA (`config.vta.did` is populated for the online
    // + offline VTA flows; `None` for self-managed setup), auto-authorise
    // that VTA DID so the VTA→daemon publish "just works" — no manual
    // `add-acl` for the VTA that already owns this daemon. Idempotent:
    // skips if any entry already exists. See
    // `acl::seed_provisioning_vta_acl` for the full rationale.
    if let Some(vta_did) = config.vta.did.as_deref() {
        let store = Store::open(&config.store).await?;
        let acl_ks = store.keyspace(KS_ACL)?;
        if did_hosting_common::server::acl::seed_provisioning_vta_acl(&acl_ks, vta_did).await? {
            store.persist().await?;
            eprintln!("  Provisioning-VTA ACL entry added for {vta_did}");
        }
    }

    // Last, once everything else is saved: this waits for the VTA.
    if let Some(context) = context {
        context.record().await;
    }

    Ok(())
}

// Path-folding (`hosting_url_for` / `split_origin_and_did_path`) and the
// `WEBVH_*` injection that used to live here are now shared in
// `did-hosting-common` (`server::setup_recipe` + `server::vta_setup`) and
// tested alongside `build_webvh_provision_ask` there.
