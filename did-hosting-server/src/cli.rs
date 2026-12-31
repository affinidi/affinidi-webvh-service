//! `did-hosting-server`'s command line, and the DID-store subcommands it
//! shares with `did-hosting-daemon`.
//!
//! The binary's [`Cli`] lives here, in the library, so the daemon's parity
//! test can read its subcommands. [`DidCommand`] is the group of offline
//! DID-store commands the daemon flattens into its own `Command`; the shared
//! identity, TSP, key and VTA groups come from
//! [`did_hosting_common::server::cli`].

use std::path::{Path, PathBuf};

use clap::{Parser, Subcommand};
use did_hosting_common::server::cli::{
    CliResult, ConfigCommand, IdentityCommand, KeysCommand, KeysConfig, Loader, ServiceConfig,
    TspCommand, VtaCommand,
};
use did_hosting_common::server::config::{
    AuthConfig, FeaturesConfig, HostingConfig, IdentityConfig, SecretsConfig, ServerConfig,
    StoreConfig,
};
use did_hosting_common::server::identity::ProtocolSet;
use did_hosting_common::server::store::{KS_DIDS, Store};

use crate::config::AppConfig;

#[derive(Parser)]
#[command(name = "did-hosting-server", about = "DID Hosting Server", version)]
pub struct Cli {
    /// Path to the configuration file
    #[arg(short, long, global = true)]
    pub config: Option<PathBuf>,

    #[command(subcommand)]
    pub command: Option<Command>,
}

#[derive(Subcommand)]
pub enum Command {
    /// Run interactive setup wizard to generate config.toml.
    ///
    /// Headless mode (for CI / scripted setup):
    ///
    /// 1. Run with `--setup-key-out <path> --context <id>` to mint an
    ///    ephemeral did:key, persist it (chmod 0600), and print the
    ///    `pnm contexts create` command. Exits without further prompts.
    /// 2. Run again with `--setup-key-file <path>` to drive the rest of
    ///    the wizard reusing the persisted setup DID.
    Setup {
        /// Phase 1: mint an ephemeral did:key, persist to `<path>`, and
        /// print the `pnm contexts create` command + exit.
        #[arg(long, conflicts_with = "setup_key_file")]
        setup_key_out: Option<PathBuf>,
        /// Phase 2: reuse the setup DID persisted at `<path>`; skip the
        /// interactive "Has the context been created?" confirmation.
        #[arg(long, conflicts_with = "setup_key_out")]
        setup_key_file: Option<PathBuf>,
        /// Context id for phase 1's PNM command. Defaults to `did-hosting`.
        #[arg(long, default_value = "did-hosting", requires = "setup_key_out")]
        context: String,
        /// Path to a declarative setup recipe TOML. Drives the wizard
        /// non-interactively — see `examples/did-hosting-server-build.toml`.
        /// For `vta_mode = "online"` also pass `--setup-key-file <path>`
        /// (Phase 2). For `offline-complete`, the recipe carries the
        /// bundle path + digest.
        #[arg(long, value_name = "FILE")]
        from: Option<PathBuf>,
        /// Refuse to run when an existing setup is detected, unless this
        /// flag is set. Without it, the wizard exits 4 to protect issued
        /// JWTs and active VTA sessions.
        #[arg(long)]
        force_reprovision: bool,
        /// Explicit "no TTY available" flag. Requires `--from`. With this
        /// set, missing required recipe fields fail fast instead of
        /// dropping into prompts (which would hang in CI).
        #[arg(long, requires = "from")]
        non_interactive: bool,
    },
    /// Teardown a server install: clears managed secrets from the
    /// configured backend, removes the config file (and `.bak`).
    Uninstall {
        /// Skip the typed "DELETE" confirmation prompt. CI use only.
        #[arg(long)]
        yes: bool,
    },
    /// Run health check diagnostics. Exits non-zero when a check fails (or,
    /// with --strict, warns), so it can gate a deploy or a container probe.
    Health {
        /// Also exit non-zero when a check only warned (a store held by the
        /// running service, plaintext secrets, a non-2xx reachability probe).
        #[arg(long)]
        strict: bool,
    },
    /// Export server data to a backup file
    Backup {
        /// Output file path (use "-" for stdout)
        #[arg(short, long, default_value = "did-hosting-backup.json")]
        output: String,
    },
    /// Restore server data from a backup file.
    ///
    /// The backup is checked before anything is written, config.toml
    /// included. Each did:webvh (or did:webs) log must verify, match its
    /// record, and extend both the backup's own high-water mark and what the
    /// store already holds for that DID; otherwise nothing is restored.
    /// Restore into an empty store to start from the backup's state. The
    /// data goes into the store the backup's config names (after the
    /// usual environment overrides). If a restore is interrupted, run it
    /// again: it is safe to repeat.
    Restore {
        /// Input backup file path
        #[arg(short, long)]
        input: String,
    },
    /// Step 1/2 of the offline (air-gapped VTA) setup wizard.
    ///
    /// Runs the interactive prompts, writes the bootstrap-request.json +
    /// ephemeral seed, and serialises the operator's answers to a state
    /// TOML file. After the VTA admin returns a sealed bundle, run
    /// `setup-offline-complete`.
    SetupOfflinePrepare {
        /// Path for the bootstrap-request.json file.
        #[arg(long, default_value = "bootstrap-request.json")]
        request: PathBuf,
        /// Path for the pending state file (plain TOML, no secrets).
        ///
        /// The ephemeral bootstrap seed is persisted to the configured
        /// secrets backend (keyring / AWS / GCP / plaintext-in-config),
        /// not to a file.
        #[arg(long, default_value = "setup-offline-state.toml")]
        state: PathBuf,
        /// Allow replacing the keys of a service that the secret store holds
        /// under the same name. Stop that service first.
        #[arg(long)]
        force_reprovision: bool,
    },
    /// Step 2/2 of the offline setup wizard.
    ///
    /// Opens the sealed bundle with the seed saved during step 1, then
    /// persists the DID + keys + config per the choices captured in the
    /// state file, and imports the server's own DID into the local store.
    SetupOfflineComplete {
        /// Path to the ASCII-armored sealed bundle from the VTA admin.
        #[arg(long)]
        bundle: PathBuf,
        /// Expected SHA-256 digest (lowercase hex) of the armored
        /// ciphertext; communicated out-of-band.
        #[arg(long)]
        expect_digest: String,
        /// Path to the state file written by `setup-offline-prepare`.
        #[arg(long, default_value = "setup-offline-state.toml")]
        state: PathBuf,
    },
    #[command(flatten)]
    Identity(IdentityCommand),
    #[command(flatten)]
    Tsp(TspCommand),
    #[command(flatten)]
    Did(DidCommand),
    #[command(flatten)]
    Keys(KeysCommand),
    #[command(flatten)]
    Vta(VtaCommand),
    #[command(flatten)]
    Config(ConfigCommand),
}

impl KeysConfig for AppConfig {
    fn config_path(&self) -> &Path {
        &self.config_path
    }
    fn store(&self) -> &StoreConfig {
        &self.store
    }
    fn secrets(&self) -> &SecretsConfig {
        &self.secrets
    }
    fn server_did(&self) -> Option<&str> {
        self.server_did.as_deref()
    }
    fn mediator_did(&self) -> Option<&str> {
        self.mediator_did.as_deref()
    }
    fn identity(&self) -> &IdentityConfig {
        &self.identity
    }
}

impl ServiceConfig for AppConfig {
    fn public_url(&self) -> Option<&str> {
        self.public_url.as_deref()
    }
    fn features(&self) -> &FeaturesConfig {
        &self.features
    }
    fn hosting(&self) -> &HostingConfig {
        &self.hosting
    }
    fn server(&self) -> &ServerConfig {
        &self.server
    }
    fn auth(&self) -> &AuthConfig {
        &self.auth
    }
}

/// The DIDs in the service's store, offline: the service must be stopped
/// (the store is exclusively locked).
#[derive(Debug, Subcommand)]
pub enum DidCommand {
    /// Bootstrap a DID for this server (defaults to root .well-known)
    BootstrapDid {
        /// DID path/mnemonic to bootstrap (e.g. "my-org", "services/auth")
        /// Defaults to ".well-known" (the root DID for this server)
        #[arg(long, visible_alias = "mnemonic", default_value = ".well-known")]
        path: String,
        /// Path to an existing did.jsonl file to import
        #[arg(long)]
        did_log: Option<PathBuf>,
        /// Path to an existing did-witness.json file to import (requires --did-log)
        #[arg(long)]
        did_witness: Option<PathBuf>,
        /// Witness service URL for requesting a proof (auto-bootstrap only)
        #[arg(long, requires = "witness_did")]
        witness_url: Option<String>,
        /// Witness ID to use when requesting a proof (auto-bootstrap only)
        #[arg(long)]
        witness_id: Option<String>,
        /// The witness server's own DID (its `server_did`), required with
        /// --witness-url. The sign-in is addressed to it, and the witness
        /// server refuses one addressed elsewhere. This is not --witness-id,
        /// which names one of the witnesses that server hosts.
        #[arg(long)]
        witness_did: Option<String>,
        /// The DID of the mediator the new DID lists (auto-bootstrap only).
        /// Without it: `mediator_did` in the config, else the mediator the
        /// service's current DID document lists or the service last used
        #[arg(long, value_name = "DID", conflicts_with = "did_log")]
        mediator: Option<String>,
        /// Mint even when the service's current DID document cannot be read
        /// (no hosted log, no resolution): only the revocations it remembers
        /// are checked against its keys, with a warning
        #[arg(long)]
        offline: bool,
    },
    /// Recreate a DID at a given path (deletes existing, creates new, updates config)
    RecreateDid {
        /// DID path/mnemonic to recreate (e.g. "webvh/server1")
        #[arg(long, visible_alias = "mnemonic")]
        path: String,
        /// The DID of the mediator the new DID lists. Without it:
        /// `mediator_did` in the config, else the mediator the service's
        /// current DID document lists or the service last used
        #[arg(long, value_name = "DID")]
        mediator: Option<String>,
        /// Mint even when the service's current DID document cannot be read
        /// (no hosted log, no resolution): only the revocations it remembers
        /// are checked against its keys, with a warning
        #[arg(long)]
        offline: bool,
    },
    /// Recover a soft-deleted DID
    RecoverDid {
        /// DID path/mnemonic to recover (e.g. "webvh/server1")
        #[arg(long, visible_alias = "mnemonic")]
        path: String,
    },
    /// Load a DID at an arbitrary path (e.g., "services/control").
    ///
    /// The log must verify (and its witness proofs, if it is witnessed) and
    /// must extend every history this store has served for that DID,
    /// including one since removed with `remove-did`.
    LoadDid {
        /// Path to store the DID at (e.g., "services/control")
        #[arg(long, visible_alias = "mnemonic")]
        path: String,
        /// Path to the did.jsonl file
        #[arg(long)]
        did_log: PathBuf,
        /// Optional did-witness.json file
        #[arg(long)]
        did_witness: Option<PathBuf>,
    },
    /// Dump the DID log (did.jsonl) for a given path
    DumpDid {
        /// DID path/mnemonic to dump (e.g. ".well-known", "my-org")
        #[arg(long, visible_alias = "mnemonic")]
        path: String,
        /// Also dump the witness proof (did-witness.json)
        #[arg(long)]
        witness: bool,
    },
    /// List all DIDs in the store
    ListDids,
    /// Remove a DID and all its data from the store
    RemoveDid {
        /// DID path/mnemonic to remove (e.g. "glenn", ".well-known")
        #[arg(long, visible_alias = "mnemonic")]
        path: String,
    },
}

impl DidCommand {
    /// Run the command against the configuration `load` returns. `binary` is
    /// the binary the operator runs, named in the hints it prints.
    pub async fn run<C: ServiceConfig>(self, binary: &str, load: Loader<'_, C>) -> CliResult {
        let config = load()?;
        match self {
            Self::BootstrapDid {
                path,
                did_log,
                did_witness,
                witness_url,
                witness_id,
                witness_did,
                mediator,
                offline,
            } => {
                bootstrap_did(
                    &config,
                    binary,
                    path,
                    did_log,
                    did_witness,
                    witness_url.zip(witness_id).zip(witness_did),
                    mediator,
                    offline,
                )
                .await
            }
            Self::RecreateDid {
                path,
                mediator,
                offline,
            } => recreate_did(&config, binary, path, mediator, offline).await,
            Self::RecoverDid { path } => recover_did(config.store(), &path).await,
            Self::LoadDid {
                path,
                did_log,
                did_witness,
            } => load_did(config.store(), &path, &did_log, did_witness.as_deref()).await,
            Self::DumpDid { path, witness } => {
                did_hosting_common::server::cli_dids::run_dump_did(config.store(), &path, witness)
                    .await
            }
            Self::ListDids => list_dids(config.store()).await,
            Self::RemoveDid { path } => remove_did(config.store(), &path).await,
        }
    }
}

/// Where the DID at `mnemonic` serves its log, under the public URL.
fn log_url_path(mnemonic: &str) -> String {
    format!("{mnemonic}/did.jsonl")
}

fn read_file(path: &Path) -> Result<String, Box<dyn std::error::Error>> {
    std::fs::read_to_string(path)
        .map_err(|e| format!("failed to read {}: {e}", path.display()).into())
}

/// Whether `did` (the configured `server_did`) is the DID this service would
/// host at `mnemonic`: its path is `mnemonic`, and its host is this
/// service's `public_url` host. A `server_did` naming another host is never
/// treated as the service's own DID minted afresh.
fn own_did_at<C: ServiceConfig>(config: &C, did: &str, mnemonic: &str) -> bool {
    let did_host = did
        .strip_prefix("did:webvh:")
        .and_then(|rest| rest.split(':').nth(1));
    let our_host = config
        .public_url()
        .and_then(|url| did_hosting_common::did::encode_host(url).ok());
    did_hosting_common::server::identity::mnemonic_from_did(did).as_deref() == Some(mnemonic)
        && did_host.is_some()
        && did_host == our_host.as_deref()
}

/// What minting a DID for the service needs.
struct MintingInputs {
    signing: affinidi_tdk::secrets_resolver::secrets::Secret,
    ka: Option<affinidi_tdk::secrets_resolver::secrets::Secret>,
    messaging: MintedMessaging,
}

/// The messaging services a minted DID lists: both at one mediator.
#[derive(Debug, PartialEq)]
struct MintedMessaging {
    mediator: Option<String>,
    didcomm: bool,
    tsp: bool,
}

/// The mediator and the transports a DID minted for the service lists.
///
/// The mediator is the first known of `--mediator`, `mediator_did`, the one the
/// service's current DID document lists, and the one it last used. The config
/// has none when the service follows its document, so without the last two a
/// new DID would drop the mediator and with it the service's messaging. When
/// neither can be read, or the config turns a transport on, having none is an
/// error rather than a DID nobody can reach.
async fn minted_messaging<C: ServiceConfig>(
    config: &C,
    store: &Store,
    given: Option<String>,
) -> Result<MintedMessaging, Box<dyn std::error::Error>> {
    use did_hosting_common::server::identity::{load_generations, own_document};
    use did_hosting_common::server::own_messaging::{ListedMessaging, Transport};
    for (from, value) in [
        ("--mediator", given.as_deref()),
        ("mediator_did", config.mediator_did()),
    ] {
        if let Some(value) = value
            && !value.starts_with("did:")
        {
            return Err(format!("{from} takes the mediator's DID, not {value}").into());
        }
    }
    let features = config.features();
    let (mut listed, mut used) = (None, None);
    if let Some(did) = config.server_did() {
        use affinidi_did_resolver_cache_sdk::{DIDCacheClient, config::DIDCacheConfigBuilder};
        let resolver = DIDCacheClient::new(DIDCacheConfigBuilder::default().build())
            .await
            .map_err(|e| format!("no DID resolver: {e}"))?;
        let wait = std::time::Duration::from_secs(10);
        listed = tokio::time::timeout(wait, own_document(store, did, &resolver))
            .await
            .ok()
            .flatten()
            .map(|document| ListedMessaging::from_document(&document));
        let now = did_hosting_common::server::auth::session::now_epoch();
        let identity = store.keyspace(did_hosting_common::server::store::KS_IDENTITY)?;
        used = load_generations(&identity, now)
            .await?
            .into_iter()
            .next()
            .filter(|g| g.did == did);
    }
    // A document that lists messaging at something other than a DID says as
    // little about the mediator as one that cannot be read.
    let unnamed = listed
        .as_ref()
        .is_none_or(|l| l.transports.didcomm || l.transports.tsp);
    let of = |transport, setting: Option<bool>| {
        let listed = listed.as_ref().filter(|_| setting != Some(false))?;
        listed.mediator(transport).map(str::to_string)
    };
    let tsp = of(Transport::Tsp, features.tsp);
    let didcomm = of(Transport::Didcomm, features.didcomm);
    let named = given.or_else(|| config.mediator_did().map(str::to_string));
    if named.is_none()
        && let (Some(tsp), Some(didcomm)) = (&tsp, &didcomm)
        && tsp != didcomm
    {
        return Err(format!(
            "the service's current DID document lists the mediator {tsp} for TSP and {didcomm} \
             for DIDComm, and the new DID lists one for both. Name it with --mediator <DID>. \
             Nothing was changed"
        )
        .into());
    }
    let in_document = tsp.or(didcomm);
    let mediator = named.or(in_document).or_else(|| {
        used.as_ref()
            .filter(|_| unnamed)
            .and_then(|g| g.mediator_did.clone())
    });
    let Some(mediator) = mediator.filter(|_| features.may_message()) else {
        // The service last ran without a mediator.
        let ran_without = listed.is_none() && used.is_some();
        let lost = config.server_did().is_some() && unnamed && !ran_without;
        let wanted = features.didcomm_on() || features.tsp_on();
        if features.may_message() && (lost || wanted) {
            return Err(
                "no mediator is known for the new DID: mediator_did is not set, and the \
                        service's current DID document lists none or cannot be read. Give it with \
                        --mediator <DID>, or turn messaging off in the config ([features] didcomm \
                        = false, tsp = false). Nothing was changed"
                    .into(),
            );
        }
        eprintln!("  No mediator: the new DID lists no messaging service");
        return Ok(MintedMessaging {
            mediator: None,
            didcomm: false,
            tsp: false,
        });
    };
    // A transport the config leaves to the document is listed as it was; both
    // when it is not known, or was listed for neither.
    let was = listed
        .map(|l| l.transports)
        .or(used.map(|g| g.protocols))
        .filter(|p| p.didcomm || p.tsp);
    let listed_before = |of: fn(&ProtocolSet) -> bool| was.as_ref().is_none_or(of);
    let messaging = MintedMessaging {
        didcomm: features.didcomm.unwrap_or(listed_before(|p| p.didcomm)),
        tsp: features.tsp.unwrap_or(listed_before(|p| p.tsp)),
        mediator: Some(mediator),
    };
    if let Some(mediator) = &messaging.mediator {
        eprintln!("  Mediator: {mediator}");
    }
    Ok(messaging)
}

/// The service's signing and key-agreement secrets and its messaging: what
/// minting a DID for it needs.
///
/// `mnemonic` is the path being minted, and `offline` the command's
/// `--offline` ([`did_hosting_common::server::revocation::RevokedSet::load_current`]).
async fn minting_inputs<C: ServiceConfig>(
    config: &C,
    store: &did_hosting_common::server::store::Store,
    binary: &str,
    mnemonic: &str,
    mediator: Option<String>,
    offline: bool,
) -> Result<MintingInputs, Box<dyn std::error::Error>> {
    use affinidi_tdk::secrets_resolver::secrets::Secret;
    let secret_store = did_hosting_common::server::secret_store::create_secret_store(
        config.secrets(),
        config.config_path(),
    )?;
    let secrets = secret_store
        .get()
        .await?
        .ok_or_else(|| format!("no secrets found — run `{binary} setup` first"))?;
    let signing = Secret::from_multibase(&secrets.signing_key, None)
        .map_err(|e| format!("invalid signing_key: {e}"))?;
    let ka = Secret::from_multibase(&secrets.key_agreement_key, None).ok();
    // A DID is never minted over a key this service has seen revoked; a
    // remembered set that cannot be read refuses.
    {
        use did_hosting_common::server::revocation;
        let revoked = match config.server_did() {
            // The service's own DID minted afresh at its own path on its own
            // host, with no log for it here (a first bootstrap): nothing
            // published for it is left to read, and the revocations the
            // service remembers still hold. (`recreate-did` checks while the
            // old log is still here, so it reads that log in full.)
            Some(did)
                if own_did_at(config, did, mnemonic)
                    && !revocation::hosts_log(store, did).await? =>
            {
                eprintln!(
                    "  Minting this service's own DID afresh at '{mnemonic}': its keys are \
                     checked against the revocations the service remembers"
                );
                revocation::RevokedSet::load_for(store, Some(did), None).await?
            }
            Some(did) => revocation::RevokedSet::load_current(store, did, offline).await?,
            None => revocation::RevokedSet::load_for(store, None, None).await?,
        };
        revocation::refuse_secret_if_revoked("signing key", &signing, &revoked)?;
        if let Some(ka) = &ka {
            revocation::refuse_secret_if_revoked("key-agreement key", ka, &revoked)?;
        }
    }
    Ok(MintingInputs {
        signing,
        ka,
        messaging: minted_messaging(config, store, mediator).await?,
    })
}

#[allow(clippy::too_many_arguments)]
async fn bootstrap_did<C: ServiceConfig>(
    config: &C,
    binary: &str,
    mnemonic: String,
    did_log: Option<PathBuf>,
    did_witness: Option<PathBuf>,
    witness: Option<((String, String), String)>,
    mediator: Option<String>,
    offline: bool,
) -> CliResult {
    use crate::bootstrap;

    if did_witness.is_some() && did_log.is_none() {
        return Err("--did-witness requires --did-log".into());
    }

    let public_url = config
        .public_url()
        .ok_or("public_url must be set in config for bootstrap")?;

    let store = Store::open(config.store()).await?;
    let dids_ks = store.keyspace(KS_DIDS)?;

    // Check if DID already exists at this path
    if dids_ks
        .contains_key(crate::did_ops::did_key(&mnemonic))
        .await?
    {
        eprintln!();
        eprintln!("  DID at path '{mnemonic}' already exists.");
        eprintln!("  No action taken.");
        eprintln!();
        return Ok(());
    }

    let result = if let Some(log_path) = did_log {
        // Import from existing files
        let jsonl = read_file(&log_path)?;
        let witness_content = did_witness.as_deref().map(read_file).transpose()?;
        let result = bootstrap::import_did_at_path(
            &store,
            &dids_ks,
            &mnemonic,
            &jsonl,
            witness_content.as_deref(),
        )
        .await?;
        if witness_content.is_some() {
            eprintln!("  Witness data imported.");
        }
        result
    } else {
        // Auto-bootstrap: generate a new DID
        let MintingInputs {
            signing: signing_secret,
            ka: ka_secret,
            messaging,
        } = minting_inputs(config, &store, binary, &mnemonic, mediator, offline).await?;
        let result = bootstrap::bootstrap_did(
            &store,
            &dids_ks,
            &signing_secret,
            ka_secret.as_ref(),
            messaging.mediator.as_deref(),
            messaging.didcomm,
            messaging.tsp,
            public_url,
            &mnemonic,
            config.hosting().scid_also_known_as,
        )
        .await?;

        // Optional: request witness proof
        if let Some(((w_url, w_id), w_did)) = witness {
            eprintln!("  Requesting witness proof...");
            eprintln!("  NOTE: the DID must already be served (by a running server) for the");
            eprintln!("  witness to resolve it and verify the request.");
            match bootstrap::request_witness_proof(&w_url, &w_did, &w_id, &result, &signing_secret)
                .await
            {
                Ok(witness_file) => {
                    dids_ks
                        .insert_raw(
                            crate::did_ops::content_witness_key(&mnemonic),
                            witness_file.into_bytes(),
                        )
                        .await?;
                    eprintln!("  Witness proof stored.");
                }
                Err(e) => {
                    eprintln!("  Warning: witness proof request failed: {e}");
                    eprintln!("  The DID was created but has no witness proof.");
                }
            }
        }

        result
    };

    store.persist().await?;

    let is_root = mnemonic == ".well-known";
    eprintln!();
    if is_root {
        eprintln!("  Root DID bootstrapped!");
    } else {
        eprintln!("  DID bootstrapped at path '{mnemonic}'!");
    }
    eprintln!();
    eprintln!("  DID:   {}", result.did_id);
    eprintln!("  SCID:  {}", result.scid);
    eprintln!("  JSONL: {public_url}/{}", log_url_path(&mnemonic));
    eprintln!();
    if is_root && config.server_did().is_none() {
        eprintln!("  Hint: set server_did in your config.toml:");
        eprintln!("    server_did = \"{}\"", result.did_id);
        eprintln!();
    }

    Ok(())
}

async fn recreate_did<C: ServiceConfig>(
    config: &C,
    binary: &str,
    mnemonic: String,
    mediator: Option<String>,
    offline: bool,
) -> CliResult {
    use crate::did_ops::{DidRecord, content_log_key, content_witness_key, did_key, owner_key};

    let public_url = config
        .public_url()
        .ok_or("public_url must be set in config")?;

    let store = Store::open(config.store()).await?;
    let dids_ks = store.keyspace(KS_DIDS)?;

    // Recreating the service's own DID: remember every revocation its log
    // states before the log is deleted, so the keys it revoked stay refused
    // once nothing published is left to read. A log that does not validate
    // refuses: what it revokes cannot be known.
    if let Some(did) = config.server_did()
        && own_did_at(config, did, &mnemonic)
    {
        use did_hosting_common::server::revocation;
        let seen = revocation::RevokedSet::load_for(&store, Some(did), None)
            .await
            .map_err(|e| {
                format!(
                    "the revocations in {did}'s log cannot be read ({e}); nothing was removed. \
                     Restore the log first"
                )
            })?;
        revocation::remember(
            &store.keyspace(did_hosting_common::server::store::KS_IDENTITY)?,
            &seen,
        )
        .await?;
    }

    // Every key the new DID would be minted over is checked before anything
    // is removed: a revoked held key refuses with the old DID still in place.
    let MintingInputs {
        signing: signing_secret,
        ka: ka_secret,
        messaging,
    } = minting_inputs(config, &store, binary, &mnemonic, mediator, offline).await?;

    // Delete the DID at this path, if any. The record is read first so the
    // right `owner:{owner}:{mnemonic}` reverse-index entry goes with it — not
    // only the `system` owner auto-bootstrap writes.
    if let Some(existing) = dids_ks.get::<DidRecord>(did_key(&mnemonic)).await? {
        let mut batch = store.batch();
        batch.remove(&dids_ks, did_key(&mnemonic));
        batch.remove(&dids_ks, content_log_key(&mnemonic));
        batch.remove(&dids_ks, content_witness_key(&mnemonic));
        batch.remove(&dids_ks, owner_key(&existing.owner, &mnemonic));
        did_hosting_common::server::did_index::stage_record_change(
            &mut batch,
            &dids_ks,
            None,
            Some(&existing),
            None,
        )
        .await?;
        batch.commit().await?;
        eprintln!("  Removed existing DID at path '{mnemonic}'");
    }

    let result = crate::bootstrap::bootstrap_did(
        &store,
        &dids_ks,
        &signing_secret,
        ka_secret.as_ref(),
        messaging.mediator.as_deref(),
        messaging.didcomm,
        messaging.tsp,
        public_url,
        &mnemonic,
        config.hosting().scid_also_known_as,
    )
    .await?;

    store.persist().await?;

    // Update server_did in config file
    crate::setup::update_server_did_in_config(config.config_path(), &result.did_id)?;

    eprintln!();
    eprintln!("  DID recreated at path '{mnemonic}'!");
    eprintln!();
    eprintln!("  DID:   {}", result.did_id);
    eprintln!("  SCID:  {}", result.scid);
    eprintln!("  JSONL: {public_url}/{}", log_url_path(&mnemonic));
    eprintln!();
    eprintln!("  config.toml updated with new server_did.");
    eprintln!();

    Ok(())
}

async fn recover_did(store_config: &StoreConfig, mnemonic: &str) -> CliResult {
    use did_hosting_common::did_ops::{DidRecord, did_key};

    let store = Store::open(store_config).await?;
    let dids_ks = store.keyspace(KS_DIDS)?;

    let key = did_key(mnemonic);
    let mut record: DidRecord = dids_ks
        .get(key.as_str())
        .await?
        .ok_or(format!("DID not found at path '{mnemonic}'"))?;

    if record.deleted_at.is_none() {
        eprintln!("  DID at path '{mnemonic}' is not deleted.");
        return Ok(());
    }

    record.deleted_at = None;
    dids_ks.insert(key.as_str(), &record).await?;
    store.persist().await?;

    eprintln!();
    eprintln!("  DID recovered at path '{mnemonic}'!");
    if let Some(ref did_id) = record.did_id {
        eprintln!("  DID: {did_id}");
    }
    eprintln!();

    Ok(())
}

async fn load_did(
    store_config: &StoreConfig,
    path: &str,
    did_log: &Path,
    did_witness: Option<&Path>,
) -> CliResult {
    let store = Store::open(store_config).await?;
    let dids_ks = store.keyspace(KS_DIDS)?;

    let jsonl = read_file(did_log)?;
    let witness_content = did_witness.map(read_file).transpose()?;

    let result = crate::bootstrap::import_did_at_path(
        &store,
        &dids_ks,
        path,
        &jsonl,
        witness_content.as_deref(),
    )
    .await?;

    store.persist().await?;

    eprintln!();
    eprintln!("  DID loaded at path '{path}'!");
    eprintln!();
    eprintln!("  DID:  {}", result.did_id);
    eprintln!("  SCID: {}", result.scid);
    eprintln!("  Path: {path}/did.jsonl");
    eprintln!();

    Ok(())
}

async fn list_dids(store_config: &StoreConfig) -> CliResult {
    use did_hosting_common::did_ops::DidRecord;

    let store = Store::open(store_config).await?;
    let dids_ks = store.keyspace(KS_DIDS)?;

    let raw = dids_ks.prefix_iter_raw("did:").await?;

    if raw.is_empty() {
        eprintln!("  No DIDs in store.");
        return Ok(());
    }

    eprintln!("  {:<25} {:<15} {:<60}", "PATH", "VERSIONS", "DID ID");
    eprintln!("  {}", "-".repeat(100));

    for (_key, value) in &raw {
        if let Ok(record) = serde_json::from_slice::<DidRecord>(value) {
            let did_id = record.did_id.as_deref().unwrap_or("(unpublished)");
            let deleted = if record.deleted_at.is_some() {
                " [deleted]"
            } else {
                ""
            };
            let disabled = if record.disabled { " [disabled]" } else { "" };
            eprintln!(
                "  {:<25} {:<15} {}{}{}",
                record.mnemonic, record.version_count, did_id, deleted, disabled
            );
        }
    }

    eprintln!();
    eprintln!("  Total: {} DIDs", raw.len());

    Ok(())
}

async fn remove_did(store_config: &StoreConfig, path: &str) -> CliResult {
    use did_hosting_common::did_ops::{
        DidRecord, content_log_key, content_witness_key, did_key, owner_key,
    };

    let store = Store::open(store_config).await?;
    let dids_ks = store.keyspace(KS_DIDS)?;

    let record: DidRecord = dids_ks
        .get(did_key(path))
        .await?
        .ok_or_else(|| format!("DID not found at path '{path}'"))?;

    let did_id = record.did_id.as_deref().unwrap_or("(unpublished)");
    eprintln!("  Removing DID at path '{path}'");
    eprintln!("  DID ID: {did_id}");
    eprintln!("  Owner:  {}", record.owner);

    let mut batch = store.batch();
    batch.remove(&dids_ks, did_key(path));
    batch.remove(&dids_ks, content_log_key(path));
    batch.remove(&dids_ks, content_witness_key(path));
    batch.remove(&dids_ks, owner_key(&record.owner, path));
    // The usage counter and domain index row go with the record (the service
    // is stopped for this command, so nothing else writes them).
    did_hosting_common::server::did_index::stage_record_change(
        &mut batch,
        &dids_ks,
        None,
        Some(&record),
        None,
    )
    .await?;
    batch.commit().await?;

    eprintln!("  DID removed.");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use affinidi_tdk::secrets_resolver::secrets::Secret;
    use did_hosting_common::did_ops::{DidRecord, content_log_key, did_key, owner_key};

    fn record(mnemonic: &str) -> DidRecord {
        DidRecord {
            owner: "did:example:owner".into(),
            mnemonic: mnemonic.into(),
            created_at: 1,
            updated_at: 1,
            version_count: 1,
            did_id: Some(format!("did:webvh:Q1:example.com:{mnemonic}")),
            content_size: 10,
            disabled: false,
            disabled_by_admin: false,
            deleted_at: Some(5),
            method: "webvh".into(),
            domain: "example.com".into(),
            services: None,
            agent_names: Vec::new(),
        }
    }

    /// `recover-did` clears the soft delete, and `remove-did` takes the
    /// record, its log and its owner index with it.
    #[tokio::test]
    async fn recover_then_remove_a_did_offline() {
        let dir = tempfile::tempdir().unwrap();
        let store_config = StoreConfig {
            data_dir: dir.path().to_path_buf(),
            ..StoreConfig::default()
        };
        {
            let store = Store::open(&store_config).await.unwrap();
            let ks = store.keyspace(KS_DIDS).unwrap();
            ks.insert(did_key("alice"), &record("alice")).await.unwrap();
            ks.insert_raw(content_log_key("alice"), b"{}".to_vec())
                .await
                .unwrap();
            ks.insert_raw(owner_key("did:example:owner", "alice"), Vec::new())
                .await
                .unwrap();
            store.persist().await.unwrap();
        }

        recover_did(&store_config, "alice").await.unwrap();
        {
            let store = Store::open(&store_config).await.unwrap();
            let ks = store.keyspace(KS_DIDS).unwrap();
            let r: DidRecord = ks.get(did_key("alice")).await.unwrap().unwrap();
            assert_eq!(r.deleted_at, None);
        }

        remove_did(&store_config, "alice").await.unwrap();
        let store = Store::open(&store_config).await.unwrap();
        let ks = store.keyspace(KS_DIDS).unwrap();
        assert!(!ks.contains_key(did_key("alice")).await.unwrap());
        assert!(!ks.contains_key(content_log_key("alice")).await.unwrap());
        assert!(
            !ks.contains_key(owner_key("did:example:owner", "alice"))
                .await
                .unwrap()
        );
        drop(store);
        assert!(remove_did(&store_config, "alice").await.is_err());
    }

    /// A config serving `public_url` from `dir`, with `server_did`, whose
    /// secrets are the plaintext test backend.
    fn test_config(dir: &Path, public_url: Option<&str>, server_did: Option<&str>) -> AppConfig {
        let mut config: AppConfig = toml::from_str("").unwrap();
        config.public_url = public_url.map(str::to_string);
        config.server_did = server_did.map(str::to_string);
        config.store = StoreConfig {
            data_dir: dir.join("data"),
            ..StoreConfig::default()
        };
        config.secrets.backend =
            Some(did_hosting_common::server::secret_store::SecretBackend::Plaintext);
        config.secrets.confirm_plaintext = true;
        config.config_path = dir.join("config.toml");
        config
    }

    /// L3 / L5 (pass 10): the own-DID exception needs the DID's path and its
    /// host — port included — to be this service's.
    #[test]
    fn own_did_at_matches_path_and_host() {
        let dir = tempfile::tempdir().unwrap();
        let config = test_config(dir.path(), Some("https://example.com"), None);
        assert!(own_did_at(
            &config,
            "did:webvh:Q1:example.com",
            ".well-known"
        ));
        assert!(own_did_at(&config, "did:webvh:Q1:example.com:svc", "svc"));
        assert!(!own_did_at(
            &config,
            "did:webvh:Q1:other.example",
            ".well-known"
        ));
        assert!(!own_did_at(
            &config,
            "did:webvh:Q1:example.com%3A8443",
            ".well-known"
        ));
        assert!(!own_did_at(
            &config,
            "did:webvh:Q1:example.com:svc",
            ".well-known"
        ));
        assert!(!own_did_at(&config, "did:webvh:Q1:example.com", "svc"));
        assert!(!own_did_at(&config, "did:web:example.com", ".well-known"));

        let ported = test_config(dir.path(), Some("https://example.com:8443"), None);
        assert!(own_did_at(
            &ported,
            "did:webvh:Q1:example.com%3A8443",
            ".well-known"
        ));
        assert!(!own_did_at(
            &ported,
            "did:webvh:Q1:example.com",
            ".well-known"
        ));

        let unserved = test_config(dir.path(), None, None);
        assert!(!own_did_at(
            &unserved,
            "did:webvh:Q1:example.com",
            ".well-known"
        ));
    }

    /// The service's own root DID, bootstrapped into `config`'s store with
    /// `signing` and `ka`, which its secret store holds; `config.toml`
    /// written naming it. Returns the DID and its log.
    async fn own_root_did(
        config: &mut AppConfig,
        signing: &Secret,
        ka: &Secret,
    ) -> (String, String) {
        use did_hosting_common::server::secret_store::{ServerSecrets, create_secret_store};
        create_secret_store(config.secrets(), config.config_path())
            .unwrap()
            .set(&ServerSecrets {
                signing_key: signing.get_private_keymultibase().unwrap(),
                key_agreement_key: ka.get_private_keymultibase().unwrap(),
                jwt_signing_key: Secret::generate_ed25519(None, None)
                    .get_private_keymultibase()
                    .unwrap(),
                vta_credential: None,
                retired: Vec::new(),
                operating_keys: Default::default(),
            })
            .await
            .unwrap();
        let store = Store::open(config.store()).await.unwrap();
        let ks = store.keyspace(KS_DIDS).unwrap();
        let result = crate::bootstrap::bootstrap_did(
            &store,
            &ks,
            signing,
            Some(ka),
            None,
            false,
            false,
            config.public_url().unwrap(),
            ".well-known",
            false,
        )
        .await
        .unwrap();
        store.persist().await.unwrap();
        config.server_did = Some(result.did_id.clone());
        std::fs::write(
            config.config_path(),
            format!("server_did = \"{}\"\n", result.did_id),
        )
        .unwrap();
        (result.did_id, result.jsonl)
    }

    /// L2 (pass 10): `recreate-did` checks the keys it would mint over before
    /// it removes anything — a revoked held key refuses with the old DID,
    /// its log and its record still in place.
    #[tokio::test]
    async fn recreate_did_refuses_a_revoked_held_key_with_nothing_removed() {
        use did_hosting_common::server::revocation::{RevokedSet, remember};
        use did_hosting_common::server::store::KS_IDENTITY;
        let dir = tempfile::tempdir().unwrap();
        let mut config = test_config(dir.path(), Some("https://example.com"), None);
        let signing = Secret::generate_ed25519(None, None);
        let ka = Secret::generate_x25519(None, None).unwrap();
        let (did, log) = own_root_did(&mut config, &signing, &ka).await;
        {
            let store = Store::open(config.store()).await.unwrap();
            remember(
                &store.keyspace(KS_IDENTITY).unwrap(),
                &RevokedSet::from_keys([signing.get_public_keymultibase().unwrap()]),
            )
            .await
            .unwrap();
            store.persist().await.unwrap();
        }

        let err = recreate_did(&config, "test", ".well-known".into(), None, false)
            .await
            .expect_err("a revoked signing key refuses");
        assert!(err.to_string().contains("revoked"), "{err}");

        let store = Store::open(config.store()).await.unwrap();
        let ks = store.keyspace(KS_DIDS).unwrap();
        assert!(ks.contains_key(did_key(".well-known")).await.unwrap());
        let kept = ks.get_raw(content_log_key(".well-known")).await.unwrap();
        assert_eq!(
            kept.as_deref(),
            Some(log.as_bytes()),
            "the log is untouched"
        );
        assert!(
            std::fs::read_to_string(config.config_path())
                .unwrap()
                .contains(&did),
            "server_did unchanged"
        );
    }

    /// A service that follows its DID document has no `mediator_did`: the DID
    /// recreated for it lists the mediator and the transports the old one
    /// did, and with nothing to take them from the command refuses, before it
    /// removes anything.
    #[tokio::test]
    async fn a_recreated_did_keeps_the_mediator_the_document_listed() {
        use did_hosting_common::server::own_messaging::{ListedMessaging, Transport};
        let mediator = "did:web:mediator.example";
        let root = || ".well-known".to_string();
        let dir = tempfile::tempdir().unwrap();
        let mut config = test_config(dir.path(), Some("https://example.com"), None);
        let signing = Secret::generate_ed25519(None, None);
        let ka = Secret::generate_x25519(None, None).unwrap();
        own_root_did(&mut config, &signing, &ka).await;
        async fn listed(config: &AppConfig) -> ListedMessaging {
            let store = Store::open(config.store()).await.unwrap();
            let ks = store.keyspace(KS_DIDS).unwrap();
            let log = ks.get_raw(content_log_key(".well-known")).await.unwrap();
            let log = String::from_utf8(log.expect("a log")).unwrap();
            let entry: serde_json::Value =
                serde_json::from_str(log.lines().last().unwrap()).unwrap();
            ListedMessaging::from_document(&entry["state"])
        }
        // Publish the document with each messaging service replaced.
        async fn list_endpoints(
            config: &AppConfig,
            signing: &Secret,
            replace: impl Fn(serde_json::Value) -> Vec<serde_json::Value>,
        ) {
            let store = Store::open(config.store()).await.unwrap();
            let dids = store.keyspace(KS_DIDS).unwrap();
            let key = content_log_key(".well-known");
            let log = dids.get_raw(key.clone()).await.unwrap().unwrap();
            let log = String::from_utf8(log).unwrap();
            let last: serde_json::Value =
                serde_json::from_str(log.lines().last().unwrap()).unwrap();
            let mut document = last["state"].clone();
            let services = document["service"].as_array_mut().unwrap();
            *services = std::mem::take(services)
                .into_iter()
                .flat_map(replace)
                .collect();
            tokio::time::sleep(std::time::Duration::from_millis(1100)).await;
            let (log, _) = did_hosting_common::server::own_did_entry::append_own_document_entry(
                &log, signing, &document,
            )
            .await
            .unwrap();
            dids.insert_raw(key, log.into_bytes()).await.unwrap();
            store.persist().await.unwrap();
        }
        let follow = |config: &mut AppConfig| {
            let written = std::fs::read_to_string(&config.config_path).unwrap();
            let written: toml::Table = toml::from_str(&written).unwrap();
            config.server_did = written["server_did"].as_str().map(str::to_string);
        };

        // The document listed none, so neither does the new one.
        recreate_did(&config, "test", root(), None, false)
            .await
            .unwrap();
        follow(&mut config);
        assert_eq!(listed(&config).await, ListedMessaging::default());

        // TSP alone, as the operator chose then.
        config.features.didcomm = Some(false);
        recreate_did(&config, "test", root(), Some(mediator.into()), false)
            .await
            .unwrap();
        follow(&mut config);
        config.features.didcomm = None;
        recreate_did(&config, "test", root(), None, false)
            .await
            .unwrap();
        follow(&mut config);
        let kept = listed(&config).await;
        assert_eq!(kept.mediator(Transport::Tsp), Some(mediator));
        assert!(!kept.transports.didcomm, "as it was listed");

        let url = Some("https://m.example".to_string());
        let refused = recreate_did(&config, "test", root(), url, false)
            .await
            .expect_err("a URL is no mediator");
        assert!(refused.to_string().contains("DID"), "{refused}");

        config.mediator_did = Some("https://m.example".into());
        let refused = recreate_did(&config, "test", root(), None, false)
            .await
            .expect_err("nor is one in the config");
        assert!(refused.to_string().contains("mediator_did"), "{refused}");
        config.mediator_did = None;

        // The document lists another mediator for each transport: neither is
        // dropped without a word.
        list_endpoints(&config, &signing, |service| {
            let mut didcomm = service.clone();
            didcomm["id"] = "#other".into();
            didcomm["type"] = "DIDCommMessaging".into();
            didcomm["serviceEndpoint"] =
                serde_json::json!([{ "uri": "did:web:other.example", "accept": ["didcomm/v2"] }]);
            vec![service, didcomm]
        })
        .await;
        let refused = recreate_did(&config, "test", root(), None, false)
            .await
            .expect_err("two mediators");
        assert!(refused.to_string().contains("other.example"), "{refused}");

        // The document lists messaging at no DID, and the service never ran.
        list_endpoints(&config, &signing, |mut service| {
            service["serviceEndpoint"] = "https://m.example".into();
            vec![service]
        })
        .await;
        let refused = recreate_did(&config, "test", root(), None, false)
            .await
            .expect_err("nothing names the mediator");
        assert!(refused.to_string().contains("--mediator"), "{refused}");
        assert!(listed(&config).await.transports.tsp, "nothing was removed");
        config.features.didcomm = Some(false);
        config.features.tsp = Some(false);
        recreate_did(&config, "test", root(), None, false)
            .await
            .expect("messaging is off on purpose");
    }

    /// L4 / L5 (pass 10): `recreate-did` remembers every revocation the old
    /// log states before deleting it, so the keys it revoked stay refused
    /// once nothing published is left to read.
    #[tokio::test]
    async fn recreate_did_remembers_the_old_logs_revocations_before_deleting_it() {
        use did_hosting_common::server::revocation::remembered;
        use did_hosting_common::server::store::KS_IDENTITY;
        let dir = tempfile::tempdir().unwrap();
        let mut config = test_config(dir.path(), Some("https://example.com"), None);
        let signing = Secret::generate_ed25519(None, None);
        let ka = Secret::generate_x25519(None, None).unwrap();
        let (did, log) = own_root_did(&mut config, &signing, &ka).await;

        // A second entry marks another key of the DID revoked.
        let revoked = Secret::generate_ed25519(None, None)
            .get_public_keymultibase()
            .unwrap();
        let last: serde_json::Value =
            serde_json::from_str(log.lines().rfind(|l| !l.trim().is_empty()).unwrap()).unwrap();
        let mut doc = last["state"].clone();
        doc["verificationMethod"]
            .as_array_mut()
            .unwrap()
            .push(serde_json::json!({
                "id": format!("{did}#key-9"), "type": "Multikey", "controller": did,
                "publicKeyMultibase": revoked, "revoked": "2026-12-24T00:00:00Z",
            }));
        let (log, _) = did_hosting_common::server::own_did_entry::append_own_document_entry(
            &log, &signing, &doc,
        )
        .await
        .unwrap();
        {
            let store = Store::open(config.store()).await.unwrap();
            store
                .keyspace(KS_DIDS)
                .unwrap()
                .insert_raw(content_log_key(".well-known"), log.into_bytes())
                .await
                .unwrap();
            assert!(
                !remembered(&store.keyspace(KS_IDENTITY).unwrap())
                    .await
                    .unwrap()
                    .contains(&revoked),
                "not remembered yet"
            );
            store.persist().await.unwrap();
        }

        recreate_did(&config, "test", ".well-known".into(), None, false)
            .await
            .unwrap();

        let store = Store::open(config.store()).await.unwrap();
        let ks = store.keyspace(KS_DIDS).unwrap();
        let new_log = String::from_utf8(
            ks.get_raw(content_log_key(".well-known"))
                .await
                .unwrap()
                .unwrap(),
        )
        .unwrap();
        assert!(
            !new_log.contains(&revoked),
            "the old log, which stated it, is gone"
        );
        assert!(
            remembered(&store.keyspace(KS_IDENTITY).unwrap())
                .await
                .unwrap()
                .contains(&revoked),
            "its revocation is remembered"
        );
    }
}
