//! Non-interactive setup driven by a `SetupRecipe` TOML file.
//!
//! Sibling to [`crate::setup`]'s interactive wizard. The recipe captures
//! every prompt the wizard would ask; this module applies it without a
//! TTY. Pairs with `--from <recipe.toml>` on the `setup` subcommand.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use did_hosting_common::server::operator_messages::WebvhServerMessages;
use did_hosting_common::server::setup_recipe::{
    EXIT_RECIPE_INVALID, ServiceKind, SetupRecipe, VtaMode, VtaSetupOutcome, active_backend,
    apply_env_overrides, back_up_config, derive_did_path, inspect_existing, load_recipe,
    print_recipe_banner, refuse_overwrite, require_service, resolve_secrets_config,
    run_uninstall_unchecked, run_vta_for_recipe, split_origin_and_did_path, to_log_format,
};
use did_hosting_common::server::store::KS_DIDS;
use did_hosting_common::server::vta_setup;
use vta_sdk::provision_client::{EphemeralSetupKey, OperatorMessages};

use crate::config::{
    AppConfig, AuthConfig, FeaturesConfig, LimitsConfig, LogConfig, LogFormat, ServerConfig,
    StatsConfig, StoreConfig, VtaConfig,
};
use crate::error::AppError;
use crate::secret_store::{ServerSecrets, create_secret_store};
use crate::setup::update_server_did_in_config;
use crate::store::Store;

/// Entry point: load + validate + apply.
pub async fn run_from_recipe(
    recipe_path: &Path,
    setup_key_file: Option<PathBuf>,
    force_reprovision: bool,
) -> Result<(), AppError> {
    let recipe = load_recipe(recipe_path).map_err(|e| {
        eprintln!("  [setup-recipe] {e}");
        AppError::Config(format!("recipe load failed: {e}"))
    })?;
    require_service(&recipe, ServiceKind::Server).map_err(|e| AppError::Config(format!("{e}")))?;
    apply_recipe(recipe, setup_key_file, force_reprovision).await
}

/// An edge is driven by its control plane and nothing else; refuse a recipe
/// without `identity.control_did` before any VTA round-trip rather than write
/// a config the server won't start on.
fn require_control_did(recipe: &SetupRecipe) -> Result<(), AppError> {
    if recipe
        .identity
        .control_did
        .as_deref()
        .is_none_or(str::is_empty)
    {
        return Err(AppError::Config(
            "the recipe sets no identity.control_did. did-hosting-server is an edge a control \
             plane drives; for a single-host deployment use did-hosting-daemon"
                .into(),
        ));
    }
    Ok(())
}

/// Apply an already-loaded recipe. Split out so the future
/// `--non-interactive` shortcut (which builds a recipe in-memory) can
/// reuse this path.
pub async fn apply_recipe(
    mut recipe: SetupRecipe,
    setup_key_file: Option<PathBuf>,
    force_reprovision: bool,
) -> Result<(), AppError> {
    apply_env_overrides(&mut recipe);
    print_recipe_banner("did-hosting-server", &recipe);

    require_control_did(&recipe)?;

    // Reprovision scan happens BEFORE any VTA round-trip so we don't
    // burn an enrolled setup DID on an install that's going to refuse.
    let secrets_config = resolve_secrets_config(&recipe, "did-hosting-server-secrets", "webvh");
    let scan = inspect_existing(&secrets_config, &recipe.output.config_path).await;
    if scan.is_provisioned() && !force_reprovision && !recipe.reprovision.force {
        let err = refuse_overwrite(&recipe.output.config_path, &scan);
        return Err(err);
    }

    // Back up an existing config.toml before we overwrite it. The
    // backend secrets get rotated below — the backup gives the operator
    // a recoverable view of the previous wiring.
    if recipe.output.config_path.exists() {
        back_up_config(&recipe.output.config_path)
            .map_err(|e| AppError::Config(format!("config backup failed: {e}")))?;
    }

    // Online needs --setup-key-file; phase 1 is a separate subcommand.
    let setup_key = match (recipe.deployment.vta_mode, setup_key_file.as_deref()) {
        (VtaMode::Online, Some(path)) => Some(
            EphemeralSetupKey::load_from(path)
                .map_err(|e| AppError::Config(format!("load setup key: {e}")))?,
        ),
        (VtaMode::Online, None) => {
            return Err(AppError::Config(
                "online vta_mode requires --setup-key-file <path>. Run \
                 `did-hosting-server setup --setup-key-out <path>` first to mint and \
                 enrol an ephemeral did:key."
                    .into(),
            ));
        }
        _ => None,
    };

    // Resolve the offline-complete bootstrap seed up-front so we can
    // fail fast if it's missing.
    let offline_complete_seed = if recipe.deployment.vta_mode == VtaMode::OfflineComplete {
        let store = did_hosting_common::server::secret_store::create_secret_store(
            &secrets_config,
            &recipe.output.config_path,
        )?;
        store.get_bootstrap_seed().await?
    } else {
        None
    };

    let messages: Arc<dyn OperatorMessages> = Arc::new(WebvhServerMessages);

    // One ask packages the server's own DID for both online and
    // offline-prepare. `public_url` carries the DID path in its
    // path component, so split it back out and let the builder fold it in.
    let public_url_owned = recipe
        .identity
        .public_url
        .clone()
        .unwrap_or_default()
        .trim_end_matches('/')
        .to_string();
    let context_id = recipe
        .vta
        .context_id
        .clone()
        .unwrap_or_else(|| "webvh".to_string());
    let (origin, did_path) = split_origin_and_did_path(&public_url_owned);
    // The server's own DID advertises its messaging transport(s) when the
    // recipe configures a mediator — matching the control / daemon recipes —
    // and stays HTTP-only otherwise.
    let transport = recipe.identity.transport_selection()?;
    let ask = matches!(
        recipe.deployment.vta_mode,
        VtaMode::Online | VtaMode::OfflinePrepare
    )
    .then(|| {
        let shape = vta_setup::WebvhDidShape::Hosted {
            origin: &origin,
            did_path: &did_path,
            mediator_did: recipe.identity.mediator_did.as_deref(),
            transport,
            remote: None,
        };
        vta_setup::serve_own_log(vta_setup::build_webvh_provision_ask(
            &context_id,
            &shape,
            Some(&format!("did-hosting-server setup — {context_id}")),
        ))
    });

    let outcome =
        run_vta_for_recipe(&recipe, ask, messages, setup_key, offline_complete_seed).await?;
    let context = outcome.context();

    // Three terminal shapes: online, offline-complete, or offline-prepare.
    // Server has no self-managed mode (rejected by recipe validation).
    let (
        server_did,
        signing_priv,
        ka_priv,
        operating_keys,
        vta_did_persisted,
        vta_url,
        vta_credential_b64,
        log_entry,
    ) = match outcome {
        VtaSetupOutcome::Online(o) => (
            o.integration_did,
            o.integration_signing_key_mb,
            o.integration_ka_key_mb,
            o.integration_operating_keys,
            Some(o.vta_did),
            o.vta_url,
            Some(o.vta_credential_b64),
            o.did_log_entry,
        ),
        VtaSetupOutcome::Offline(o) => (
            o.did,
            o.signing_key_multibase,
            o.key_agreement_multibase,
            o.operating_keys,
            Some(o.vta_did),
            o.vta_url,
            None,
            o.log_entry,
        ),
        VtaSetupOutcome::OfflinePreparedOnly(info) => {
            persist_offline_prepare(&recipe, &info, &secrets_config).await?;
            return Ok(());
        }
        VtaSetupOutcome::SelfManaged(_) => {
            // Recipe validation rejects this for non-daemon services,
            // but be loud if a future code change accidentally allows it.
            return Err(AppError::Config(
                "self-managed mode is not supported for did-hosting-server".into(),
            ));
        }
    };

    // `ServerSecrets` carries a `jwt_signing_key` for every service alike;
    // this edge has no JWT-based session auth to sign with it (deleted along
    // with the rest of its REST management surface), so it is only ever
    // generated, never read back.
    let jwt_signing_key = did_hosting_common::server::vta_setup::generate_ed25519_multibase();

    let host = recipe
        .server
        .host
        .clone()
        .unwrap_or_else(|| "0.0.0.0".to_string());
    let port = recipe
        .server
        .port
        .unwrap_or_else(|| SetupRecipe::default_port(ServiceKind::Server));
    let log_level = recipe
        .server
        .log_level
        .clone()
        .unwrap_or_else(|| "info".to_string());
    let log_format = recipe
        .server
        .log_format
        .map(to_log_format)
        .map(|f| match f {
            did_hosting_common::server::config::LogFormat::Text => LogFormat::Text,
            did_hosting_common::server::config::LogFormat::Json => LogFormat::Json,
        })
        .unwrap_or(LogFormat::Text);
    let data_dir = recipe
        .server
        .data_dir
        .clone()
        .unwrap_or_else(|| SetupRecipe::default_data_dir(ServiceKind::Server));

    let (didcomm, tsp) = recipe.identity.transport_flags()?;
    let (didcomm, tsp) =
        did_hosting_common::server::config::FeaturesConfig::transport_choice(didcomm, tsp);
    let config = AppConfig {
        features: FeaturesConfig {
            didcomm,
            tsp,
            http_listener: false,
            ..Default::default()
        },
        server_did: Some(server_did.clone()),
        mediator_did: did_hosting_common::server::vta_setup::configured_mediator(
            &server_did,
            recipe.identity.mediator_did.as_deref(),
        ),
        public_url: Some(public_url_owned.clone()),
        server: ServerConfig {
            host,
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
        store: StoreConfig {
            data_dir,
            ..StoreConfig::default()
        },
        fjall: Default::default(),
        auth: AuthConfig::default(),
        hosting: crate::config::HostingConfig::default(),
        secrets: secrets_config.clone(),
        limits: LimitsConfig::default(),
        replication: Default::default(),
        control_did: recipe.identity.control_did.clone(),
        vta: VtaConfig {
            url: vta_url,
            did: vta_did_persisted,
            // Written once the VTA confirms it.
            context_id: None,
        },
        stats: StatsConfig::default(),
        identity: Default::default(),
        replay: Default::default(),
        config_path: recipe.output.config_path.clone(),
    };

    if let Some(parent) = recipe.output.config_path.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent)?;
    }
    std::fs::write(
        &recipe.output.config_path,
        toml::to_string_pretty(&config)
            .map_err(|e| AppError::Config(format!("toml encode: {e}")))?,
    )?;
    eprintln!(
        "  [setup-recipe] config written to {}",
        recipe.output.config_path.display()
    );

    let server_secrets = ServerSecrets {
        signing_key: signing_priv,
        key_agreement_key: ka_priv,
        jwt_signing_key,
        vta_credential: vta_credential_b64,
        retired: Vec::new(),
        operating_keys: operating_keys.into(),
    };
    let secret_store = create_secret_store(&config)?;
    secret_store.set(&server_secrets).await?;
    eprintln!(
        "  [setup-recipe] secrets stored in {:?} backend",
        active_backend(&recipe)
    );

    // Drop the now-spent offline seed (if any) — phase 2 is done.
    if recipe.deployment.vta_mode == VtaMode::OfflineComplete {
        let post = did_hosting_common::server::secret_store::create_secret_store(
            &secrets_config,
            &recipe.output.config_path,
        )?;
        if let Err(e) = post.clear_bootstrap_seed().await {
            eprintln!("  Warning: failed to clear bootstrap seed: {e}");
        }
    }

    // Import the server's own DID into the local store.
    if let Some(log_entry) = log_entry.as_deref() {
        let did_path = derive_did_path(&public_url_owned);
        let store = Store::open(&config.store).await?;
        let dids_ks = store.keyspace(KS_DIDS)?;
        // Fails setup rather than warning (Keyring VTI-17): a warning here let a
        // moved service report success while serving its old DID.
        let did_id =
            match crate::bootstrap::import_own_did(&store, &dids_ks, &did_path, log_entry).await? {
                crate::bootstrap::OwnDidImport::Imported(result) => {
                    eprintln!(
                        "  [setup-recipe] server DID imported at '{did_path}' (scid={})",
                        result.scid
                    );
                    result.did_id
                }
                crate::bootstrap::OwnDidImport::AlreadyPresent { did_id } => {
                    eprintln!("  [setup-recipe] server DID already present at '{did_path}'");
                    did_id
                }
                crate::bootstrap::OwnDidImport::HeldByAnother { existing, minted } => {
                    return Err(AppError::Config(crate::bootstrap::stale_own_did_message(
                        "did-hosting-server",
                        &did_path,
                        existing.as_deref(),
                        &minted,
                    )));
                }
            };
        update_server_did_in_config(&recipe.output.config_path, &did_id)
            .map_err(|e| AppError::Config(format!("update server_did: {e}")))?;
    }

    if let Some(context) = context {
        context.record(&recipe.output.config_path).await;
    }

    eprintln!();
    eprintln!("  [setup-recipe] setup complete");
    eprintln!();
    eprintln!("  Server DID:        {server_did}");
    eprintln!(
        "  Next: did-hosting-server --config {}",
        recipe.output.config_path.display()
    );
    eprintln!();

    Ok(())
}

/// Phase 1 of the offline flow: the bootstrap request was written by
/// `run_vta_for_recipe`; we persist the ephemeral seed in the configured
/// secret backend so phase 2 can open the sealed response, then print
/// operator-facing next-steps.
///
/// Phase 2 is driven by re-running the wizard with the SAME recipe file
/// edited to `vta_mode = "offline-complete"` and `[vta].bundle_path` /
/// `[vta].expect_digest` filled in. The seed comes back out of the same
/// secret backend automatically.
async fn persist_offline_prepare(
    recipe: &SetupRecipe,
    info: &did_hosting_common::server::setup_recipe::OfflinePreparedInfo,
    secrets_config: &did_hosting_common::server::config::SecretsConfig,
) -> Result<(), AppError> {
    let store = did_hosting_common::server::secret_store::create_secret_store(
        secrets_config,
        &recipe.output.config_path,
    )?;
    store.set_bootstrap_seed(&info.seed, info.suite).await?;
    print_offline_prepare_recap("did-hosting-server", recipe, info);
    Ok(())
}

/// Stable, scriptable next-steps recap for offline-prepare. CI scripts
/// can grep for `[setup-recipe:offline-prepare]` to confirm phase 1
/// succeeded and pick up the printed values.
fn print_offline_prepare_recap(
    binary: &str,
    recipe: &SetupRecipe,
    info: &did_hosting_common::server::setup_recipe::OfflinePreparedInfo,
) {
    eprintln!();
    eprintln!("  [setup-recipe:offline-prepare] phase 1 complete");
    eprintln!(
        "  [setup-recipe:offline-prepare] request_path = {}",
        info.request_path.display()
    );
    eprintln!(
        "  [setup-recipe:offline-prepare] client_did   = {}",
        info.client_did
    );
    eprintln!(
        "  [setup-recipe:offline-prepare] nonce        = {}",
        info.nonce
    );
    eprintln!("  [setup-recipe:offline-prepare] seed stored in configured secret backend");
    eprintln!();
    eprintln!("  Next steps:");
    eprintln!(
        "    1. Ferry {} to your VTA admin.",
        info.request_path.display()
    );
    eprintln!("    2. Ask them to seal the response:");
    eprintln!(
        "         vta bootstrap provision-integration --request <request-file> \\\n           --out <bundle-file>"
    );
    eprintln!("       and to communicate the SHA-256 digest out-of-band.");
    eprintln!(
        "    3. Edit your recipe ({}):",
        recipe.output.config_path.display()
    );
    eprintln!("         - set [deployment].vta_mode = \"offline-complete\"");
    eprintln!("         - set [vta].bundle_path    = \"<bundle-path>\"");
    eprintln!("         - set [vta].expect_digest  = \"<hex-digest>\"");
    eprintln!("    4. Re-run phase 2 (no TTY required):");
    eprintln!("         {binary} setup --from <recipe>");
    eprintln!();
}

/// Uninstall: list did-hosting-server-managed entries, prompt for typed DELETE,
/// remove them. `yes` skips the prompt (CI). Returns true on completion.
pub async fn run_uninstall(config_path: &Path, yes: bool) -> Result<(), AppError> {
    // Load just enough config to find the secret backend.
    let config = AppConfig::load(Some(config_path.to_path_buf())).map_err(|e| {
        AppError::Config(format!(
            "failed to load {} for uninstall: {e}",
            config_path.display()
        ))
    })?;

    if !yes {
        let confirmed =
            did_hosting_common::server::setup_recipe::prompt_uninstall_confirmation(config_path)?;
        if !confirmed {
            eprintln!("  Aborted (DELETE not entered).");
            return Ok(());
        }
    }

    let report = run_uninstall_unchecked(&config.secrets, config_path, &[]).await?;

    eprintln!();
    eprintln!("  Uninstall complete:");
    eprintln!("    secrets cleared:        {}", report.secrets_cleared);
    eprintln!("    bootstrap seed cleared: {}", report.seed_cleared);
    for f in &report.files_removed {
        eprintln!("    removed file:           {}", f.display());
    }
    eprintln!();
    Ok(())
}

/// Map an [`AppError`] from any recipe / uninstall flow to the documented
/// exit code. Generic errors map to 1.
pub fn map_exit_code(err: &AppError) -> i32 {
    let msg = err.to_string();
    if msg.contains("refusing to overwrite") {
        did_hosting_common::server::setup_recipe::EXIT_REPROVISION_REFUSED
    } else if msg.contains("VTA provision") || msg.contains("post-auth") {
        did_hosting_common::server::setup_recipe::EXIT_VTA_POST_AUTH
    } else if msg.contains("recipe") && (msg.contains("invalid") || msg.contains("missing")) {
        EXIT_RECIPE_INVALID
    } else {
        1
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The shipped server recipe must pass every check `setup --from` runs
    /// before it talks to a VTA: the shared load + validate, the service kind,
    /// and the edge's own `identity.control_did` requirement. A recipe the
    /// README tells operators to run must not be refused as shipped.
    #[test]
    fn shipped_server_recipe_passes_the_pre_vta_checks() {
        let path = Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .expect("workspace root")
            .join("examples/did-hosting-server-build.toml");
        let recipe = load_recipe(&path).expect("example loads and validates");
        require_service(&recipe, ServiceKind::Server).expect("targets the server");
        require_control_did(&recipe).expect("example sets identity.control_did");
    }

    #[test]
    fn recipe_without_control_did_is_refused() {
        let path = Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .expect("workspace root")
            .join("examples/did-hosting-server-build.toml");
        let mut recipe = load_recipe(&path).expect("example loads");
        recipe.identity.control_did = None;
        assert!(require_control_did(&recipe).is_err());
        recipe.identity.control_did = Some(String::new());
        assert!(require_control_did(&recipe).is_err());
    }
}
