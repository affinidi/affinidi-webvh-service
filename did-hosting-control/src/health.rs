//! Health check diagnostic for `did-hosting-control health`.

use std::error::Error;
use std::path::PathBuf;

use did_hosting_common::server::health::{self, HealthReport};

use crate::config::AppConfig;
use did_hosting_common::server::store::KS_DIDS;

/// Run every check and return what they found. A config that does not load
/// is an error: nothing else can be checked without it.
pub async fn run_health(config_path: Option<PathBuf>) -> Result<HealthReport, Box<dyn Error>> {
    let mut report = HealthReport::new();
    health::header("did-hosting-control", env!("CARGO_PKG_VERSION"));

    // ── Configuration ──────────────────────────────────────────────
    health::section("Configuration");
    let config = AppConfig::load(config_path)
        .map_err(|e| -> Box<dyn Error> { format!("config load failed: {e}").into() })?;
    health::check_config_loaded(&config.config_path);
    health::check_value("public_url", &config.public_url);
    health::check_value("server_did", &config.server_did);
    health::check_value("did_hosting_url", &config.did_hosting_url);

    // ── Compile Features ───────────────────────────────────────────
    health::section("Compile Features");
    health::print_feature("store-fjall", cfg!(feature = "store-fjall"));
    health::print_feature("store-redis", cfg!(feature = "store-redis"));
    health::print_feature("store-dynamodb", cfg!(feature = "store-dynamodb"));
    health::print_feature("store-firestore", cfg!(feature = "store-firestore"));
    health::print_feature("store-cosmosdb", cfg!(feature = "store-cosmosdb"));
    health::print_feature("keyring", cfg!(feature = "keyring"));
    health::print_feature("aws-secrets", cfg!(feature = "aws-secrets"));
    health::print_feature("gcp-secrets", cfg!(feature = "gcp-secrets"));
    health::print_feature("ui", cfg!(feature = "ui"));

    // ── Secrets ────────────────────────────────────────────────────
    health::section("Secrets");
    health::check_secrets(&mut report, &config.secrets, &config.config_path).await;

    // ── Store ──────────────────────────────────────────────────────
    health::section("Store");
    let store = health::check_store(&mut report, &config.store).await;
    let own_did = match (&store, config.server_did.as_deref()) {
        (Some(store), Some(did)) => match store.keyspace(KS_DIDS) {
            Ok(dids_ks) => health::own_did_stored(&dids_ks, did).await,
            Err(_) => health::OwnDidStored::No,
        },
        _ => health::OwnDidStored::No,
    };

    // ── DID Resolution ─────────────────────────────────────────────
    if let Some(ref did) = config.server_did {
        health::section("DID Resolution");
        health::check_own_did(
            &mut report,
            did,
            own_did,
            (&config.server.host, config.server.port),
            &config.features,
            config.mediator_did.as_deref(),
        )
        .await;
    }
    health::check_key_pull(&mut report, &config.identity, &config.vta);

    // ── DID Hosting Connectivity ───────────────────────────────────
    if let Some(ref url) = config.did_hosting_url {
        health::section("DID Hosting Connectivity");
        let health_url = format!("{url}/health");
        health::check_url_reachable(&mut report, "DID hosting reachable", &health_url).await;
    }

    Ok(report)
}
