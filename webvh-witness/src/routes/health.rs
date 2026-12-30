//! `GET /api/health`: the unauthenticated health check (not liveness: a
//! degraded service answers `503` until the cause is fixed, which a restart
//! does not do; liveness is `/livez`).

use axum::Json;
use axum::http::StatusCode;
use did_hosting_common::server::identity::ServiceIdentity;
use serde::Serialize;

#[derive(Serialize)]
pub struct HealthResponse {
    pub status: &'static str,
    pub version: &'static str,
    /// Where the config overrules the service's own DID document, as codes
    /// (`ServiceIdentity::health_warnings`); absent when nowhere. The service
    /// is healthy all the same.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<&'static str>,
}

/// `503 degraded` while signing is suspended because the DID log revokes
/// the witness's current key, while its key-agreement key is missing, or
/// when a `server_did` is configured (`did_configured`) but no identity
/// loaded ([`ServiceIdentity::healthy`]).
pub async fn health(
    identity: Option<&ServiceIdentity>,
    did_configured: bool,
) -> (StatusCode, Json<HealthResponse>) {
    let ok = ServiceIdentity::healthy(identity, did_configured);
    (
        if ok {
            StatusCode::OK
        } else {
            StatusCode::SERVICE_UNAVAILABLE
        },
        Json(HealthResponse {
            status: if ok { "ok" } else { "degraded" },
            version: env!("CARGO_PKG_VERSION"),
            warnings: did_hosting_common::server::identity::ServiceIdentity::health_warnings(
                identity,
            ),
        }),
    )
}

/// `GET /livez` and `GET /readyz` (see [`did_hosting_common::server::probes`]):
/// readiness is the witness store, read through the keyspace its proofs come
/// from. Merged beside `/api/health`, after the router's layers.
pub fn probe_routes(state: &crate::server::AppState) -> axum::Router {
    did_hosting_common::server::probes::router(
        did_hosting_common::server::probes::ReadinessProbe::new(state.witnesses_ks.clone())
            .with_identity(
                ServiceIdentity::operating_check(
                    state.identity.clone(),
                    state.config.server_did.is_some(),
                ),
                false,
            ),
    )
}
