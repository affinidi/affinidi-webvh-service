//! `GET /api/health`: health and version (not liveness: a degraded service
//! answers `503` until the cause is fixed, which a restart does not do;
//! liveness is `/livez`).

use axum::Json;
use axum::extract::State;
use axum::http::StatusCode;
use serde::Serialize;

use crate::server::AppState;

#[derive(Serialize)]
pub struct HealthResponse {
    pub status: &'static str,
    pub service: &'static str,
    pub version: &'static str,
    /// Where the config overrules the service's own DID document, as codes
    /// (`ServiceIdentity::health_warnings`); absent when nowhere. The service
    /// is healthy all the same.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<&'static str>,
}

/// Unauthenticated health: the own-DID local-resolution check and the
/// service identity's ([`did_hosting_common::server::identity::ServiceIdentity::healthy`]). Deliberately
/// generic — no configuration or DID detail — but it must not claim
/// healthy while the service's own DID isn't being served locally (Keyring
/// VTI-17): see [`did_hosting_common::server::health::own_did_served_locally`].
pub async fn health(State(state): State<AppState>) -> (StatusCode, Json<HealthResponse>) {
    let ok = did_hosting_common::server::health::own_did_served_locally(
        &state.dids_ks,
        state.config.server_did.as_deref(),
    )
    .await
        && did_hosting_common::server::identity::ServiceIdentity::healthy(
            state.identity.as_deref(),
            state.config.server_did.is_some(),
        );

    let status = if ok {
        StatusCode::OK
    } else {
        StatusCode::SERVICE_UNAVAILABLE
    };
    (
        status,
        Json(HealthResponse {
            status: if ok { "ok" } else { "degraded" },
            service: "did-hosting-control",
            version: env!("CARGO_PKG_VERSION"),
            warnings: did_hosting_common::server::identity::ServiceIdentity::health_warnings(
                state.identity.as_deref(),
            ),
        }),
    )
}

/// The control plane's `/readyz` check: its store, and whether it can sign
/// (without that it refuses every Trust Task). Its
/// `/api/health` own-DID check is about whether DID resolution serves the
/// right identity, and a standalone control plane serves no resolution, so
/// it is not a reason to stop sending it management traffic.
pub fn readiness_probe(state: &AppState) -> did_hosting_common::server::probes::ReadinessProbe {
    did_hosting_common::server::probes::ReadinessProbe::new(state.dids_ks.clone()).with_identity(
        did_hosting_common::server::identity::ServiceIdentity::operating_check(
            state.identity.clone(),
            state.config.server_did.is_some(),
        ),
        false,
    )
}

/// `GET /livez` and `GET /readyz` (see [`did_hosting_common::server::probes`]),
/// merged after the router's layers so they sit outside request tracing.
pub fn probe_routes(state: &AppState) -> axum::Router {
    did_hosting_common::server::probes::router(readiness_probe(state))
}
