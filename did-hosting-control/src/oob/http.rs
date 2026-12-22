//! Wallet sign-in's rows of the `control_tasks` table: their admission, the
//! outer document's envelope, and the hand-off to [`vti_oob_server`].
//!
//! The six tasks a starter or wallet sends (`request`, `claim`, `prove`,
//! `respond`, `redeem`, `cancel`) are `bound_key` rows of
//! `crate::control_tasks`, reached through `POST /api/trust-tasks` and the
//! same router and gate as every other task (`messaging::
//! route_trust_task_doc`). Their rule is `ProofRule::BoundKey(KEY_PURPOSES)`.
//! Each version [`vti_oob_server::URIS`] serves is a row; any other
//! `auth/oob/*` version is refused `unsupportedType` (`messaging::proof_rule`),
//! which is what a wallet falls back on. In order:
//!
//! 1. The gate serves them over HTTPS only, and ignores any bearer session
//!    sent with one: nothing in the family is authorised by it.
//! 2. `admit`, before any proof work: a size limit on the document
//!    ([`MAX_OOB_DOCUMENT_BYTES`], under the route's own body limit);
//!    per-address rate limits on every `auth/oob/*` document; `request` only
//!    from the portal's origin (base design 12 item 10: exactly one `Origin`
//!    header naming the portal's scheme, host and port, [`origin_is_portal`]),
//!    and then a global limit on `request`, so addresses that multiply (many
//!    hosts, or a too-broad `trusted_proxies`) still meet a ceiling.
//! 3. The gate's proof check: an Ed25519 `did:key` issuer, a proof by exactly
//!    that key for one of [`KEY_PURPOSES`], verified locally with no DID
//!    resolution (`verify_bound_key`). A refusal is rendered by `refuse` in
//!    the family's error shape. No ACL pre-filter (`K_a` and `K_b` are never
//!    in the ACL) and no shared replay cache (see `ProofRule::BoundKey`).
//! 4. `exchange`: what a Trust Task spine checks of any document, which the
//!    gate's bound-key arm does not — `recipient` is this service, the
//!    document is fresh (`issuedAt` required), and its `id` is new, recorded
//!    in the family's own accepted-id record, which a stranger's documents
//!    never share with members'. Then [`vti_oob_server::precheck`] (T21) and
//!    [`vti_oob_server::dispatch`], with the connection's facts in an
//!    [`HttpContext`]. A successful `redeem` gets the console session's
//!    bearer tokens under `ext` ([`SESSION_EXT_NAMESPACE`]), and a success
//!    `vti_oob_server` left unsigned (`request`, `redeem`) is signed for
//!    `authentication`, as every reply of this service is.

use std::net::IpAddr;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use axum::http::{HeaderMap, StatusCode, header};
use did_hosting_common::server::rate_limit::{IpRateLimiter, KeyedRateLimiter};
use did_hosting_common::server::trust_tasks::BoundKeyError;
use serde_json::Value;
use tokio_util::sync::CancellationToken;
use trust_tasks_rs::TrustTask;
use vti_common::store::KeyspaceHandle;
use vti_oob_server::HttpContext;
use vti_trust_task_server::reject::{extended_code, reject_with_code};
use vti_trust_task_server::{StoreAcceptedIds, TrustTaskOutcome};

use super::host::{ConsoleAudience, DidHostingOob};
use crate::control_tasks::SealedReply;
use crate::geoip::GeoIp;
use crate::messaging::HttpsFacts;
use crate::server::AppState;

/// The `ext` namespace the `redeem` response carries the console session's
/// tokens under. This service's session is bearer tokens, not cookies (the
/// C9 conflict, base design §10): the console reads them from here.
pub const SESSION_EXT_NAMESPACE: &str = "com.affinidi.did-hosting";

/// The proof purposes a starter's or wallet's key may sign an outer document
/// for: this console's starter signs for `authentication`, the reference
/// starter (`@openvtc/rp-sdk`) for `assertionMethod`, and the wallet's lock
/// key for `authentication`.
pub const KEY_PURPOSES: &[&str] = &["authentication", "assertionMethod"];

/// The largest `auth/oob/*` document admitted, in bytes. A `prove` or
/// `respond` carries one signed member document; nothing legitimate comes
/// near this.
pub const MAX_OOB_DOCUMENT_BYTES: usize = 32 * 1024;

/// `auth/oob/request` documents per client network per minute.
pub const REQUEST_MAX_PER_MINUTE: u64 = 20;

/// Every other `auth/oob/*` document, per client network per minute: a
/// `redeem` long poll re-sent for as long as a code is shown, and the wallet's
/// three steps.
pub const OTHER_MAX_PER_MINUTE: u64 = 120;

/// `auth/oob/request` documents per minute from every address together.
pub const GLOBAL_REQUEST_MAX_PER_MINUTE: u64 = 600;

/// How long the service's own key assurance level is believed before its DID
/// document is read again ([`OobRuntime::serves_attested_steps`]).
pub const LEVEL_TTL: Duration = Duration::from_secs(30);

/// How often ended sign-in requests and expired accepted ids are swept.
const SWEEP_INTERVAL: Duration = Duration::from_secs(60);

/// The keyspace of the sign-in request records.
const KS_REQUESTS: &str = "oob_requests";

/// The keyspace of the family's accepted document ids.
const KS_ACCEPTED: &str = "oob_accepted_ids";

/// The directory under the data directory that holds the sign-in records.
const RECORDS_DIR: &str = "oob-sign-in";

/// Where a direct call with no socket (tests) is counted.
const NO_ADDRESS: IpAddr = IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED);

/// The sign-in records: [`vti_oob_server`]'s request rows and the family's
/// accepted-id record, in a local store of their own.
///
/// [`vti_oob_server`] keeps its rows in a `vti_common` keyspace, which this
/// service's own store (fjall or DynamoDB) does not provide, so they live in a
/// small local fjall database beside it. They are ephemeral, as the in-memory
/// store before them was: a sign-in lasts minutes, the directory is emptied
/// at boot, and no request survives a restart. Like that store they are this
/// process's own, so a deployment of several control-plane instances must
/// send one sign-in's documents to one instance (they already had to).
pub struct OobRecords {
    /// Holds the database open for as long as the handles below are used.
    _store: vti_common::store::Store,
    pub(crate) requests: KeyspaceHandle,
    accepted_ks: KeyspaceHandle,
    pub(crate) accepted: StoreAcceptedIds,
}

impl OobRecords {
    fn open(data_dir: &std::path::Path) -> Result<Self, String> {
        let dir = data_dir.join(RECORDS_DIR);
        match std::fs::remove_dir_all(&dir) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(format!("could not clear {}: {e}", dir.display())),
        }
        let store = vti_common::store::Store::open(&vti_common::config::StoreConfig {
            data_dir: dir.clone(),
        })
        .map_err(|e| format!("could not open {}: {e}", dir.display()))?;
        let requests = store.keyspace(KS_REQUESTS).map_err(|e| e.to_string())?;
        let accepted_ks = store.keyspace(KS_ACCEPTED).map_err(|e| e.to_string())?;
        Ok(Self {
            _store: store,
            requests,
            accepted: StoreAcceptedIds::new(accepted_ks.clone()),
            accepted_ks,
        })
    }

    async fn sweep(&self) {
        if let Err(e) = vti_oob_server::sweep::<ConsoleAudience>(&self.requests).await {
            tracing::warn!(error = %e, "auth/oob: could not sweep ended sign-in requests");
        }
        if let Err(e) = vti_trust_task_server::accepted_store::sweep_expired(
            &self.accepted_ks,
            std::time::SystemTime::now(),
        )
        .await
        {
            tracing::warn!(error = %e, "auth/oob: could not sweep expired document ids");
        }
    }
}

/// Wallet sign-in's process-wide state: its records, its rate limiters, the
/// GeoIP database, and the service's own key assurance level.
pub struct OobRuntime {
    /// Opened on first use: `None` when wallet sign-in is not configured (no
    /// `server_did`, or a public URL that is not an https origin) or its
    /// records could not be opened.
    records: Arc<OnceLock<Option<OobRecords>>>,
    geoip: Arc<GeoIp>,
    request_limiter: IpRateLimiter,
    global_request_limiter: KeyedRateLimiter<()>,
    other_limiter: IpRateLimiter,
    /// Whether the service may serve the attested exchange, and when that was
    /// read ([`Self::serves_attested_steps`]).
    level: Mutex<Option<(Instant, bool)>>,
    /// Tests: the answer [`Self::serves_attested_steps`] gives, instead of
    /// reading the service's DID document.
    #[cfg(test)]
    pinned_level: Mutex<Option<bool>>,
}

impl Default for OobRuntime {
    fn default() -> Self {
        Self::with_geoip(Arc::new(GeoIp::disabled()))
    }
}

impl OobRuntime {
    /// A runtime that locates requests with `geoip`.
    pub fn with_geoip(geoip: Arc<GeoIp>) -> Self {
        Self {
            records: Arc::new(OnceLock::new()),
            geoip,
            request_limiter: IpRateLimiter::new(
                "auth-oob-request-per-ip",
                REQUEST_MAX_PER_MINUTE,
                60,
            ),
            global_request_limiter: KeyedRateLimiter::new(
                "auth-oob-request-global",
                GLOBAL_REQUEST_MAX_PER_MINUTE,
                60,
            ),
            other_limiter: IpRateLimiter::new("auth-oob-per-ip", OTHER_MAX_PER_MINUTE, 60),
            level: Mutex::new(None),
            #[cfg(test)]
            pinned_level: Mutex::new(None),
        }
    }

    /// The per-address limit on non-`request` documents, counted over
    /// `window_secs` instead of a minute.
    #[cfg(test)]
    pub(crate) fn with_other_window(mut self, window_secs: u64) -> Self {
        self.other_limiter =
            IpRateLimiter::new("auth-oob-per-ip", OTHER_MAX_PER_MINUTE, window_secs);
        self
    }

    /// Answer [`Self::serves_attested_steps`] with `serves` from now on.
    #[cfg(test)]
    pub(crate) fn pin_level_for_tests(&self, serves: bool) {
        *self.pinned_level.lock().unwrap_or_else(|p| p.into_inner()) = Some(serves);
    }

    /// Sweep the limiters' maps, ended sign-in requests and expired document
    /// ids until `shutdown`.
    pub fn spawn_rate_limit_gc(&self, shutdown: &CancellationToken) {
        self.request_limiter.spawn_gc(shutdown.clone());
        self.global_request_limiter.spawn_gc(shutdown.clone());
        self.other_limiter.spawn_gc(shutdown.clone());
        let records = Arc::clone(&self.records);
        let shutdown = shutdown.clone();
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(SWEEP_INTERVAL);
            loop {
                tokio::select! {
                    _ = shutdown.cancelled() => break,
                    _ = tick.tick() => {
                        if let Some(Some(r)) = records.get() {
                            r.sweep().await;
                        }
                    }
                }
            }
        });
    }

    /// The GeoIP database requests are located with.
    pub fn geoip(&self) -> &Arc<GeoIp> {
        &self.geoip
    }

    /// The sign-in records, opening them on first use; `None` when wallet
    /// sign-in is not configured here.
    pub(crate) fn records(&self, state: &AppState) -> Option<&OobRecords> {
        self.records
            .get_or_init(|| {
                state.config.server_did.as_ref()?;
                let public_url = state.config.public_url.as_deref()?;
                if portal_origin(public_url).is_none() {
                    tracing::warn!(
                        public_url,
                        "wallet sign-in (auth/oob) is off: the public URL is not an https \
                         origin, and a sign-in portal must be one"
                    );
                    return None;
                }
                match OobRecords::open(&state.config.store.data_dir) {
                    Ok(r) => Some(r),
                    Err(e) => {
                        tracing::error!(error = %e, "wallet sign-in (auth/oob) is off: its records could not be opened");
                        None
                    }
                }
            })
            .as_ref()
    }

    /// Whether this service may serve the attested exchange (`claim/0.2`,
    /// `prove/0.3`, `respond/0.3`, whose steps it signs for
    /// `assertionMethod`): only while its own DID document is at key
    /// assurance level 1. At level 2 or 3 it signs Trust Tasks with its
    /// `operational` key alone (VTI-KEY-081) and serves none of them
    /// (VTI-KEY-087).
    ///
    /// Read from the service's current DID document (its locally hosted log,
    /// else resolved), and believed for [`LEVEL_TTL`]. A document that cannot
    /// be read is an error, which refuses the attested step rather than
    /// guessing a level.
    pub async fn serves_attested_steps(&self, state: &AppState) -> Result<bool, String> {
        #[cfg(test)]
        if let Some(pinned) = *self.pinned_level.lock().unwrap_or_else(|p| p.into_inner()) {
            return Ok(pinned);
        }
        if let Some((at, serves)) = *self.level.lock().unwrap_or_else(|p| p.into_inner())
            && at.elapsed() < LEVEL_TTL
        {
            return Ok(serves);
        }
        let did = state
            .config
            .server_did
            .as_deref()
            .ok_or("server_did is not configured")?;
        let resolver = state
            .identity
            .as_deref()
            .map(|i| &i.did_resolver)
            .or(state.did_resolver.as_ref())
            .ok_or("no DID resolver to read this service's own DID document with")?;
        let document =
            did_hosting_common::server::identity::own_document(&state.store, did, resolver)
                .await
                .ok_or("this service's own DID document could not be read")?;
        let serves = !did_hosting_common::server::identity::separates_keys_by_role(&document);
        *self.level.lock().unwrap_or_else(|p| p.into_inner()) = Some((Instant::now(), serves));
        Ok(serves)
    }

    /// Forget the level read last, so the next attested step reads the DID
    /// document again: after the service's identity changed.
    pub fn forget_level(&self) {
        *self.level.lock().unwrap_or_else(|p| p.into_inner()) = None;
    }
}

/// The portal's origin (`https://host[:port]`) and host, from the public URL.
/// `None` for anything that is not an https URL with a tuple origin — an
/// opaque origin would serialise as `null`, the `Origin` of a sandboxed frame.
pub fn portal_origin(public_url: &str) -> Option<(String, String)> {
    if !did_hosting_common::did::is_sign_in_portal_url(public_url) {
        return None;
    }
    let url = url::Url::parse(public_url).ok()?;
    let host = url.host_str()?.to_string();
    let origin = url.origin();
    if !origin.is_tuple() {
        return None;
    }
    Some((origin.ascii_serialization(), host))
}

/// Exactly one `Origin` header, already in canonical form, naming `portal`.
pub fn origin_is_portal(headers: &HeaderMap, portal: &str) -> bool {
    let mut values = headers.get_all(header::ORIGIN).iter();
    let (Some(value), None) = (values.next(), values.next()) else {
        return false;
    };
    let Ok(sent) = value.to_str() else {
        return false;
    };
    if sent == "null" {
        return false;
    }
    let Ok(url) = url::Url::parse(sent) else {
        return false;
    };
    if !matches!(url.scheme(), "http" | "https") {
        return false;
    }
    let origin = url.origin();
    if !origin.is_tuple() {
        return false;
    }
    let canonical = origin.ascii_serialization();
    canonical == sent && canonical == portal
}

/// The sign-in portal's login page on the public origin.
pub fn sign_in_portal_endpoint(public_url: &str) -> Option<String> {
    let (origin, _) = portal_origin(public_url)?;
    Some(format!("{origin}/login"))
}

/// A refusal in the family's own codes (`auth/oob:<local>`), with `status`.
fn refusal(doc: &TrustTask<Value>, local: &str, message: &str, status: u16) -> SealedReply {
    let mut outcome = reject_with_code(
        doc,
        extended_code(&format!("auth/oob:{local}")),
        message,
        None,
    );
    outcome.status = StatusCode::from_u16(status).unwrap_or(StatusCode::BAD_REQUEST);
    sealed(outcome)
}

/// A framework refusal (`malformedRequest`, …) with `status`.
fn framework_refusal(
    doc: &TrustTask<Value>,
    code: &str,
    message: &str,
    status: u16,
) -> SealedReply {
    let code = serde_json::from_value(Value::String(code.into())).unwrap_or(
        trust_tasks_rs::TrustTaskCode::Standard(trust_tasks_rs::StandardCode::MalformedRequest),
    );
    let mut outcome = reject_with_code(doc, code, message, None);
    outcome.status = StatusCode::from_u16(status).unwrap_or(StatusCode::BAD_REQUEST);
    sealed(outcome)
}

/// A [`TrustTaskOutcome`] as the router's [`SealedReply`].
fn sealed(outcome: TrustTaskOutcome) -> SealedReply {
    let body = serde_json::from_slice(&outcome.body).unwrap_or(Value::Null);
    SealedReply::Document {
        status: outcome.status.as_u16(),
        body,
    }
}

const NOT_CONFIGURED: &str = "wallet sign-in is not configured on this server";

/// Admission, before the gate does any proof work: size, per-address rate,
/// and for `request` the portal origin and the global ceiling.
pub(crate) async fn admit(
    state: &AppState,
    https: &HttpsFacts<'_>,
    doc: &TrustTask<Value>,
) -> Result<(), SealedReply> {
    if state.oob.records(state).is_none() {
        return Err(SealedReply::Unavailable(NOT_CONFIGURED));
    }
    let Some((portal, _)) = state.config.public_url.as_deref().and_then(portal_origin) else {
        return Err(SealedReply::Unavailable(NOT_CONFIGURED));
    };
    if https.body_len > MAX_OOB_DOCUMENT_BYTES {
        return Err(framework_refusal(
            doc,
            "malformedRequest",
            "document too large",
            400,
        ));
    }
    let ip = https.ip.unwrap_or(NO_ADDRESS);
    // Counted by the client's network (an IPv6 client's block), as every
    // per-address limit is.
    let key = state.client_ips.key_of(ip);
    let type_uri = doc.type_uri.to_string();
    let is_request = type_uri == vti_oob_server::types::REQUEST_TYPE;
    let limiter = if is_request {
        &state.oob.request_limiter
    } else {
        &state.oob.other_limiter
    };
    if limiter.try_consume(key).is_err() {
        return Err(refusal(doc, "rateLimited", "too many requests", 429));
    }
    if is_request {
        // `request` only from the portal itself: a browser always sends
        // `Origin` on a POST, and no CORS is offered for POST, so another
        // site's page cannot open requests in this service's name.
        if !origin_is_portal(https.headers, &portal) {
            let origin: Vec<_> = https
                .headers
                .get_all(header::ORIGIN)
                .iter()
                .map(|v| {
                    String::from_utf8_lossy(v.as_bytes())
                        .chars()
                        .take(256)
                        .collect::<String>()
                })
                .take(4)
                .collect();
            tracing::warn!(
                ?origin,
                "auth/oob/request refused: not from the portal origin"
            );
            return Err(refusal(
                doc,
                "notAuthorized",
                "not from the sign-in portal",
                403,
            ));
        }
        // Counted after the origin check, so another site's page cannot
        // spend the global budget.
        if state.oob.global_request_limiter.try_consume(()).is_err() {
            return Err(refusal(
                doc,
                "rateLimited",
                "too many sign-in requests",
                429,
            ));
        }
    }
    tracing::debug!(target: "auth_oob", %ip, %type_uri, "auth/oob document admitted to its control_tasks row");
    Ok(())
}

/// The gate's refusal of a bound-key proof, in the family's codes.
pub(crate) fn refuse(
    state: &AppState,
    doc: &TrustTask<Value>,
    error: &BoundKeyError,
) -> SealedReply {
    if state.oob.records(state).is_none() {
        return SealedReply::Unavailable(NOT_CONFIGURED);
    }
    match error {
        BoundKeyError::KeyUnsupported => {
            refusal(doc, "keyUnsupported", "Ed25519 did:key only", 400)
        }
        _ => refusal(doc, "notAuthorized", "not authorized", 403),
    }
}

/// Run one admitted, proof-checked `auth/oob/*` document.
pub(crate) async fn exchange(
    state: &AppState,
    https: &HttpsFacts<'_>,
    doc: TrustTask<Value>,
) -> SealedReply {
    let Some(records) = state.oob.records(state) else {
        return SealedReply::Unavailable(NOT_CONFIGURED);
    };
    let Some(service_did) = state.config.server_did.as_deref() else {
        return SealedReply::Unavailable(NOT_CONFIGURED);
    };
    let type_uri = doc.type_uri.to_string();
    if let Some(refused) = vti_oob_server::precheck(&doc, &type_uri) {
        return sealed(refused);
    }
    // What a spine checks of every document, and the gate's bound-key arm
    // does not: addressed here, fresh, and an `id` not seen before.
    if doc.recipient.as_deref() != Some(service_did) {
        return refusal(&doc, "notAuthorized", "not addressed to this service", 403);
    }
    let host = DidHostingOob::new(state, records);
    let policy = vti_oob_server::OobHost::freshness_policy(&host);
    let now = affinidi_time::now();
    if doc.validate_freshness(now, &policy).is_err() {
        return refusal(&doc, "notAuthorized", "the document is not fresh", 403);
    }
    let claim = match records
        .accepted
        .claim(
            &doc,
            vti_trust_task_server::retain_until(&policy, &doc, now),
            now,
        )
        .await
    {
        Ok(vti_trust_task_server::Acceptance::Fresh(claim)) => claim,
        Ok(_) => {
            return refusal(&doc, "notAuthorized", "document id already used", 403);
        }
        Err(e) => {
            tracing::warn!(error = ?e, "auth/oob: the accepted-id record refused a document");
            return refusal(
                &doc,
                "rateLimited",
                "the service is busy; try again shortly",
                429,
            );
        }
    };

    let ip = https.ip.unwrap_or(NO_ADDRESS);
    let header_text = |name: header::HeaderName| {
        https
            .headers
            .get(name)
            .and_then(|v| v.to_str().ok())
            .map(str::to_string)
    };
    let ctx = HttpContext::new(
        ip,
        header_text(header::USER_AGENT),
        header_text(header::ORIGIN),
        header_text(header::HOST),
    );
    let signer = doc.issuer.clone().unwrap_or_default();
    let is_redeem = type_uri == vti_oob_server::types::REDEEM_TYPE;
    let outcome = HttpContext::scope(
        ctx,
        Box::pin(vti_oob_server::dispatch(&host, doc, &type_uri, signer)),
    )
    .await;
    claim.completed(None).await;
    let Some(outcome) = outcome else {
        // Unreachable: every row is a type `dispatch` routes.
        return SealedReply::Unavailable("this sign-in task is not served");
    };
    let mut reply = sealed(outcome);
    if let SealedReply::Document { status: 200, body } = &mut reply {
        if is_redeem
            && let Some(tokens) = host.take_issued()
            && let Some(payload) = body.get_mut("payload").and_then(Value::as_object_mut)
        {
            payload.insert(
                "ext".into(),
                serde_json::json!({ SESSION_EXT_NAMESPACE: { "tokens": tokens } }),
            );
        }
        // Every success this service sends is signed. The steps are signed by
        // `vti_oob_server` through the host; the rest (`request`, `redeem`)
        // are signed here, for `authentication`, as every other reply is
        // (VTI-KEY-081) — `redeem`'s session tokens included.
        if body.get("proof").is_none()
            && let Err(e) = vti_oob_server::OobHost::sign_step(
                &host,
                body,
                vti_oob_server::types::StepProof::Authentication,
            )
            .await
        {
            tracing::error!(error = %e, "auth/oob: could not sign a reply");
            return SealedReply::Unavailable("this service could not sign its reply");
        }
    }
    reply
}

#[cfg(test)]
pub async fn maybe_handle(
    state: &AppState,
    ip: IpAddr,
    headers: &HeaderMap,
    body: &[u8],
) -> Option<axum::response::Response> {
    let type_uri = serde_json::from_slice::<Value>(body)
        .ok()?
        .get("type")?
        .as_str()?
        .to_string();
    if !matches!(
        crate::control_tasks::proof_rule(&type_uri),
        Some(did_hosting_common::server::trust_tasks::ProofRule::BoundKey(_))
    ) {
        return None;
    }
    let response = crate::routes::trust_tasks::trust_tasks_endpoint(
        None,
        axum::extract::State(state.clone()),
        Ok(axum::extract::ConnectInfo(std::net::SocketAddr::new(ip, 0))),
        headers.clone(),
        axum::body::Bytes::copy_from_slice(body),
    )
    .await;
    Some(response.unwrap_or_else(axum::response::IntoResponse::into_response))
}
