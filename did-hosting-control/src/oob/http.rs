//! Wallet sign-in's rows of the `control_tasks` table: their admission, the
//! outer document's envelope, and the hand-off to [`vti_oob_server`].
//!
//! The six tasks a starter or wallet sends (`request`, `claim`, `prove`,
//! `respond`, `redeem`, `cancel`) are `bound_key` rows of
//! `crate::control_tasks`, reached through `POST /api/trust-tasks` and the
//! same router and gate as every other task (`messaging::
//! route_trust_task_doc`). Their rule is `ProofRule::BoundKey(KEY_PURPOSES)`.
//! Each version [`vti_oob_server::URIS`] serves is a row; any other `auth/oob/*`
//! version is refused `unsupportedType` (`messaging::proof_rule`), which is
//! what a wallet falls back on. In order:
//!
//! 1. The gate serves them over HTTPS only, and ignores any bearer session
//!    sent with one: nothing in the family is authorised by it.
//! 2. `admit`, before any proof work: a size limit on the document
//!    ([`MAX_OOB_DOCUMENT_BYTES`], under the route's own body limit);
//!    per-address rate limits on every `auth/oob/*` document; `request` only
//!    from the portal's origin (base design 12 item 10: exactly one `Origin`
//!    header naming the portal's scheme, host and port, [`origin_is_portal`]),
//!    and then a global limit on `request`, so addresses that multiply (many
//!    hosts, or a too-broad `trusted_proxies`) still meet a ceiling. Every
//!    other document meets a global ceiling here too, after one lookup of the
//!    request it names: [`GLOBAL_LIVE_MAX_PER_MINUTE`] for a request this
//!    service holds, [`GLOBAL_OTHER_MAX_PER_MINUTE`] for the rest. So every
//!    proof check is under a global ceiling. The lookup's answer is handed to
//!    `exchange` (`HttpsFacts::admitted`), never repeated.
//! 3. The gate's proof check: an Ed25519 `did:key` issuer, a proof by exactly
//!    that key for one of [`KEY_PURPOSES`], verified locally with no DID
//!    resolution (`verify_bound_key`). A refusal is rendered by `refuse` in
//!    the family's error shape. No ACL pre-filter (`K_a` and `K_b` are never
//!    in the ACL) and no shared replay cache (see `ProofRule::BoundKey`).
//! 4. `exchange`: what a Trust Task spine checks of any document, which the
//!    gate's bound-key arm does not — `recipient` is this service, the
//!    document is fresh (`issuedAt` required, at most five minutes old:
//!    `OobHost::freshness_policy`), and its `id` is new, recorded in the
//!    family's own accepted-id record, which a stranger's documents never
//!    share with members'. An `id` is recorded only for a `request`, or for a
//!    document about a request that exists (at most [`MAX_IDS_PER_REQUEST`]
//!    per request, spent where it is recorded and given back when it is not;
//!    a `redeem` refused a poll slot is refused before either), and the
//!    record holds at most
//!    [`MAX_ACCEPTED_IDS`] rows, refusing (retryably) past that rather than
//!    growing. Global ceilings hold open requests ([`MAX_OPEN_REQUESTS`]) and
//!    open `redeem` polls ([`MAX_OPEN_POLLS`]); the crate's own per-address
//!    caps count the client's network (`client_ips.key_of`, an IPv6
//!    client's block), as every per-address limit here does. Then
//!    [`vti_oob_server::precheck`] (T21) and [`vti_oob_server::dispatch`],
//!    with the connection's facts in an [`HttpContext`]. A completed
//!    `redeem` puts the console session into cookies (`crate::console`) and
//!    describes it under `ext` ([`SESSION_EXT_NAMESPACE`]); `redeem/0.7`'s `{ state }` answer to a
//!    declined or cancelled request gets none. What `vti_oob_server` left
//!    unsigned (`request`, `redeem`, and `redeem/0.7`'s 202 "not yet") is
//!    signed for `authentication`, as every reply of this service is. A
//!    `redeem` whose session cannot be handed over, because its reply is no
//!    completed sign-in or cannot be signed, ends that session.
//!
//! A refused `prove` is held to `vti_oob_server`'s two-second floor
//! (`OobHost::prove_refusal_floor`, T15), the VTC's value; over HTTPS the
//! wait holds only the caller's own connection.

use std::net::IpAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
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

/// The `ext` namespace a sign-in's response carries the console
/// session under: who signed in and until when. The tokens are in `HttpOnly`
/// cookies (`crate::console`), never in a `redeem` answer (service item 5 of
/// its specification).
pub const SESSION_EXT_NAMESPACE: &str = "com.affinidi.did-hosting";

/// Whether `type_uri` is a served version of `redeem`: each is a poll, and may
/// complete a sign-in.
pub(crate) fn is_redeem(type_uri: &str) -> bool {
    [
        vti_oob_server::types::REDEEM_TYPE,
        vti_oob_server::types::REDEEM_V0_7_TYPE,
    ]
    .contains(&type_uri)
}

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

/// Every other `auth/oob/*` document that names no request this service
/// holds, per minute from every address together: junk, and nothing a
/// wallet in a real sign-in sends.
pub const GLOBAL_OTHER_MAX_PER_MINUTE: u64 = 6_000;

/// Every other `auth/oob/*` document that names a request this service holds,
/// per minute from every address together: real wallet steps and polls, on a
/// budget documents naming no request cannot spend.
pub const GLOBAL_LIVE_MAX_PER_MINUTE: u64 = 12_000;

/// The most document ids recorded for one sign-in request: its wallet steps
/// (`claim`, a fallback `claim`, `prove`, `respond`, `cancel`) and its
/// starter's `redeem` polls (one per 25-second hold across the four minutes a
/// request is open, with room for retries). Past it the request's documents
/// are refused, rate limited, without being recorded, so no one request can
/// fill the record.
pub const MAX_IDS_PER_REQUEST: u32 = 24;

/// How long an id may stay in the record, at most, counted generously: the
/// five-minute window, a future-dated `issuedAt` within the clock skew, the
/// skew again on the retention, and a sweep interval before it is dropped.
const ID_RETENTION_BOUND_SECS: u64 = 300 + 60 + 60 + 60 + 60;

/// The most sign-in request records held at once (open, and ended ones kept
/// for their retention); a `request` past it is refused as rate limited.
pub const MAX_OPEN_REQUESTS: usize = 10_000;

/// The most `redeem` long polls held open at once, from every address.
pub const MAX_OPEN_POLLS: usize = 1_000;

/// The most document ids the accepted-id record holds. With the five-minute
/// window and the global ceilings it is never reached in honest use; past it
/// a document is refused as `unavailable` (retryable), never admitted
/// unrecorded and never recorded beyond it.
pub const MAX_ACCEPTED_IDS: usize = 250_000;

// The disk bound: every id recorded spends the `request` or the live budget,
// and stays at most `ID_RETENTION_BOUND_SECS`, so the record cannot hold more
// than the two budgets over that time — kept under half the cap.
const _: () = assert!(
    ((GLOBAL_LIVE_MAX_PER_MINUTE + GLOBAL_REQUEST_MAX_PER_MINUTE) * ID_RETENTION_BOUND_SECS / 60)
        as usize
        * 2
        < MAX_ACCEPTED_IDS
);

/// How long the service's own key assurance level is believed before its DID
/// document is read again ([`OobRuntime::serves_attested_steps`]).
pub const LEVEL_TTL: Duration = Duration::from_secs(30);

/// How often ended sign-in requests and expired accepted ids are swept.
const SWEEP_INTERVAL: Duration = Duration::from_secs(60);

/// The keyspace of the sign-in request records.
const KS_REQUESTS: &str = "oob_requests";

/// The keyspace of the family's accepted document ids.
const KS_ACCEPTED: &str = "oob_accepted_ids";

/// The key prefix of an accepted id's row in `StoreAcceptedIds` (its expiry
/// index rows sit beside them under another prefix): what the record's rows
/// are counted by.
const ACCEPTED_ROW_PREFIX: &[u8] = b"accepted:";

/// The directory under the data directory that holds the sign-in records.
const RECORDS_DIR: &str = "oob-sign-in";

/// The lock file beside it: held by the one process that owns the records, so
/// a second process on the same data directory fails to start rather than
/// wiping a store in use.
const RECORDS_LOCK: &str = "oob-sign-in.lock";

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
/// process's own — held under a lock file, so a second process on the same
/// data directory refuses to start — and so wallet sign-in needs a single
/// control-plane replica (docs/operations.md).
pub struct OobRecords {
    /// Holds the database open for as long as the handles below are used.
    _store: vti_common::store::Store,
    /// Holds the records' lock for this process's lifetime.
    _lock: std::fs::File,
    pub(crate) requests: KeyspaceHandle,
    accepted_ks: KeyspaceHandle,
    pub(crate) accepted: StoreAcceptedIds,
    /// The accepted-id record's rows: counted up as ids are recorded,
    /// recounted from the record at every sweep.
    accepted_rows: AtomicUsize,
    /// Ids recorded per sign-in request ([`MAX_IDS_PER_REQUEST`]), and when
    /// the request was first seen; dropped by the sweep once the request can
    /// no longer be open nor its ids retained.
    per_request: Mutex<std::collections::HashMap<String, (u32, Instant)>>,
}

impl OobRecords {
    /// Take the lock, empty the directory and open the records. Blocking.
    fn open(data_dir: &std::path::Path) -> Result<Self, String> {
        std::fs::create_dir_all(data_dir)
            .map_err(|e| format!("could not create {}: {e}", data_dir.display()))?;
        let lock_path = data_dir.join(RECORDS_LOCK);
        let lock = std::fs::OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .open(&lock_path)
            .map_err(|e| format!("could not open {}: {e}", lock_path.display()))?;
        lock.try_lock().map_err(|e| {
            format!(
                "another process holds {} ({e}): wallet sign-in keeps its records per process, \
                 so one data directory serves one control-plane process",
                lock_path.display()
            )
        })?;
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
            _lock: lock,
            requests,
            accepted: StoreAcceptedIds::new(accepted_ks.clone()),
            accepted_ks,
            accepted_rows: AtomicUsize::new(0),
            per_request: Mutex::new(std::collections::HashMap::new()),
        })
    }

    /// Tests: count `n` more rows in the accepted-id record than it holds.
    #[cfg(test)]
    pub(crate) fn pretend_accepted_rows(&self, n: usize) {
        self.accepted_rows.store(n, Ordering::Relaxed);
    }

    /// Tests: the rows the accepted-id record holds.
    #[cfg(test)]
    pub(crate) async fn accepted_rows_now(&self) -> usize {
        self.accepted_ks
            .prefix_keys(ACCEPTED_ROW_PREFIX)
            .await
            .map(|k| k.len())
            .unwrap_or(0)
    }

    /// The request records held now.
    async fn request_rows(&self) -> Result<usize, String> {
        self.requests
            .prefix_keys(vti_oob_server::record_key(""))
            .await
            .map(|k| k.len())
            .map_err(|e| e.to_string())
    }

    /// Whether `doc` is about a request this service holds: by its
    /// `parentThreadId`, its `payload.requestId`, or the `requestId` of the
    /// document it carries (`prove`'s `identify`, `respond`'s `grant`) — at
    /// most four lookups, never one per payload member. Only a lookup:
    /// `vti_oob_server` checks every binding. `Err` when the records cannot
    /// be read, which refuses the document (fails closed).
    pub(crate) async fn names_a_request(
        &self,
        doc: &TrustTask<Value>,
    ) -> Result<Option<String>, ()> {
        let payload = &doc.payload;
        let carried = |name: &str| {
            payload
                .get(name)
                .and_then(|c| c.get("payload"))
                .and_then(|p| p.get("requestId"))
                .and_then(Value::as_str)
        };
        let ids = [
            doc.parent_thread_id.as_deref(),
            payload.get("requestId").and_then(Value::as_str),
            carried("identify"),
            carried("grant"),
        ];
        for id in ids.into_iter().flatten() {
            if !vti_common::trust_task::acceptance::is_acceptable_document_id(id) {
                continue;
            }
            match vti_oob_server::load::<ConsoleAudience>(&self.requests, id).await {
                Ok(Some(_)) => return Ok(Some(id.to_string())),
                Ok(None) => {}
                Err(e) => {
                    tracing::warn!(error = %e, "auth/oob: could not read the sign-in records");
                    return Err(());
                }
            }
        }
        Ok(None)
    }

    /// Spend one of `request_id`'s [`MAX_IDS_PER_REQUEST`] ids; `false` when
    /// they are spent.
    fn spend_request_id(&self, request_id: &str) -> bool {
        let mut counts = self.per_request.lock().unwrap_or_else(|p| p.into_inner());
        let entry = counts
            .entry(request_id.to_string())
            .or_insert((0, Instant::now()));
        if entry.0 >= MAX_IDS_PER_REQUEST {
            return false;
        }
        entry.0 += 1;
        true
    }

    /// Give back an id spent for a document that was then not recorded.
    fn refund_request_id(&self, request_id: &str) {
        let mut counts = self.per_request.lock().unwrap_or_else(|p| p.into_inner());
        if let Some(entry) = counts.get_mut(request_id) {
            entry.0 = entry.0.saturating_sub(1);
        }
    }

    pub(crate) async fn sweep(&self) {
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
        let horizon = Duration::from_secs(
            vti_oob_server::CLAIM_WINDOW_SECS
                + vti_oob_server::DECISION_WINDOW_SECS
                + vti_oob_server::ENDED_RETENTION_SECS
                + ID_RETENTION_BOUND_SECS,
        );
        self.per_request
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .retain(|_, (_, first)| first.elapsed() < horizon);
        match self.accepted_ks.prefix_keys(ACCEPTED_ROW_PREFIX).await {
            Ok(keys) => self.accepted_rows.store(keys.len(), Ordering::Relaxed),
            Err(e) => tracing::warn!(error = %e, "auth/oob: could not count document ids"),
        }
    }
}

/// Wallet sign-in's process-wide state: its records, its rate limiters, the
/// GeoIP database, and the service's own key assurance level.
pub struct OobRuntime {
    /// Opened at startup ([`Self::open_records`]): unset, or `None`, when
    /// wallet sign-in is not configured (no `server_did`, or a public URL
    /// that is not an https origin).
    records: Arc<OnceLock<Option<OobRecords>>>,
    geoip: Arc<GeoIp>,
    request_limiter: IpRateLimiter,
    global_request_limiter: KeyedRateLimiter<()>,
    other_limiter: IpRateLimiter,
    global_other_limiter: KeyedRateLimiter<()>,
    global_live_limiter: KeyedRateLimiter<()>,
    /// The open `redeem` polls, from every address ([`MAX_OPEN_POLLS`]).
    polls: Arc<tokio::sync::Semaphore>,
    /// Whether the service may serve the attested exchange, the signing key
    /// that was read for, and when ([`Self::serves_attested_steps_with`]).
    level: Mutex<Option<LevelReading>>,
    /// Tests: the answer [`Self::serves_attested_steps`] gives, instead of
    /// reading the service's DID document.
    #[cfg(test)]
    pinned_level: Mutex<Option<bool>>,
    /// Test-only: the global budget (live, other) reads as spent, held
    /// regardless of the limiters' refill.
    #[cfg(test)]
    spent_for_tests: [std::sync::atomic::AtomicBool; 2],
    /// Tests: every step the host audited, as `(stage, reason)`.
    #[cfg(test)]
    pub(crate) audited_for_tests: Mutex<Vec<(String, String)>>,
}

/// One reading of the service's own key assurance level.
#[derive(Debug, Clone)]
struct LevelReading {
    at: Instant,
    /// The signing kid of the identity generation it was read for.
    signing_kid: String,
    serves_attested: bool,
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
            global_other_limiter: KeyedRateLimiter::new(
                "auth-oob-global",
                GLOBAL_OTHER_MAX_PER_MINUTE,
                60,
            ),
            global_live_limiter: KeyedRateLimiter::new(
                "auth-oob-global-live",
                GLOBAL_LIVE_MAX_PER_MINUTE,
                60,
            ),
            polls: Arc::new(tokio::sync::Semaphore::new(MAX_OPEN_POLLS)),
            level: Mutex::new(None),
            #[cfg(test)]
            pinned_level: Mutex::new(None),
            #[cfg(test)]
            spent_for_tests: Default::default(),
            #[cfg(test)]
            audited_for_tests: Mutex::new(Vec::new()),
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

    /// Spend the whole global budget for documents naming a request this
    /// service holds (`live`), or for the rest.
    ///
    /// Held as spent, not drained: a drained bucket refills (12,000 a minute
    /// is one token every 5 ms), which made a test of it flaky.
    #[cfg(test)]
    pub(crate) fn spend_global_budget_for_tests(&self, live: bool) {
        self.spent_for_tests[usize::from(live)].store(true, Ordering::Relaxed);
    }

    /// Charge one document to the global budget for documents naming a live
    /// request (`live`) or the rest; `false` when it is spent.
    fn charge_global(&self, live: bool) -> bool {
        #[cfg(test)]
        if self.spent_for_tests[usize::from(live)].load(Ordering::Relaxed) {
            return false;
        }
        let limiter = if live {
            &self.global_live_limiter
        } else {
            &self.global_other_limiter
        };
        limiter.try_consume(()).is_ok()
    }

    /// Answer [`Self::serves_attested_steps`] with `serves` from now on.
    #[cfg(test)]
    pub(crate) fn pin_level_for_tests(&self, serves: bool) {
        *self.pinned_level.lock().unwrap_or_else(|p| p.into_inner()) = Some(serves);
    }

    /// Sweep the limiters' maps of idle clients until `shutdown`.
    pub fn spawn_rate_limit_gc(&self, shutdown: &CancellationToken) {
        self.request_limiter.spawn_gc(shutdown.clone());
        self.global_request_limiter.spawn_gc(shutdown.clone());
        self.other_limiter.spawn_gc(shutdown.clone());
        self.global_other_limiter.spawn_gc(shutdown.clone());
        self.global_live_limiter.spawn_gc(shutdown.clone());
    }

    /// The control plane's `auth-oob-sweep` task: ended sign-in requests and
    /// expired document ids, every minute, under the supervisor.
    pub fn sweep_task(&self) -> did_hosting_common::server::supervise::PeriodicTask {
        let records = Arc::clone(&self.records);
        did_hosting_common::server::supervise::PeriodicTask::new(
            crate::server::tasks::AUTH_OOB_SWEEP,
            SWEEP_INTERVAL,
            move |_| {
                let records = Arc::clone(&records);
                async move {
                    if let Some(Some(r)) = records.get() {
                        r.sweep().await;
                    }
                }
            },
        )
    }

    /// Open the sign-in records, at startup: take their lock, empty and open
    /// their directory, off the async runtime. Nothing is opened when wallet
    /// sign-in is not configured here. An error fails startup — never a
    /// sign-in service that comes up without its records.
    pub async fn open_records(&self, state: &AppState) -> Result<(), String> {
        if self.records.get().is_some() {
            return Ok(());
        }
        if state.config.server_did.is_none() {
            let _ = self.records.set(None);
            return Ok(());
        }
        let Some(public_url) = state.config.public_url.as_deref() else {
            let _ = self.records.set(None);
            return Ok(());
        };
        if portal_origin(public_url).is_none() {
            tracing::warn!(
                public_url,
                "wallet sign-in (auth/oob) is off: the public URL is not an https origin, and a \
                 sign-in portal must be one"
            );
            let _ = self.records.set(None);
            return Ok(());
        }
        let data_dir = state.config.store.data_dir.clone();
        let records = tokio::task::spawn_blocking(move || OobRecords::open(&data_dir))
            .await
            .map_err(|e| format!("wallet sign-in records: {e}"))??;
        let _ = self.records.set(Some(records));
        Ok(())
    }

    /// The GeoIP database requests are located with.
    pub fn geoip(&self) -> &Arc<GeoIp> {
        &self.geoip
    }

    /// The sign-in records [`Self::open_records`] opened; `None` when wallet
    /// sign-in is not configured here.
    pub(crate) fn records(&self) -> Option<&OobRecords> {
        self.records.get().and_then(Option::as_ref)
    }

    /// Whether this service may serve the attested exchange (`claim/0.2`,
    /// `prove/0.3`, `respond/0.3`, whose steps it signs for
    /// `assertionMethod`): only while its own DID document is at key
    /// assurance level 1. At level 2 or 3 it signs Trust Tasks with its
    /// `operational` key alone (VTI-KEY-081) and serves none of them
    /// (VTI-KEY-087). For the current identity generation's signing key.
    pub async fn serves_attested_steps(&self, state: &AppState) -> Result<bool, String> {
        let signing_kid = state
            .identity
            .as_deref()
            .map(|i| i.current().signing_kid)
            .ok_or("the service identity is not loaded")?;
        self.serves_attested_steps_with(state, &signing_kid).await
    }

    /// [`Self::serves_attested_steps`], for the signing key `signing_kid`.
    ///
    /// Read from the service's current DID document (its locally hosted log,
    /// else resolved), and believed for [`LEVEL_TTL`] — but only for the key
    /// it was read for. A reading for another key (the identity was reloaded
    /// since: a move to level 2 changes the signing key to the `operational`
    /// one) is read again, and a document that does not list `signing_kid` as
    /// its signing key (the identity and the document disagree, mid-reload)
    /// answers `false`. So no attested step is ever signed with a key the
    /// level was not read for. A document that cannot be read is an error,
    /// which refuses the attested step rather than guessing a level.
    pub async fn serves_attested_steps_with(
        &self,
        state: &AppState,
        signing_kid: &str,
    ) -> Result<bool, String> {
        #[cfg(test)]
        if let Some(pinned) = *self.pinned_level.lock().unwrap_or_else(|p| p.into_inner()) {
            return Ok(pinned);
        }
        if let Some(reading) = self.level.lock().unwrap_or_else(|p| p.into_inner()).clone()
            && reading.at.elapsed() < LEVEL_TTL
            && reading.signing_kid == signing_kid
        {
            return Ok(reading.serves_attested);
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
        let listed = did_hosting_common::server::identity::kids_from_document(did, &document)
            .is_some_and(|k| k.signing_kid == signing_kid);
        if !listed {
            return Ok(false);
        }
        let serves_attested =
            !did_hosting_common::server::identity::separates_keys_by_role(&document);
        *self.level.lock().unwrap_or_else(|p| p.into_inner()) = Some(LevelReading {
            at: Instant::now(),
            signing_kid: signing_kid.to_string(),
            serves_attested,
        });
        Ok(serves_attested)
    }

    /// Forget the level read last, so the next attested step reads the DID
    /// document again: before the service's identity is reloaded.
    pub fn forget_level(&self) {
        *self.level.lock().unwrap_or_else(|p| p.into_inner()) = None;
    }

    /// Tests: the global `redeem` poll slots.
    #[cfg(test)]
    pub(crate) fn polls_for_tests(&self) -> Arc<tokio::sync::Semaphore> {
        Arc::clone(&self.polls)
    }

    /// Tests: stop answering from a pinned level.
    #[cfg(test)]
    pub(crate) fn unpin_level_for_tests(&self) {
        *self.pinned_level.lock().unwrap_or_else(|p| p.into_inner()) = None;
    }

    /// Tests: believe `serves_attested` for `signing_kid`, as a reading made
    /// just now would.
    #[cfg(test)]
    pub(crate) fn seed_level_for_tests(&self, signing_kid: &str, serves_attested: bool) {
        *self.level.lock().unwrap_or_else(|p| p.into_inner()) = Some(LevelReading {
            at: Instant::now(),
            signing_kid: signing_kid.to_string(),
            serves_attested,
        });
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
    if state.oob.records().is_none() {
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
    // Every other document meets a global ceiling here too, before the proof
    // check, after one lookup of the request it names — which also decides,
    // in `exchange`, whether its `id` is recorded. A document about a request
    // this service holds spends the live budget; anything else the budget for
    // documents naming no request. A store that cannot be read refuses (fails
    // closed).
    let named = if is_request {
        None
    } else {
        let Some(records) = state.oob.records() else {
            return Err(SealedReply::Unavailable(NOT_CONFIGURED));
        };
        let named = match records.names_a_request(doc).await {
            Ok(named) => named,
            Err(()) => {
                return Err(sealed(vti_trust_task_server::reject::reject_with(
                    doc,
                    vti_trust_task_server::AcceptedIdsError::Unavailable.reject_reason(),
                )));
            }
        };
        if !state.oob.charge_global(named.is_some()) {
            return Err(refusal(
                doc,
                "rateLimited",
                "the service is busy; try again shortly",
                429,
            ));
        }
        named
    };
    // Handed to `exchange`, which must not look it up again.
    if https.admitted.set(named).is_err() {
        return Err(SealedReply::Unavailable(
            "this sign-in task was admitted twice",
        ));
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
    if state.oob.records().is_none() {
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
    let Some(records) = state.oob.records() else {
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
    let is_request = type_uri == vti_oob_server::types::REQUEST_TYPE;
    // A console sign-in is told apart before its poll takes or spends anything.
    let console = match crate::console::delivery(Some(https)) {
        Ok(console) => console,
        Err(e) => return refusal(&doc, "notAuthorized", &e.to_string(), 400),
    };
    let is_redeem = is_redeem(&type_uri);
    if is_request {
        match records.request_rows().await {
            Ok(n) if n < MAX_OPEN_REQUESTS => {}
            Ok(_) => {
                return refusal(
                    &doc,
                    "rateLimited",
                    "too many sign-in requests are open; try again shortly",
                    429,
                );
            }
            Err(e) => {
                tracing::warn!(error = %e, "auth/oob: could not count sign-in requests");
                return sealed(vti_trust_task_server::reject::reject_with(
                    &doc,
                    vti_trust_task_server::AcceptedIdsError::Unavailable.reject_reason(),
                ));
            }
        }
    }
    // Record the `id` of a `request`, or of a document about a request that
    // exists — as `admit` found it, before the proof check (the one lookup,
    // never repeated here). A document about no request is refused by
    // `dispatch` and changes nothing, so its `id` costs the record nothing.
    // Admission always runs first; if it somehow did not, refuse.
    let Some(live_request) = https.admitted.get().cloned() else {
        return SealedReply::Unavailable("this sign-in task was not admitted");
    };
    // A `redeem` takes its poll slot before anything is spent or written:
    // refused here, it has recorded no row and cost its request none of its
    // ids.
    let _poll = if is_redeem {
        match Arc::clone(&state.oob.polls).try_acquire_owned() {
            Ok(permit) => Some(permit),
            Err(_) => {
                return refusal(
                    &doc,
                    "rateLimited",
                    "too many sign-ins are waiting; try again shortly",
                    429,
                );
            }
        }
    } else {
        None
    };
    // Spent where the `id` is recorded: one of that request's
    // [`MAX_IDS_PER_REQUEST`] ids, given back if the `id` is then not kept.
    if let Some(request_id) = &live_request
        && !records.spend_request_id(request_id)
    {
        return refusal(
            &doc,
            "rateLimited",
            "too many documents for this sign-in request",
            429,
        );
    }
    let refund = |records: &OobRecords| {
        if let Some(request_id) = &live_request {
            records.refund_request_id(request_id);
        }
    };
    let claim = if is_request || live_request.is_some() {
        if records.accepted_rows.load(Ordering::Relaxed) >= MAX_ACCEPTED_IDS {
            refund(records);
            tracing::warn!(
                cap = MAX_ACCEPTED_IDS,
                "auth/oob: the accepted-id record is full; refusing until the sweep"
            );
            return sealed(vti_trust_task_server::reject::reject_with(
                &doc,
                vti_trust_task_server::AcceptedIdsError::Unavailable.reject_reason(),
            ));
        }
        match records
            .accepted
            .claim(
                &doc,
                vti_trust_task_server::retain_until(&policy, &doc, now),
                now,
            )
            .await
        {
            Ok(vti_trust_task_server::Acceptance::Fresh(claim)) => {
                records.accepted_rows.fetch_add(1, Ordering::Relaxed);
                Some(claim)
            }
            Ok(_) => {
                refund(records);
                return refusal(&doc, "notAuthorized", "document id already used", 403);
            }
            // An unusable `id` is `malformedRequest`; a record that cannot be
            // consulted is `unavailable` — each as the framework names it.
            Err(e) => {
                refund(records);
                tracing::warn!(error = ?e, "auth/oob: the accepted-id record refused a document");
                return sealed(vti_trust_task_server::reject::reject_with(
                    &doc,
                    e.reject_reason(),
                ));
            }
        }
    } else {
        None
    };

    // The crate's per-address caps (open requests, open polls) and its
    // same-network hint count the client's network, as this service's own
    // limits do: an IPv6 client's whole block is one address.
    let ip = state.client_ips.key_of(https.ip.unwrap_or(NO_ADDRESS));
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
    let outcome = HttpContext::scope(
        ctx,
        Box::pin(vti_oob_server::dispatch(&host, doc, &type_uri, signer)),
    )
    .await;
    if let Some(claim) = claim {
        claim.completed(None).await;
    }
    let Some(outcome) = outcome else {
        // Unreachable: every row is a type `dispatch` routes.
        return SealedReply::Unavailable("this sign-in task is not served");
    };
    let mut reply = sealed(outcome);
    let mut issued = if is_redeem { host.take_issued() } else { None };
    if let SealedReply::Document {
        status: status @ (200 | 202),
        body,
    } = &mut reply
    {
        if let Some(session) = issued.take() {
            match completed_sign_in(*status, body) {
                Some(payload) => {
                    // The route opens an exchange for every `redeem`. Without
                    // one there is nowhere to put the tokens.
                    let kept = match console {
                        Some(console) => console.keep(state, &session.tokens).await,
                        None => Err(did_hosting_common::server::error::AppError::Internal(
                            "no cookie exchange is open".into(),
                        )),
                    };
                    let ext = match kept {
                        Ok(ext) => ext,
                        Err(e) => {
                            tracing::error!(error = %e, "auth/oob: could not set the console's cookies");
                            end_session(state, &session.session_id).await;
                            return SealedReply::Unavailable(
                                "this service could not deliver the session",
                            );
                        }
                    };
                    payload.insert("ext".into(), ext);
                    issued = Some(session);
                }
                None => end_session(state, &session.session_id).await,
            }
        }
        // Every answer this service sends is signed, "not yet" (a 202) as much
        // as a success. The steps are signed by `vti_oob_server` through the
        // host; the rest (`request`, `redeem`) are signed here, for
        // `authentication`, as every other reply is (VTI-KEY-081).
        if body.get("proof").is_none()
            && let Err(e) = vti_oob_server::OobHost::sign_step(
                &host,
                body,
                vti_oob_server::types::StepProof::Authentication,
            )
            .await
        {
            tracing::error!(error = %e, "auth/oob: could not sign a reply");
            // The cookies are never set: end the session they are for, so
            // none is left behind that nobody holds.
            if let Some(issued) = &issued {
                end_session(state, &issued.session_id).await;
            }
            return SealedReply::Unavailable("this service could not sign its reply");
        }
    } else if let Some(issued) = &issued {
        // A session was created but the reply is a refusal: end it.
        end_session(state, &issued.session_id).await;
    }
    reply
}

/// The payload of a `redeem` answer that completes a sign-in, and says whose
/// session its cookies are. `None` for every other one: `redeem/0.7` also answers
/// a declined or cancelled request with a 200, whose payload is its `state`.
fn completed_sign_in(status: u16, body: &mut Value) -> Option<&mut serde_json::Map<String, Value>> {
    body.get_mut("payload")
        .and_then(Value::as_object_mut)
        .filter(|payload| {
            status == 200 && payload.contains_key("subject") && !payload.contains_key("state")
        })
}

/// End a console session a wallet sign-in created but could not hand over.
async fn end_session(state: &AppState, session_id: &str) {
    use did_hosting_common::server::auth::session::{Cause, delete_session};
    let cause = Cause::service("its tokens could not be delivered");
    if let Err(e) = delete_session(&state.sessions_ks, session_id, cause).await {
        tracing::error!(error = %e, "auth/oob: could not end an undelivered session");
    }
    if let Err(e) = crate::trust_tasks_auth::delete_auth_proxy_meta(state, session_id).await {
        tracing::warn!(error = %e, "auth/oob: could not drop an undelivered session's meta");
    }
}

#[cfg(test)]
#[test]
fn only_a_completed_sign_in_hands_over_a_session() {
    let completes = |status, payload: Value| {
        completed_sign_in(status, &mut serde_json::json!({ "payload": payload })).is_some()
    };
    let issued = serde_json::json!({ "subject": "did:example:dana" });
    assert!(completes(200, issued.clone()));
    assert!(!completes(202, issued));
    assert!(!completes(200, serde_json::json!({ "state": "declined" })));
    assert!(!completes(202, serde_json::json!({ "expects": [] })));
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
