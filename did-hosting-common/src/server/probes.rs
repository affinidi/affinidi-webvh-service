//! Kubernetes-style liveness and readiness probes, `GET /livez` and
//! `GET /readyz`, served by every binary that runs an HTTP listener (edge,
//! control plane, witness, watcher, daemon).
//!
//! The two answer different questions, and the difference is what an
//! orchestrator does with a failure:
//!
//! - **`/livez`**: is the process alive? It answers from the HTTP server
//!   itself and checks nothing else, so storage trouble or an unreachable
//!   control plane or mediator never gets a healthy process restarted. A
//!   restart would cure neither, and on an edge it would reset the
//!   replication staleness clock, hiding the fault.
//! - **`/readyz`**: can this instance take traffic right now? `503` while it
//!   cannot, so a load balancer stops routing to it until it can. Every
//!   binary checks its store; a binary that serves DIDs can add a check of
//!   its own ([`ReadinessProbe::with_serving_check`]): the edge's is the same
//!   own-DID and replication condition its `/api/health` reports.
//!
//! A service whose identity is out of order (signing suspended, or a key its
//! DID document lists not held) never answers `ready`
//! ([`ReadinessProbe::with_identity`]). A binary that serves DIDs answers
//! `200 {"status":"degraded"}`: resolution needs none of those keys, and
//! draining the instance would take down every DID it serves, its own
//! included, which its VTA has to read to put the keys right. A binary that
//! serves none (a standalone control plane or witness) answers `503` while it
//! can sign nothing, since it then refuses every Trust Task, and `degraded`
//! otherwise.
//!
//! Readiness deliberately does not cover the mediator. Messaging has its own
//! reconnect supervisor, and resolution and the HTTPS Trust Task binding are
//! served without it, so draining the instance would turn a degraded
//! transport into an outage.
//!
//! Both routes are unauthenticated, so neither body says more than
//! `/api/health` already does: a status word. Not which check failed (that
//! would tell anyone who can reach the port whether the store is lost or the
//! edge is stale), and never the cause, which can name paths and hosts. Both
//! go to the log, at `warn`.
//!
//! Probes come every few seconds and from anyone who can reach the port, so
//! [`ReadinessProbe`] runs its checks at most once per [`PROBE_CACHE`] and
//! answers every caller in between from that result. A caller never waits on
//! another's round: while one is running, the others get the last answer
//! (see [`ReadinessProbe::check`]), so a flood of probes during a slow store
//! parks no tasks. The checks never write: see [`KeyspaceHandle::probe`].

use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex as StdMutex};
use std::time::Duration;

use axum::Json;
use axum::Router;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use serde::Serialize;
use tokio::sync::Mutex;
use tokio::time::Instant;
use tracing::warn;

use crate::server::store::KeyspaceHandle;

/// How long one round of checks answers for. Bounds the store work an
/// unauthenticated caller can cause to one round per this interval.
pub const PROBE_CACHE: Duration = Duration::from_secs(1);

/// Longest one round of checks may take, all checks together, before what is
/// still running counts as a failure. A stalled disk or store then gets the
/// instance drained, rather than holding the probe open past the
/// orchestrator's own timeout (Kubernetes defaults to 1 s).
pub const PROBE_TIMEOUT: Duration = Duration::from_millis(800);

/// A binary's own readiness condition beyond its store: `Err` carries the
/// reason, for the log only.
pub type ServingCheck =
    Arc<dyn Fn() -> Pin<Box<dyn Future<Output = Result<(), String>> + Send>> + Send + Sync>;

/// Whether the service can operate as its DID
/// (`ServiceIdentity::operating`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Operating {
    Normally,
    /// It can sign, but a key its DID document lists is not held.
    Degraded,
    /// It can sign nothing: signing is suspended, or it has no identity.
    CannotSign,
}

/// A binary's identity condition, read from memory on every round.
pub type IdentityCheck = Arc<dyn Fn() -> Operating + Send + Sync>;

/// What a caller gets while the first round is still running: not ready,
/// with nothing checked yet.
const NOT_READY_YET: ReadyResponse = ReadyResponse {
    status: "notReady",
    storage: CheckState::Unavailable,
    serving: None,
};

/// `/livez` body.
#[derive(Debug, Serialize)]
pub struct LiveResponse {
    status: &'static str,
}

/// `GET /livez`. Always `200 {"status":"ok"}` while the server answers.
pub async fn livez() -> Json<LiveResponse> {
    Json(LiveResponse { status: "ok" })
}

/// One readiness check's result.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum CheckState {
    Ok,
    Unavailable,
}

/// One round's result. Only `status` is the `/readyz` body: which check
/// failed is for the log and for tests, not for an unauthenticated caller.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ReadyResponse {
    /// `ready`, `degraded` or `notReady`.
    pub status: &'static str,
    /// Every store the binary needs.
    #[serde(skip)]
    pub storage: CheckState,
    /// The binary's own condition, when it has one
    /// ([`ReadinessProbe::with_serving_check`]); `None` otherwise.
    #[serde(skip)]
    pub serving: Option<CheckState>,
}

impl ReadyResponse {
    fn new(storage: CheckState, serving: Option<CheckState>, degraded: bool) -> Self {
        let ready = storage == CheckState::Ok && serving != Some(CheckState::Unavailable);
        Self {
            status: match (ready, degraded) {
                (false, _) => "notReady",
                (true, true) => "degraded",
                (true, false) => "ready",
            },
            storage,
            serving,
        }
    }

    /// Whether the instance takes traffic: `ready`, or `degraded`.
    pub fn is_ready(&self) -> bool {
        self.status != "notReady"
    }
}

impl IntoResponse for ReadyResponse {
    fn into_response(self) -> Response {
        let code = if self.is_ready() {
            StatusCode::OK
        } else {
            StatusCode::SERVICE_UNAVAILABLE
        };
        (code, Json(self)).into_response()
    }
}

/// Runs the readiness checks for `GET /readyz`, at most once per
/// [`PROBE_CACHE`]. Cheap to clone; clones share the cache.
#[derive(Clone)]
pub struct ReadinessProbe {
    stores: Arc<[KeyspaceHandle]>,
    serving: Option<ServingCheck>,
    /// The identity condition, and whether the binary serves DIDs.
    identity: Option<(IdentityCheck, bool)>,
    /// The last round's answer and when it finished. Held only to read or
    /// replace it, never across an `.await`.
    last: Arc<StdMutex<Option<(Instant, ReadyResponse)>>>,
    /// Held by the one caller running a round. Taken with `try_lock` only,
    /// so no caller ever queues on it.
    round: Arc<Mutex<()>>,
}

impl ReadinessProbe {
    /// A probe over the store `ks` belongs to. Pass a keyspace the binary
    /// serves from: on a network backend the check is a read in it, and on
    /// fjall it is store-wide.
    pub fn new(ks: KeyspaceHandle) -> Self {
        Self::over(vec![ks])
    }

    /// A probe over several stores, one keyspace of each, all of which must
    /// be ready (the daemon's main store and its witness store).
    pub fn over(stores: Vec<KeyspaceHandle>) -> Self {
        Self {
            stores: stores.into(),
            serving: None,
            identity: None,
            last: Arc::new(StdMutex::new(None)),
            round: Arc::new(Mutex::new(())),
        }
    }

    /// Add the binary's own condition, run after the stores pass (it can
    /// read them) and within the same [`PROBE_TIMEOUT`]. Its result is the
    /// body's `serving` field.
    pub fn with_serving_check(mut self, check: ServingCheck) -> Self {
        self.serving = Some(check);
        self
    }

    /// Add the service's identity condition: while it does not operate
    /// normally the answer is `degraded`, or `notReady` when it can sign
    /// nothing and `serves_dids` is false (see the module docs).
    pub fn with_identity(mut self, check: IdentityCheck, serves_dids: bool) -> Self {
        self.identity = Some((check, serves_dids));
        self
    }

    /// The current readiness. One caller at a time runs a round of checks;
    /// a caller that finds a round already running does not wait for it but
    /// answers from the last round, however old, or not ready when there has
    /// been none yet. The answer is at most one round behind, and a probe
    /// flood during a slow store parks no tasks.
    pub async fn check(&self) -> ReadyResponse {
        if let Some(answer) = self.cached(true) {
            return answer;
        }
        let Ok(_round) = self.round.try_lock() else {
            return self.cached(false).unwrap_or(NOT_READY_YET);
        };
        // Another caller may have finished a round between the two looks.
        if let Some(answer) = self.cached(true) {
            return answer;
        }
        let answer = self.run_round().await;
        if answer.status != "ready" {
            warn!(
                status = answer.status,
                storage = ?answer.storage,
                serving = ?answer.serving,
                "readiness: not ready"
            );
        }
        *self.last.lock().unwrap_or_else(|e| e.into_inner()) = Some((Instant::now(), answer));
        answer
    }

    /// The last round's answer: only while it is inside [`PROBE_CACHE`]
    /// when `fresh`, whatever its age otherwise.
    fn cached(&self, fresh: bool) -> Option<ReadyResponse> {
        let last = *self.last.lock().unwrap_or_else(|e| e.into_inner());
        last.filter(|(at, _)| !fresh || at.elapsed() < PROBE_CACHE)
            .map(|(_, answer)| answer)
    }

    async fn run_round(&self) -> ReadyResponse {
        let deadline = Instant::now() + PROBE_TIMEOUT;
        let storage = self.check_stores(deadline).await;
        let serving = match &self.serving {
            None => None,
            // Nothing is served without the store, and the check would only
            // fail reading it.
            Some(_) if storage != CheckState::Ok => Some(CheckState::Unavailable),
            Some(check) => Some(match tokio::time::timeout_at(deadline, check()).await {
                Ok(Ok(())) => CheckState::Ok,
                Ok(Err(reason)) => {
                    warn!(reason = %reason, "readiness: not serving correctly");
                    CheckState::Unavailable
                }
                Err(_) => {
                    warn!(
                        timeout_ms = PROBE_TIMEOUT.as_millis() as u64,
                        "readiness: serving check timed out"
                    );
                    CheckState::Unavailable
                }
            }),
        };
        let operating = self
            .identity
            .as_ref()
            .map_or(Operating::Normally, |(check, _)| check());
        let serves_dids = self.identity.as_ref().is_some_and(|(_, serves)| *serves);
        let serving = if operating == Operating::CannotSign && !serves_dids {
            Some(CheckState::Unavailable)
        } else {
            serving
        };
        ReadyResponse::new(storage, serving, operating != Operating::Normally)
    }

    async fn check_stores(&self, deadline: Instant) -> CheckState {
        for store in self.stores.iter() {
            match tokio::time::timeout_at(deadline, store.probe()).await {
                Ok(Ok(())) => {}
                Ok(Err(e)) => {
                    warn!(error = %e, "readiness: store check failed");
                    return CheckState::Unavailable;
                }
                Err(_) => {
                    warn!(
                        timeout_ms = PROBE_TIMEOUT.as_millis() as u64,
                        "readiness: store check timed out"
                    );
                    return CheckState::Unavailable;
                }
            }
        }
        CheckState::Ok
    }
}

/// `GET /livez` and `GET /readyz` over `probe`. Each binary merges this into
/// its app beside `/api/health`, after its layers, so the probes sit outside
/// authentication, rate limiting and request tracing as `/api/health` does.
pub fn router<S>(probe: ReadinessProbe) -> Router<S>
where
    S: Clone + Send + Sync + 'static,
{
    Router::new().route("/livez", get(livez)).route(
        "/readyz",
        get(move || {
            let probe = probe.clone();
            async move { probe.check().await }
        }),
    )
}

#[cfg(test)]
mod body_tests {
    use super::*;

    #[test]
    /// The body is the status word alone: which check failed is not for an
    /// unauthenticated caller.
    fn ready_body_is_the_status_alone() {
        for (storage, serving, status) in [
            (CheckState::Unavailable, None, "notReady"),
            (CheckState::Ok, Some(CheckState::Unavailable), "notReady"),
            (
                CheckState::Unavailable,
                Some(CheckState::Unavailable),
                "notReady",
            ),
            (CheckState::Ok, None, "ready"),
            (CheckState::Ok, Some(CheckState::Ok), "ready"),
        ] {
            let body = serde_json::to_value(ReadyResponse::new(storage, serving, false)).unwrap();
            assert_eq!(body, serde_json::json!({ "status": status }));
        }
        assert!(ReadyResponse::new(CheckState::Ok, Some(CheckState::Ok), false).is_ready());
        assert!(!NOT_READY_YET.is_ready());
    }
}

#[cfg(all(test, feature = "store-fjall"))]
mod tests {
    use super::*;
    use crate::server::config::StoreConfig;
    use crate::server::store::{KS_DIDS, Store};
    use axum::body::Body;
    use axum::http::Request;
    use http_body_util::BodyExt;
    use tower::ServiceExt;

    /// A keyspace of a store opened in `dir`. The handle keeps the
    /// database open after the [`Store`] is dropped.
    async fn store_in(dir: &std::path::Path) -> KeyspaceHandle {
        Store::open(&StoreConfig {
            data_dir: dir.to_path_buf(),
            ..StoreConfig::default()
        })
        .await
        .expect("open store")
        .keyspace(KS_DIDS)
        .expect("keyspace")
    }

    async fn get(app: Router, path: &str) -> (StatusCode, serde_json::Value) {
        let resp = app
            .oneshot(Request::get(path).body(Body::empty()).unwrap())
            .await
            .unwrap();
        let status = resp.status();
        let body = resp.into_body().collect().await.unwrap().to_bytes();
        (status, serde_json::from_slice(&body).expect("JSON body"))
    }

    #[tokio::test]
    async fn livez_is_ok() {
        assert_eq!(livez().await.0.status, "ok");
    }

    #[tokio::test]
    async fn readyz_is_ready_over_a_working_store() {
        let dir = tempfile::tempdir().unwrap();
        let probe = ReadinessProbe::new(store_in(dir.path()).await);
        let answer = probe.check().await;
        assert!(answer.is_ready());
        assert_eq!(answer.status, "ready");
        assert_eq!(answer.storage, CheckState::Ok);
        assert_eq!(answer.serving, None);
        assert_eq!(answer.into_response().status(), StatusCode::OK);
    }

    /// The case the probe exists for: the volume under an open database goes
    /// away (a detached PVC, a deleted data directory). The open database
    /// would go on answering from memory; readiness must not. `/livez` stays
    /// `200` throughout.
    #[tokio::test]
    async fn readyz_is_not_ready_once_the_data_directory_is_gone() {
        let parent = tempfile::tempdir().unwrap();
        let data = parent.path().join("data");
        let probe = ReadinessProbe::new(store_in(&data).await);
        let app = router::<()>(probe.clone());
        assert_eq!(get(app.clone(), "/readyz").await.0, StatusCode::OK);

        std::fs::remove_dir_all(&data).unwrap();
        tokio::time::sleep(PROBE_CACHE).await;

        let answer = probe.check().await;
        assert!(!answer.is_ready());
        assert_eq!(answer.status, "notReady");
        assert_eq!(answer.storage, CheckState::Unavailable);
        let (status, body) = get(app.clone(), "/readyz").await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(
            body,
            serde_json::json!({"status": "notReady"}),
            "the body names neither the failed check nor its cause"
        );
        assert_eq!(
            get(app, "/livez").await,
            (StatusCode::OK, serde_json::json!({"status": "ok"}))
        );
    }

    /// Any of several stores failing makes the instance not ready (the
    /// daemon's witness store beside its main one).
    #[tokio::test]
    async fn readyz_needs_every_store() {
        let parent = tempfile::tempdir().unwrap();
        let (a, b) = (parent.path().join("a"), parent.path().join("b"));
        let probe = ReadinessProbe::over(vec![store_in(&a).await, store_in(&b).await]);
        assert!(probe.check().await.is_ready());
        std::fs::remove_dir_all(&b).unwrap();
        tokio::time::sleep(PROBE_CACHE).await;
        assert_eq!(probe.check().await.storage, CheckState::Unavailable);
    }

    #[tokio::test]
    async fn readyz_answers_from_cache_within_the_window() {
        let parent = tempfile::tempdir().unwrap();
        let data = parent.path().join("data");
        let probe = ReadinessProbe::new(store_in(&data).await);
        assert!(probe.check().await.is_ready());
        std::fs::remove_dir_all(&data).unwrap();
        // Still inside the window: the cached answer stands.
        assert!(probe.check().await.is_ready());
    }

    #[tokio::test]
    async fn a_failing_serving_check_is_not_ready_over_a_working_store() {
        let dir = tempfile::tempdir().unwrap();
        let probe = ReadinessProbe::new(store_in(dir.path()).await)
            .with_serving_check(Arc::new(|| Box::pin(async { Err("stale".to_string()) })));
        let answer = probe.check().await;
        assert!(!answer.is_ready());
        assert_eq!(answer.storage, CheckState::Ok);
        assert_eq!(answer.serving, Some(CheckState::Unavailable));
    }

    /// An identity out of order is never `ready`. A binary that serves DIDs
    /// keeps its traffic (`200 degraded`); one that serves none is drained
    /// once it can sign nothing. A lost store is `notReady` all the same.
    #[tokio::test]
    async fn an_identity_out_of_order_is_never_ready() {
        let dir = tempfile::tempdir().unwrap();
        let store = store_in(&dir.path().join("data")).await;
        for (operating, serves_dids, status, code) in [
            (Operating::Normally, true, "ready", StatusCode::OK),
            (Operating::Normally, false, "ready", StatusCode::OK),
            (Operating::Degraded, true, "degraded", StatusCode::OK),
            (Operating::Degraded, false, "degraded", StatusCode::OK),
            (Operating::CannotSign, true, "degraded", StatusCode::OK),
            (
                Operating::CannotSign,
                false,
                "notReady",
                StatusCode::SERVICE_UNAVAILABLE,
            ),
        ] {
            let probe = ReadinessProbe::new(store.clone())
                .with_identity(Arc::new(move || operating), serves_dids);
            let (got, body) = get(router::<()>(probe), "/readyz").await;
            assert_eq!(got, code, "{operating:?}, serves DIDs: {serves_dids}");
            assert_eq!(body, serde_json::json!({ "status": status }));
        }
        std::fs::remove_dir_all(dir.path().join("data")).unwrap();
        let probe =
            ReadinessProbe::new(store).with_identity(Arc::new(|| Operating::CannotSign), true);
        assert_eq!(probe.check().await.status, "notReady");
    }

    /// A check that hangs counts as a failure once [`PROBE_TIMEOUT`] passes,
    /// so the probe answers within the orchestrator's own timeout.
    #[tokio::test]
    async fn a_hung_serving_check_times_out_as_not_ready() {
        let dir = tempfile::tempdir().unwrap();
        let probe =
            ReadinessProbe::new(store_in(dir.path()).await).with_serving_check(Arc::new(|| {
                Box::pin(async { std::future::pending::<Result<(), String>>().await })
            }));
        let started = std::time::Instant::now();
        let answer = probe.check().await;
        assert!(started.elapsed() < PROBE_TIMEOUT + Duration::from_millis(500));
        assert_eq!(answer.serving, Some(CheckState::Unavailable));
        assert!(!answer.is_ready());
    }

    /// While one round is slow, other callers answer at once from the last
    /// round rather than queueing behind it.
    #[tokio::test]
    async fn callers_do_not_wait_on_a_running_round() {
        let dir = tempfile::tempdir().unwrap();
        let slow = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let slow2 = slow.clone();
        let probe = ReadinessProbe::new(store_in(dir.path()).await).with_serving_check(Arc::new(
            move || {
                let slow = slow2.load(std::sync::atomic::Ordering::SeqCst);
                Box::pin(async move {
                    if slow {
                        std::future::pending::<()>().await;
                    }
                    Ok(())
                })
            },
        ));
        // Nothing checked yet and a round already running: not ready, at once.
        let first = {
            let probe = probe.clone();
            let _held = probe.round.try_lock().unwrap();
            probe.check().await
        };
        assert!(!first.is_ready());

        assert!(probe.check().await.is_ready());
        slow.store(true, std::sync::atomic::Ordering::SeqCst);
        tokio::time::sleep(PROBE_CACHE).await;
        let running = tokio::spawn({
            let probe = probe.clone();
            async move { probe.check().await }
        });
        tokio::time::sleep(Duration::from_millis(100)).await;
        let started = std::time::Instant::now();
        let mut answers = Vec::new();
        for _ in 0..100 {
            answers.push(probe.check().await);
        }
        assert!(
            started.elapsed() < Duration::from_millis(100),
            "callers waited on the running round"
        );
        assert!(
            answers.iter().all(ReadyResponse::is_ready),
            "the last round's answer"
        );
        assert!(
            !running.await.unwrap().is_ready(),
            "the slow round timed out"
        );
    }

    #[tokio::test]
    async fn the_serving_check_is_skipped_without_storage() {
        let parent = tempfile::tempdir().unwrap();
        let data = parent.path().join("data");
        let ran = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let ran2 = ran.clone();
        let probe =
            ReadinessProbe::new(store_in(&data).await).with_serving_check(Arc::new(move || {
                ran2.store(true, std::sync::atomic::Ordering::SeqCst);
                Box::pin(async { Ok(()) })
            }));
        std::fs::remove_dir_all(&data).unwrap();
        let answer = probe.check().await;
        assert_eq!(answer.storage, CheckState::Unavailable);
        assert_eq!(answer.serving, Some(CheckState::Unavailable));
        assert!(!ran.load(std::sync::atomic::Ordering::SeqCst));
    }
}
