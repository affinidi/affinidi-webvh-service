//! The watcher's runtime: [`AppState`], startup ([`run`]), its messaging
//! listener, and the HTTP and storage threads.

use std::sync::{Arc, OnceLock};

use affinidi_did_resolver_cache_sdk::DIDCacheClient;
use affinidi_messaging_didcomm_service::DIDCommService;
use axum::routing::get;
use did_hosting_common::server::identity::{self, ServiceIdentity};
use did_hosting_common::server::init;
use did_hosting_common::server::key_pull_loop;
use did_hosting_common::server::replay::ReplayCache;
use did_hosting_common::server::secret_store::ServerSecrets;
use did_hosting_common::server::store::KS_DIDS;
use did_hosting_common::server::trust_tasks::TransportBoundVerifier;
use tokio::sync::{oneshot, watch};
use tokio_util::sync::CancellationToken;
use tower_http::trace::{DefaultMakeSpan, DefaultOnResponse, TraceLayer};
use tracing::{Level, error, info, warn};

use crate::config::AppConfig;
use crate::error::AppError;
use crate::routes;
use crate::store::{KeyspaceHandle, Store};

#[derive(Clone)]
pub struct AppState {
    pub store: Store,
    pub dids_ks: KeyspaceHandle,
    pub config: Arc<AppConfig>,
    /// The watcher's own DID identity: signs every Trust Task reply, and its
    /// resolver verifies every inbound proof.
    pub identity: Option<Arc<ServiceIdentity>>,
    /// Verifies every inbound Trust Task's proof. `None` when no resolver is
    /// configured, in which case no sync is accepted.
    pub trust_tasks_verifier: Option<Arc<TransportBoundVerifier>>,
    /// Syncs already applied, keyed on `(proven source, document id)`.
    pub replay_cache: Arc<ReplayCache>,
    /// Serialises the syncs of one slot, and of one DID: each reads what is
    /// mirrored, checks the new log extends it, and writes — two at once could
    /// each pass against the same old state and leave a fork mirrored. Syncs of
    /// different slots run in parallel.
    pub sync_locks: did_hosting_common::server::path_locks::PathLocks,
    /// The slots held as disabled, so resolution answers from one store read.
    pub disabled: crate::watcher_ops::DisabledSlots,
    /// The running messaging service, once started.
    pub didcomm_service: Arc<OnceLock<DIDCommService>>,
    /// Per-address rate limiter for `POST /api/trust-tasks`. Applied before
    /// the document's claimed issuer is checked against the source allowlist,
    /// so a single address cannot force unbounded DID-resolution work by
    /// posting documents that name a fresh issuer on every request.
    pub trust_tasks_rate_limiter: Arc<did_hosting_common::server::rate_limit::IpRateLimiter>,
    /// Who an HTTPS request's client is, from `server.trusted_proxies`: built
    /// once with the state and shared by the Trust Task listener and the
    /// resolution limit.
    pub client_ips: did_hosting_common::server::rate_limit::ClientIps,
    /// How long `POST /api/trust-tasks` waits for a whole body, once the
    /// address is admitted.
    pub body_read_timeout: std::time::Duration,
}

impl AppState {
    /// A watcher state over `store`, verifying with `identity`'s resolver.
    pub fn new(
        store: Store,
        config: AppConfig,
        identity: Option<Arc<ServiceIdentity>>,
    ) -> Result<Self, AppError> {
        let did_resolver: Option<DIDCacheClient> =
            identity.as_ref().map(|i| i.did_resolver.clone());
        let replay_cache = Arc::new(ReplayCache::with_config(config.replay.clone())?);
        let client_ips =
            did_hosting_common::server::rate_limit::ClientIps::from_server_config(&config.server)?;
        Ok(Self {
            dids_ks: store.keyspace(KS_DIDS)?,
            store,
            config: Arc::new(config),
            trust_tasks_verifier: crate::trust_tasks::build_verifier(did_resolver.as_ref()),
            identity,
            replay_cache,
            sync_locks: Default::default(),
            disabled: Default::default(),
            didcomm_service: Arc::new(OnceLock::new()),
            client_ips,
            body_read_timeout: did_hosting_common::server::listener::BODY_READ_TIMEOUT,
            trust_tasks_rate_limiter: Arc::new(
                did_hosting_common::server::rate_limit::IpRateLimiter::new(
                    did_hosting_common::server::rate_limit::TRUST_TASKS_RATE_LIMIT_NAME,
                    did_hosting_common::server::rate_limit::TRUST_TASKS_MAX_PER_WINDOW,
                    did_hosting_common::server::rate_limit::TRUST_TASKS_WINDOW_SECS,
                ),
            ),
        })
    }

    /// What a sync runs against.
    pub fn mirror(&self) -> crate::watcher_ops::Mirror<'_> {
        crate::watcher_ops::Mirror {
            store: &self.store,
            ks: &self.dids_ks,
            sync: &self.config.sync,
            locks: &self.sync_locks,
            disabled: &self.disabled,
        }
    }

    /// Boot-time preparation of the mirror: rewrite high-water rows an
    /// earlier release stored as full logs, and load the disabled slots.
    pub async fn prepare_mirror(&self) -> Result<(), AppError> {
        let migrated = crate::watcher_ops::migrate_high_water_marks(&self.dids_ks).await?;
        if migrated > 0 {
            info!(migrated, "high-water marks rewritten in compact form");
        }
        let disabled = self.disabled.load(&self.dids_ks).await?;
        info!(disabled, "disabled slots loaded");
        Ok(())
    }
}

pub async fn run(config: AppConfig, store: Store, secrets: ServerSecrets) -> Result<(), AppError> {
    if config.server_did.is_none() {
        return Err(AppError::Config(
            "server_did is not set: the watcher needs its own DID — run `webvh-watcher setup`"
                .into(),
        ));
    }
    if config.sync.source_count() == 0 {
        warn!("no sync sources are configured: this watcher will apply no sync from anyone");
    }

    let identity = identity::load_identity(
        config.server_did.as_deref(),
        config.mediator_did.as_deref(),
        &config.features,
        &secrets,
        &store,
    )
    .await;
    // Revoked keys out of the secret store now, not at the first reload.
    identity::enforce_revocations_at_boot(
        identity.as_deref(),
        &store,
        crate::secret_store::create_secret_store(&config),
    )
    .await;

    // The runtime pull of the identity's keys from its VTA, which every
    // reload feeds and a loop of its own runs.
    if let Some(identity) = identity.as_deref() {
        did_hosting_common::server::key_pull::attach(
            identity,
            &config.identity,
            &config.vta,
            &store,
        )
        .await;
    }

    let std_listener = if config.features.http_listener {
        let addr = format!("{}:{}", config.server.host, config.server.port);
        let listener = std::net::TcpListener::bind(&addr).map_err(AppError::Io)?;
        listener.set_nonblocking(true).map_err(AppError::Io)?;
        info!("watcher listening addr={addr}");
        Some(listener)
    } else {
        None
    };

    let state = AppState::new(store.clone(), config, identity)?;
    // Before the REST thread starts: resolution relies on the disabled set.
    state.prepare_mirror().await?;
    info!(
        watcher_did = state.config.server_did.as_deref().unwrap_or_default(),
        sources = state.config.sync.source_count(),
        "watcher starting"
    );

    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let (rest_ready_tx, rest_ready_rx) = oneshot::channel::<()>();

    // REST thread: resolution and `POST /api/trust-tasks`.
    let rest_handle = match std_listener {
        Some(listener) => {
            let rest_state = state.clone();
            let mut rest_shutdown = shutdown_rx.clone();
            Some(
                std::thread::Builder::new()
                    .name("watcher-rest".into())
                    .spawn(move || {
                        run_rest_thread(listener, rest_state, &mut rest_shutdown, rest_ready_tx)
                    })
                    .map_err(|e| AppError::Internal(format!("failed to spawn REST thread: {e}")))?,
            )
        }
        None => {
            let _ = rest_ready_tx.send(());
            None
        }
    };

    // Storage thread (persists on shutdown).
    let mut storage_shutdown = shutdown_rx.clone();
    let storage_handle = std::thread::Builder::new()
        .name("watcher-storage".into())
        .spawn(move || {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("failed to build storage runtime");
            rt.block_on(async {
                let _ = storage_shutdown.changed().await;
                if let Err(e) = store.persist().await {
                    error!("failed to persist store on shutdown: {e}");
                } else {
                    info!("store persisted");
                }
            });
        })
        .map_err(|e| AppError::Internal(format!("failed to spawn storage thread: {e}")))?;

    let _ = rest_ready_rx.await;

    // Now that we are serving HTTP, resolve our *own* DID for the first time.
    // `load_identity` may have come up on guessed `#key-0`/`#key-1` kids and
    // persisted nothing; this records the generation with the kids the document
    // really uses — and must run before the listener is built on the guess.
    if let Err(e) = crate::identity_rotation::reload_now(&state).await {
        warn!("failed to establish the service identity from its DID document: {e}");
    }

    // The identity sweep. The watcher's own DID is published elsewhere, so it
    // never sees it change — this sweep is its *only* way to notice a rotation,
    // as well as what expires a superseded generation's key material. Before
    // messaging: nothing about a mediator holds it up.
    let (identity_shutdown_tx, identity_shutdown_rx) = watch::channel(false);
    let identity_state = state.clone();
    let identity_handle = tokio::spawn(async move {
        crate::identity_rotation::run_identity_sweep_loop(identity_state, identity_shutdown_rx)
            .await;
    });
    // The runtime key pull, its first tick at once; apart from the sweep, so
    // a fetch waiting on the VTA holds up no expiry or reload.
    let key_pull_handle = key_pull_loop::enabled(&state).then(|| {
        tokio::spawn(key_pull_loop::run(
            state.clone(),
            identity_shutdown_tx.subscribe(),
        ))
    });

    // TSP and DIDComm on the mediator connection. A shutdown requested
    // meanwhile is taken at once.
    let mut signal = std::pin::pin!(init::shutdown_signal());
    let mut interrupted = false;
    let messaging_shutdown = CancellationToken::new();
    tokio::select! {
        started = start_messaging_service(&state, messaging_shutdown.clone()) => match started {
            Ok(Some(svc)) => {
                let _ = state.didcomm_service.set(svc);
            }
            Ok(None) => {}
            Err(e) => warn!("failed to start the messaging service: {e}"),
        },
        _ = &mut signal => interrupted = true,
    }

    // Keep the connection where it should be, and at any mediator we moved
    // away from and still drain — a restart part-way must not abandon that
    // queue.
    crate::identity_rotation::spawn_follow_mediator(&state, messaging_shutdown.clone());

    if !interrupted {
        signal.await;
    }

    // Ordered shutdown: identity -> messaging -> REST + storage.
    let _ = identity_shutdown_tx.send(true);
    if let Err(e) = identity_handle.await {
        warn!("identity sweep task didn't shut down cleanly: {e}");
    }
    if let Some(handle) = key_pull_handle
        && let Err(e) = handle.await
    {
        warn!("key pull task didn't shut down cleanly: {e}");
    }

    messaging_shutdown.cancel();
    if let Some(svc) = state.didcomm_service.get() {
        svc.shutdown().await;
        info!("messaging service stopped");
    }
    let _ = shutdown_tx.send(true);

    let mut any_panic = false;
    if let Some(handle) = rest_handle
        && !matches!(
            tokio::task::spawn_blocking(move || handle.join()).await,
            Ok(Ok(()))
        )
    {
        error!("REST thread did not stop cleanly");
        any_panic = true;
    }
    if !matches!(
        tokio::task::spawn_blocking(move || storage_handle.join()).await,
        Ok(Ok(()))
    ) {
        error!("storage thread did not stop cleanly");
        any_panic = true;
    }
    if any_panic {
        return Err(AppError::Internal("one or more threads panicked".into()));
    }
    info!("watcher shut down");
    Ok(())
}

/// Start a messaging service for this service's own DID with `listeners`: the
/// main one at boot, or one draining an old mediator. Both take the same
/// handlers, behind the same transport gate
/// (`did_hosting_common::server::own_messaging`).
pub(crate) async fn start_own_service(
    state: &AppState,
    listeners: Vec<affinidi_messaging_didcomm_service::ListenerConfig>,
    shutdown: CancellationToken,
) -> Result<DIDCommService, AppError> {
    let router = crate::messaging::build_watcher_router(state.clone())
        .map_err(|e| AppError::Internal(format!("failed to build DIDComm router: {e}")))?;
    did_hosting_common::server::own_messaging::own_service_builder(
        listeners,
        router,
        crate::tsp::WatcherTspHandler::new(state.clone()),
        state.identity.clone(),
    )
    .start(shutdown)
    .await
    .map_err(|e| AppError::Internal(format!("failed to start messaging service: {e}")))
}

/// Start the Trust Task listener on the mediator connection, carrying every
/// transport the watcher's own DID document advertises.
async fn start_messaging_service(
    state: &AppState,
    shutdown: CancellationToken,
) -> Result<Option<DIDCommService>, AppError> {
    did_hosting_common::server::own_mediator::start(state, shutdown).await
}

fn run_rest_thread(
    std_listener: std::net::TcpListener,
    state: AppState,
    shutdown_rx: &mut watch::Receiver<bool>,
    ready_tx: oneshot::Sender<()>,
) {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .expect("failed to build REST runtime");

    rt.block_on(async {
        let listener =
            tokio::net::TcpListener::from_std(std_listener).expect("failed to convert TcpListener");
        let resolve_limit = Arc::new(
            did_hosting_common::server::rate_limit::ResolveRateLimiter::new(
                &state.config.server,
                &state.client_ips,
            ),
        );
        let rate_limit_gc = CancellationToken::new();
        resolve_limit.spawn_gc(rate_limit_gc.clone());
        state
            .trust_tasks_rate_limiter
            .spawn_gc(rate_limit_gc.clone());
        let trusted_proxies = state.config.server.trusted_proxies.clone();
        let probes = routes::health::probe_routes(&state);
        let health_identity = state.identity.clone();
        let did_configured = state.config.server_did.is_some();
        let app = routes::router_with_resolve_limit(resolve_limit)
            .with_state(state)
            .layer(
                TraceLayer::new_for_http()
                    .make_span_with(DefaultMakeSpan::new().level(Level::DEBUG))
                    .on_response(
                        DefaultOnResponse::new()
                            .level(Level::DEBUG)
                            .latency_unit(tower_http::LatencyUnit::Millis),
                    ),
            )
            .layer(axum::middleware::from_fn(
                did_hosting_common::server::security_headers,
            ))
            .route(
                "/api/health",
                get(move || {
                    let identity = health_identity.clone();
                    async move { routes::health::health(identity.as_deref(), did_configured).await }
                }),
            )
            .merge(probes);
        let _ = ready_tx.send(());
        let mut rx = shutdown_rx.clone();
        // Header, idle, connection and per-address limits: see `listener`.
        axum::serve(
            did_hosting_common::server::listener::bounded(listener, &trusted_proxies),
            app.into_make_service_with_connect_info::<std::net::SocketAddr>(),
        )
        .with_graceful_shutdown(async move {
            let _ = rx.changed().await;
        })
        .await
        .expect("axum serve failed");
        rate_limit_gc.cancel();
    });
}
