//! Running the runtime key pull ([`super::key_pull`]) in a service: one loop
//! for the control plane, the server, the witness and the watcher. The same
//! loop listens for the VTA's key changes ([`super::key_change`]).

use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use tokio::sync::{mpsc, watch};
use tokio::time::Instant;
use tracing::{error, warn};

use super::auth::session::now_epoch;
use super::config::IdentityConfig;
use super::error::AppError;
use super::identity::ServiceIdentity;
use super::key_change::Follow;
use super::key_pull::{KeyPull, MAX_PARKED, PullContext, PullOutcome, TICK_INTERVAL};
use super::own_mediator::{self, MessagingHost};
use super::secret_store::SecretStore;
use super::supervise::{
    AbortOnDrop, RESTART_BACKOFF_MAX, RESTART_BACKOFF_MIN, RESTART_BACKOFF_RESET, describe,
};

/// What the key pull needs of a service beyond its messaging.
#[async_trait]
pub trait KeyPullHost: MessagingHost {
    /// `[identity]`.
    fn identity_config(&self) -> &IdentityConfig;
    /// The configured `server_did`.
    fn server_did(&self) -> Option<&str>;
    /// The secret store the fetched keys are installed in.
    fn open_secret_store(&self) -> Result<Box<dyn SecretStore>, AppError>;
    /// Take up what the DID document and the secret store hold now, as the
    /// service does on its own reload interval.
    async fn reload_identity(&self) -> Result<(), AppError>;
}

/// Whether `host` has a key pull to run ([`super::key_pull::attach`]).
pub fn enabled<H: KeyPullHost>(host: &H) -> bool {
    host.identity().is_some_and(|i| i.key_pull().is_some())
}

/// One tick of the runtime key pull: when a reload found keys the DID
/// document lists and the secret store does not hold, fetch them from the
/// VTA and install them through the one install path, then reload; once the
/// identity has stopped operating, stop the listener (its rebuild removes it
/// and adds nothing back).
pub async fn pull_keys<H: KeyPullHost>(host: &H) {
    let Some(identity) = host.identity() else {
        return;
    };
    let Some(pull) = identity.key_pull() else {
        return;
    };
    // One tick at a time: a fetch can take up to its timeout.
    let Some(_running) = pull.try_begin() else {
        return;
    };
    let Some(secret_store) = secret_store_of(host) else {
        return;
    };
    let ctx = context(host, identity, secret_store.as_ref());
    if let PullOutcome::Installed { .. } = pull.tick(&ctx).await {
        reload(host).await;
    }
    if pull.follow_change(&ctx, now_epoch()).await == Follow::Reload {
        reload(host).await;
        pull.follow_change(&ctx, now_epoch()).await;
    }
    // Whenever the identity has stopped operating (withdrawn, halted, or
    // restored withdrawn at boot), the listener goes, retried until it has.
    if pull.listener_needs_stopping(identity) {
        match own_mediator::rebuild(host).await {
            // Messaging still starting may yet bring its listener up: look
            // again on the next tick.
            Ok(()) if host.messaging().is_none() => {}
            Ok(()) => pull.note_listener_stopped(),
            Err(e) => error!("stopping the listener of a withdrawn identity failed: {e}"),
        }
    }
}

fn secret_store_of<H: KeyPullHost>(host: &H) -> Option<Box<dyn SecretStore>> {
    host.open_secret_store()
        .inspect_err(|e| warn!("the runtime key pull cannot open the secret store: {e}"))
        .ok()
}

fn context<'a, H: KeyPullHost>(
    host: &'a H,
    identity: &'a ServiceIdentity,
    secret_store: &'a dyn SecretStore,
) -> PullContext<'a> {
    PullContext {
        identity,
        store: host.store(),
        secret_store,
        server_did: host.server_did(),
        retain_secs: host
            .identity_config()
            .rotation_grace_secs(identity.mediator_did().is_some()),
    }
}

async fn reload<H: KeyPullHost>(host: &H) {
    if let Err(e) = host.reload_identity().await {
        error!("identity reload after the key pull failed: {e}");
    }
}

/// The first wait after listening failed, and the longest.
const LISTEN_RETRY_MIN: Duration = Duration::from_secs(30);
const LISTEN_RETRY_MAX: Duration = Duration::from_secs(900);

/// The task that holds the connection, and what it hears.
struct Listening {
    task: AbortOnDrop<Result<(), String>>,
    notices: mpsc::Receiver<serde_json::Value>,
}

/// The connection the VTA's key changes come in on. Dropped, it closes.
struct Listener {
    listening: Option<Listening>,
    not_before: Instant,
    wait: Duration,
}

impl Listener {
    fn new() -> Self {
        Self {
            listening: None,
            not_before: Instant::now(),
            wait: LISTEN_RETRY_MIN,
        }
    }

    /// Listen while this node is the one to ([`KeyPull::may_listen`]).
    async fn keep<H: KeyPullHost>(&mut self, host: &H) {
        let (Some((identity, pull)), Some(secret_store)) = (pull_of(host), secret_store_of(host))
        else {
            return;
        };
        let ctx = context(host, identity, secret_store.as_ref());
        pull.ask_served_if_due(&ctx, now_epoch()).await;
        if !pull.may_listen(&ctx, now_epoch()).await {
            self.listening = None;
        } else if self.listening.is_none() && Instant::now() >= self.not_before {
            let host = host.clone();
            let (heard, notices) = mpsc::channel(MAX_PARKED);
            let task = AbortOnDrop(tokio::spawn(async move {
                let (Some((identity, pull)), Some(secret_store)) =
                    (pull_of(&host), secret_store_of(&host))
                else {
                    return Ok(());
                };
                pull.listen(&context(&host, identity, secret_store.as_ref()), heard)
                    .await
            }));
            self.listening = Some(Listening { task, notices });
        }
    }

    /// The next notice, or `None` when listening ended; neither, while nobody
    /// listens. A notice does not end it, so one that is not believed costs no
    /// new connection.
    async fn heard(&mut self) -> Option<serde_json::Value> {
        let Some(listening) = &mut self.listening else {
            return std::future::pending().await;
        };
        // Closed once the task is done and what it heard is read.
        if let Some(notice) = listening.notices.recv().await {
            return Some(notice);
        }
        let ended = (&mut listening.task.0).await;
        self.listening = None;
        match ended {
            Ok(Ok(())) => {
                self.wait = LISTEN_RETRY_MIN;
                return None;
            }
            Ok(Err(why)) => warn!(
                reason = %why,
                again_in = ?self.wait,
                "listening for the VTA's key changes failed"
            ),
            Err(e) => error!("listening for the VTA's key changes stopped: {e}"),
        }
        self.not_before = Instant::now() + self.wait;
        self.wait = (self.wait * 2).min(LISTEN_RETRY_MAX);
        None
    }
}

fn pull_of<H: KeyPullHost>(host: &H) -> Option<(&ServiceIdentity, &Arc<KeyPull>)> {
    let identity = host.identity()?;
    Some((identity, identity.key_pull()?))
}

/// Take a notice; whether to fetch the keys now.
async fn hear<H: KeyPullHost>(host: &H, notice: serde_json::Value) -> bool {
    let (Some((identity, pull)), Some(secret_store)) = (pull_of(host), secret_store_of(host))
    else {
        return false;
    };
    let ctx = context(host, identity, secret_store.as_ref());
    pull.hear(&ctx, notice, now_epoch()).await
}

/// [`run`] on a task of its own, for a service with no
/// [`super::supervise::Supervisor`]: when it panics, that is logged and it
/// starts again after a backoff, since stopping would leave a withdrawal
/// unnoticed. `None` when there is no key pull to run.
pub fn spawn<H: KeyPullHost>(
    host: &H,
    mut shutdown: watch::Receiver<bool>,
) -> Option<tokio::task::JoinHandle<()>> {
    if !enabled(host) {
        return None;
    }
    let host = host.clone();
    Some(tokio::spawn(async move {
        let mut backoff = RESTART_BACKOFF_MIN;
        loop {
            let started = tokio::time::Instant::now();
            let run = AbortOnDrop(tokio::spawn(run(host.clone(), shutdown.clone())));
            let result = run.join().await;
            if result.is_ok() {
                return; // Asked to stop.
            }
            if started.elapsed() >= RESTART_BACKOFF_RESET {
                backoff = RESTART_BACKOFF_MIN;
            }
            error!(
                reason = describe(result),
                restart_in = ?backoff,
                "the runtime key pull stopped; restarting"
            );
            tokio::select! {
                _ = tokio::time::sleep(backoff) => {}
                _ = shutdown.changed() => return,
            }
            backoff = (backoff * 2).min(RESTART_BACKOFF_MAX);
        }
    }))
}

/// [`pull_keys`] at once, then every [`TICK_INTERVAL`] and whenever the VTA
/// announces a key change, until `shutdown`. A task of its own, so a fetch
/// waiting on the VTA holds up no expiry, reload or listener rebuild.
pub async fn run<H: KeyPullHost>(host: H, mut shutdown: watch::Receiver<bool>) {
    let mut tick = tokio::time::interval(TICK_INTERVAL);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut listener = Listener::new();
    let work = async {
        loop {
            tokio::select! {
                _ = tick.tick() => {
                    pull_keys(&host).await;
                    listener.keep(&host).await;
                }
                heard = listener.heard() => {
                    if let Some(notice) = heard {
                        if hear(&host, notice).await {
                            pull_keys(&host).await;
                        }
                        listener.keep(&host).await;
                    }
                }
            }
        }
    };
    // Whatever is in flight is dropped at shutdown, not waited out.
    tokio::select! {
        () = work => {}
        _ = shutdown.changed() => {}
    }
}
