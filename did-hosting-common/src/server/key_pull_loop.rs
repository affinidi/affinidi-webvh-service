//! Running the runtime key pull ([`super::key_pull`]) in a service: one loop
//! for the control plane, the server, the witness and the watcher.

use async_trait::async_trait;
use tokio::sync::watch;
use tracing::{error, warn};

use super::config::IdentityConfig;
use super::error::AppError;
use super::key_pull::{PullContext, PullOutcome, TICK_INTERVAL};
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
    let secret_store = match host.open_secret_store() {
        Ok(store) => store,
        Err(e) => {
            warn!("the runtime key pull cannot open the secret store: {e}");
            return;
        }
    };
    let ctx = PullContext {
        identity,
        store: host.store(),
        secret_store: secret_store.as_ref(),
        server_did: host.server_did(),
        retain_secs: host
            .identity_config()
            .rotation_grace_secs(identity.mediator_did().is_some()),
    };
    if let PullOutcome::Installed { .. } = pull.tick(&ctx).await
        && let Err(e) = host.reload_identity().await
    {
        error!("identity reload after the key pull failed: {e}");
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

/// [`pull_keys`] at once, then every [`TICK_INTERVAL`], until `shutdown`. A
/// task of its own, so a fetch waiting on the VTA holds up no expiry, reload
/// or listener rebuild.
pub async fn run<H: KeyPullHost>(host: H, mut shutdown: watch::Receiver<bool>) {
    let mut tick = tokio::time::interval(TICK_INTERVAL);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        tokio::select! {
            _ = tick.tick() => {
                // A fetch in flight is dropped at shutdown, not waited out.
                tokio::select! {
                    _ = pull_keys(&host) => {}
                    _ = shutdown.changed() => break,
                }
            }
            _ = shutdown.changed() => break,
        }
    }
}
