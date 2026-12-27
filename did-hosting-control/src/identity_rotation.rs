//! Rotation of the control plane's *own* DID identity.
//!
//! Three entry points, all of which end in the same place — the live set in
//! [`ServiceIdentity`]
//! changes. The listener shares the identity's secrets resolver, so keys
//! reach it at once; it is rebuilt only when its mediator or transports
//! change, or signing is suspended or resumed:
//!
//! - [`on_did_published`] — the trigger. Fires from the publish path on every
//!   publish of a DID, and does real work only when the DID is ours.
//! - [`expire_due`] — the reaper, the `identity-expiry` tick of the control
//!   plane's background tasks. Drops generations whose grace
//!   period has elapsed.
//! - [`reload_now`] — the periodic backstop, for identity changes that never
//!   went through our publish path (an out-of-band update, or one applied while
//!   the process was down).
//!
//! The listener is rebuilt in place with `remove_listener` / `add_listener`,
//! which take `&self`. The `DIDCommService` itself is never replaced — only the
//! one listener it holds for our DID — so the `OnceLock` in `AppState` stays
//! sound and no other state has to be re-threaded.

use std::sync::Arc;
use std::time::Duration;

use affinidi_messaging_didcomm_service::{DIDCommService, ListenerConfig};
use async_trait::async_trait;
use did_hosting_common::server::didcomm_profile::rebuild_own_listener;
use did_hosting_common::server::identity::{
    self, DEFAULT_RELOAD_INTERVAL, DEFAULT_SWEEP_INTERVAL, ReloadOutcome, ServiceIdentity,
    mnemonic_from_did,
};
use did_hosting_common::server::own_mediator::{self, MessagingHost};
use did_hosting_common::server::store::Store;
use tokio_util::sync::CancellationToken;
use tracing::{debug, error, info, warn};

use crate::secret_store::create_secret_store;
use crate::server::AppState;
use did_hosting_common::server::error::AppError;

/// The listener id the control plane registers its DID under. Must match
/// `server::start_didcomm_service`, or the rebuild would add a second listener
/// for the same DID and the framework would reject it as a duplicate.
pub(crate) const LISTENER_ID: &str = "control";

#[cfg(test)]
thread_local! {
    /// How many times [`on_did_published`] recognised our own DID on this
    /// thread — lets a test assert a publish path reaches the reload without
    /// standing up a resolvable identity. Thread-local because `#[tokio::test]`
    /// runs on a current-thread runtime and tests run in parallel.
    pub(crate) static OWN_DID_RELOADS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// Called after any DID is published. Rotates the service identity if the DID
/// that changed was our own.
///
/// Cheap and safe on the hot path: the mnemonic comparison rejects the
/// overwhelming majority of publishes without touching the network, and a
/// publish of our own DID that did not change the identity resolves the
/// document once and no-ops.
///
/// The reload runs in a task of its own and is not waited for. The publish may
/// be a message this service is handling, and a new mediator or a rebuild
/// closes the listener that is running the handler: it would wait for the
/// handler, the handler for it, and the listener would then stop both half way.
pub fn on_did_published(state: &AppState, mnemonic: &str) {
    let Some(server_did) = state.config.server_did.as_deref() else {
        return;
    };
    let Some(ours) = mnemonic_from_did(server_did) else {
        return;
    };
    if ours != mnemonic {
        return;
    }

    #[cfg(test)]
    OWN_DID_RELOADS.with(|n| n.set(n.get() + 1));

    info!(
        mnemonic,
        "our own DID was published — checking for a rotation"
    );
    let state = state.clone();
    state.background.clone().spawn(async move {
        if let Err(e) = reload_now(&state).await {
            error!("identity reload failed: {e}");
        }
    });
}

/// Re-resolve our DID document, rotate if it changed, and rebuild the listener.
pub async fn reload_now(state: &AppState) -> Result<(), AppError> {
    let Some(identity) = state.identity.as_ref() else {
        return Ok(());
    };

    // Reconstructed rather than held in `AppState`: no binary retains a
    // `SecretStore` past startup, and a rotation is rare enough that building
    // one here is free next to the DID resolution it is about to do.
    let secret_store = create_secret_store(&state.config)?;

    // The document may change key assurance level with this reload (a move to
    // level 2). Forget the level wallet sign-in read before the identity
    // changes, not after; a reading is also only ever believed for the
    // signing key it was read for, so no attested step is signed with the new
    // operational key in between (VTI-KEY-087).
    state.oob.forget_level();

    let outcome = identity::reload_service_identity(
        identity,
        &state.store,
        secret_store.as_ref(),
        state.config.mediator_did.as_deref(),
        &state.config.features,
        state.config.identity.rotation_grace_secs(),
    )
    .await;
    // Signing suspended or resumed since the listener was last built,
    // whatever the outcome. The resolver it shares already withholds or holds
    // the signing keys; the rebuild is what forces a fresh mediator login, so
    // after a revocation no session authenticated with the withdrawn key
    // stays open. Claimed once across concurrent reloads; a failed rebuild
    // gives the claim back, so the next reload retries.
    if let Some(claim) = identity.claim_listener_rebuild(outcome.as_ref().ok()) {
        info!("signing suspended or resumed — rebuilding listener");
        if let Err(e) = rebuild_listener(state).await {
            identity.release_listener_claim(claim);
            return Err(e);
        }
    }
    let outcome = outcome?;

    match outcome {
        ReloadOutcome::Unchanged => debug!("service identity unchanged"),
        ReloadOutcome::MetadataUpdated { generation } => {
            // Not a rotation — protocols/mediator changed but the keys did not.
            // Rebuild the listener so a transport change takes effect; no key
            // material moved, no drain needed.
            info!(
                generation,
                "service identity metadata updated (no key rotation) — rebuilding listener"
            );
            rebuild_listener(state).await?;
        }
        ReloadOutcome::KeySetChanged {
            generation,
            metadata_changed,
            held_over,
        } => {
            // The key-agreement or post-quantum signing keys changed while the
            // X25519 and signing keys did not (a rotation of only the ML-KEM or
            // MLKEM768-X25519 key, say). Reloaded in place into the secrets
            // resolver the listener shares, and the TSP decryption keys named
            // again, so the connection keeps its websocket. Rebuilt only when
            // the transports or the mediator changed too.
            info!(
                generation,
                held_over,
                metadata_changed,
                "service identity key set reloaded in place (no rotation)"
            );
            if metadata_changed {
                rebuild_listener(state).await?;
            }
        }
        ReloadOutcome::Established { generation } => {
            // Not a rotation — the first real look at our own DID document, now
            // that we are serving it. The listener (if any) was built on guessed
            // kids, so it has to be rebuilt on the real ones.
            info!(
                generation,
                "service identity established — rebuilding listener"
            );
            rebuild_listener(state).await?;
        }
        ReloadOutcome::RotatedWithoutOverlap { generation, ka_kid } => {
            // Loud on purpose: the operator asked for a rotation and got one, but
            // without the grace window they are almost certainly expecting.
            error!(
                generation,
                ka_kid = %ka_kid,
                "identity rotated WITHOUT a grace period — the new key-agreement key reuses the \
                 same verification-method id, and a kid identifies exactly one key, so messages \
                 already encrypted to the previous key CANNOT be decrypted. Peers holding a stale \
                 DID document cannot reach this service until their cache expires. Rotate onto a \
                 NEW fragment for a seamless cutover."
            );
            rebuild_listener(state).await?;
        }
        ReloadOutcome::Unresolvable => {
            warn!("could not resolve our own DID document — identity left as-is");
        }
        ReloadOutcome::Refused { reason } => {
            // Loud on purpose. The service is still running on the old identity
            // while its published document advertises a key it cannot use, so
            // peers who have seen the new document cannot reach it.
            error!(
                "REFUSED to rotate the service identity: {reason}. The published DID document and \
                 the secret store disagree — the service is still using the previous key. Write \
                 the new key to the secret store, then publish the DID."
            );
        }
        ReloadOutcome::Rotated {
            new_generation,
            retired_generation,
            expires_at,
            listener_changed,
        } => {
            info!(
                new_generation,
                retired_generation, expires_at, listener_changed, "service identity rotated"
            );
            // The new keys already reached the running listener through the
            // secrets resolver it shares, so a rotation on the same transports
            // keeps the connection (and the TSP decryption keys named on it).
            // A new mediator is followed below, for every outcome.
            if listener_changed {
                rebuild_listener(state).await?;
            }
        }
    }

    // The document may name another mediator: move to it, or try again to.
    own_mediator::follow(state).await
}

/// The runtime key pull's own loop ([`pull_keys`] at once, then every
/// [`did_hosting_common::server::key_pull::TICK_INTERVAL`]): the first tick
/// is the boot pull. Stops at shutdown, a fetch in flight with it.
pub async fn run_key_pull_loop(state: AppState, mut shutdown: tokio::sync::watch::Receiver<bool>) {
    let mut tick = tokio::time::interval(did_hosting_common::server::key_pull::TICK_INTERVAL);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        tokio::select! {
            _ = tick.tick() => {
                // A fetch in flight is dropped at shutdown, not waited out.
                tokio::select! {
                    _ = pull_keys(&state) => {}
                    _ = shutdown.changed() => break,
                }
            }
            _ = shutdown.changed() => break,
        }
    }
}

/// One tick of the runtime key pull: when a reload found keys the DID
/// document lists and the secret store does not hold, fetch them from the
/// VTA and install them through the one install path, then reload; once the
/// identity has stopped operating, stop the listener (its rebuild removes it
/// and adds nothing back). See [`did_hosting_common::server::key_pull`].
pub async fn pull_keys(state: &AppState) {
    use did_hosting_common::server::key_pull::{PullContext, PullOutcome};
    let Some(identity) = state.identity.as_ref() else {
        return;
    };
    let Some(pull) = identity.key_pull() else {
        return;
    };
    // One tick at a time: a fetch can take up to its timeout.
    let Some(_running) = pull.try_begin() else {
        return;
    };
    let secret_store = match create_secret_store(&state.config) {
        Ok(store) => store,
        Err(e) => {
            warn!("the runtime key pull cannot open the secret store: {e}");
            return;
        }
    };
    let ctx = PullContext {
        identity,
        store: &state.store,
        secret_store: secret_store.as_ref(),
        server_did: state.config.server_did.as_deref(),
        retain_secs: state.config.identity.rotation_grace_secs(),
    };
    if let PullOutcome::Installed { .. } = pull.tick(&ctx).await
        && let Err(e) = reload_now(state).await
    {
        error!("identity reload after the key pull failed: {e}");
    }
    // Whenever the identity has stopped operating (withdrawn, halted, or
    // restored withdrawn at boot), the listener goes, retried until it has.
    if pull.listener_needs_stopping(identity) {
        match rebuild_listener(state).await {
            Ok(()) => pull.note_listener_stopped(),
            Err(e) => error!("stopping the listener of a withdrawn identity failed: {e}"),
        }
    }
}

/// Rebuild the DIDComm listener against the current live set.
///
/// Needed when what the listener carries changes (its mediator, its
/// transports, the kids of a first establish), and on a change of suspension
/// state. Not for keys alone: the listener shares the identity's secrets
/// resolver (`didcomm_profile::listener_tdk_config`), so a key loaded or
/// dropped reaches the running connection without a rebuild.
async fn rebuild_listener(state: &AppState) -> Result<(), AppError> {
    let Some(svc) = state.didcomm_service.get() else {
        debug!("no messaging service running — nothing to rebuild");
        return Ok(());
    };
    let Some(identity) = state.identity.as_ref() else {
        return Ok(());
    };
    let Some(mediator_did) = identity.mediator_did() else {
        return Ok(());
    };

    // The same builder boot uses: union across live generations (a generation
    // retiring out of DIDComm while the current identity is TSP-only still has
    // peers delivering DIDComm to it until it expires), reconciled against what
    // our DID document advertises, with the persistent TSP relationship store.
    rebuild_own_listener(svc, LISTENER_ID, identity, &mediator_did, &state.store).await?;
    Ok(())
}

#[async_trait]
impl MessagingHost for AppState {
    const LISTENER_ID: &'static str = LISTENER_ID;

    fn identity(&self) -> Option<&Arc<ServiceIdentity>> {
        self.identity.as_ref()
    }

    fn store(&self) -> &Store {
        &self.store
    }

    fn messaging(&self) -> Option<&DIDCommService> {
        self.didcomm_service.get()
    }

    async fn start_service(
        &self,
        listeners: Vec<ListenerConfig>,
        shutdown: CancellationToken,
    ) -> Result<DIDCommService, AppError> {
        crate::server::start_own_service(self, listeners, shutdown).await
    }
}

/// Follow the mediator the DID document lists, and go on draining any this
/// service moved away from ([`own_mediator::follow`]), in the background:
/// once at start-up, when the messaging service is up. Every reload does it
/// after.
pub fn spawn_follow_mediator(state: &AppState) {
    let state = state.clone();
    tokio::spawn(async move {
        if let Err(e) = own_mediator::follow(&state).await {
            error!("following the DID document's mediator failed: {e}");
        }
    });
}

/// Expire generations past their grace period — and any that were retired out of
/// band, by the offline CLI or another process sharing the store.
///
/// Local only. Rebuilds the listener when the live set actually shrank.
pub async fn expire_due(state: &AppState) {
    let Some(identity) = state.identity.as_ref() else {
        return;
    };

    let reaped = identity::run_sweep_once(identity, &state.store).await;
    if reaped > 0 {
        // The live set shrank, so the profile must lose the expired secrets —
        // otherwise the next reconnect would re-seed them from the stale vector
        // and the key would come back from the dead.
        if let Err(e) = rebuild_listener(state).await {
            error!("failed to rebuild the listener after expiring {reaped} generation(s): {e}");
        }
    }
}

/// Expire one generation immediately, regardless of its grace period.
///
/// The compromise response. Messages still addressed to the old key stop
/// decrypting at once — that is the point, and the caller is expected to have
/// meant it.
pub async fn retire_generation_now(state: &AppState, generation_id: u64) -> Result<(), AppError> {
    let Some(identity) = state.identity.as_ref() else {
        return Err(AppError::Config("no service identity loaded".into()));
    };
    let secret_store = create_secret_store(&state.config)?;

    identity::retire_generation_now(identity, &state.store, secret_store.as_ref(), generation_id)
        .await?;

    rebuild_listener(state).await?;

    warn!(
        generation_id,
        "identity generation retired immediately — messages still addressed to its \
         key-agreement key will no longer decrypt"
    );
    Ok(())
}

/// How long the expiry sweep waits between passes (local, cheap): the
/// `identity-expiry` tick ([`crate::server::background_tasks`]).
pub const SWEEP_INTERVAL: Duration = DEFAULT_SWEEP_INTERVAL;

/// How long between DID-document re-resolves (network). Five times slower than
/// the expiry sweep: the publish hook already catches a rotation the instant
/// it happens, so this is only a backstop.
pub const RELOAD_INTERVAL: Duration = DEFAULT_RELOAD_INTERVAL;
