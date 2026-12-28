//! Rotation of the server's *own* DID identity.
//!
//! The mirror of `did_hosting_control::identity_rotation`. Same model, two
//! differences that follow from what a server is:
//!
//! - Its listener id is `server`, not `control`.
//! - An edge has no publish path of its own (no management routes), so its
//!   own DID changes only through a sync update pushed from a control plane
//!   (`MSG_SYNC_UPDATE` → `apply_single_update`), which calls
//!   [`on_did_published`].
//!
//! In **daemon mode this module is inert**, and deliberately so: the embedded
//! server runs no DIDComm listener of its own (CLAUDE.md — the control plane's
//! listener handles the full protocol on the authoritative store), so its
//! `didcomm_service` slot is never filled and `own_mediator` finds nothing to rebuild. The
//! daemon's control plane owns the rotation. Nothing here needs to be
//! conditionally skipped; the no-op falls out.

use std::sync::Arc;
use std::time::Duration;

use affinidi_messaging_didcomm_service::{DIDCommService, ListenerConfig};
use async_trait::async_trait;
use did_hosting_common::server::identity::{
    self, DEFAULT_RELOAD_INTERVAL, DEFAULT_SWEEP_INTERVAL, ReloadOutcome, ServiceIdentity,
    mnemonic_from_did,
};
use did_hosting_common::server::own_mediator::{self, MessagingHost};
use did_hosting_common::server::store::Store;
use tokio::sync::watch;
use tokio_util::sync::CancellationToken;
use tracing::{debug, error, info, warn};

use crate::error::AppError;
use crate::secret_store::create_secret_store;
use crate::server::AppState;

/// Must match the listener id `server::start_didcomm_service` registers, or the
/// rebuild would try to add a *second* listener for the same DID and the
/// framework would reject it as a duplicate.
pub(crate) const LISTENER_ID: &str = "server";

/// How long the expiry sweep waits between passes (local, cheap).
pub const SWEEP_INTERVAL: Duration = DEFAULT_SWEEP_INTERVAL;

/// How long between DID-document re-resolves (network).
pub const RELOAD_INTERVAL: Duration = DEFAULT_RELOAD_INTERVAL;

/// Called after any DID's content changes — whether published directly or
/// applied from a control-plane sync. Rotates the identity if the DID was ours.
///
/// Cheap on the hot path: the mnemonic comparison rejects every other DID
/// without touching the network.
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

    info!(
        mnemonic,
        "our own DID changed — checking for an identity rotation"
    );
    let state = state.clone();
    tokio::spawn(async move {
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

    let secret_store = create_secret_store(&state.config)?;

    let outcome = identity::reload_service_identity(
        identity,
        &state.store,
        secret_store.as_ref(),
        state.config.mediator_did.as_deref(),
        &state.config.features,
        state.config.identity.rotation_hold(),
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
        if let Err(e) = own_mediator::rebuild(state).await {
            identity.release_listener_claim(claim);
            return Err(e);
        }
    }
    let outcome = outcome?;

    match outcome {
        ReloadOutcome::Unchanged => debug!("service identity unchanged"),
        ReloadOutcome::MetadataUpdated { generation } => {
            // Not a rotation — protocols/mediator changed but the keys did not.
            // Rebuild the listener so a transport change (e.g. TSP just enabled)
            // takes effect; no key material moved, no drain needed.
            info!(
                generation,
                "service identity metadata updated (no key rotation) — rebuilding listener"
            );
            own_mediator::rebuild(state).await?;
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
                own_mediator::rebuild(state).await?;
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
            own_mediator::rebuild(state).await?;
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
            own_mediator::rebuild(state).await?;
        }
        ReloadOutcome::Unresolvable => {
            warn!("could not resolve our own DID document — identity left as-is");
        }
        ReloadOutcome::Refused { reason } => {
            // Loud on purpose: the published document now advertises a key this
            // process does not hold, so peers who have seen it cannot reach us.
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
                own_mediator::rebuild(state).await?;
            }
        }
    }

    // The document may name another mediator: move to it, or try again to.
    own_mediator::follow(state).await.map(|_| ())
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
        retain_secs: state
            .config
            .identity
            .rotation_grace_secs(identity.mediator_did().is_some()),
    };
    if let PullOutcome::Installed { .. } = pull.tick(&ctx).await
        && let Err(e) = reload_now(state).await
    {
        error!("identity reload after the key pull failed: {e}");
    }
    // Whenever the identity has stopped operating (withdrawn, halted, or
    // restored withdrawn at boot), the listener goes, retried until it has.
    if pull.listener_needs_stopping(identity) {
        match own_mediator::rebuild(state).await {
            Ok(()) => pull.note_listener_stopped(),
            Err(e) => error!("stopping the listener of a withdrawn identity failed: {e}"),
        }
    }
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

/// Keep the messaging connection where it should be until `shutdown`, in the
/// background ([`own_mediator::keep_following`]): at the mediator the config or
/// the DID document names, and at any this service moved away from that is
/// still being drained.
pub fn spawn_follow_mediator(state: &AppState, shutdown: CancellationToken) {
    tokio::spawn(own_mediator::keep_following(state.clone(), shutdown));
}

/// Expire generations past their grace period — and any that were retired out of
/// band, by the offline CLI or another process sharing the store.
///
/// Local only: no DID resolution. Nothing to rebuild: the running listener
/// shares the identity's secrets resolver, which the keys leave here.
pub async fn expire_due(state: &AppState) {
    if let Some(identity) = state.identity.as_ref() {
        identity::run_sweep_once(identity, &state.store).await;
    }
}

/// The two periodic jobs, on deliberately different cadences.
///
/// **Expiry** is local, so it runs every 60s and retires promptly. **Reload**
/// re-resolves our DID document over the network and is only a *backstop* — the
/// publish and sync hooks already catch a rotation the instant it happens — so
/// it runs every 5 minutes rather than burning ~1,400 self-resolves a day on a
/// check that almost never has anything to say.
pub async fn run_identity_sweep_loop(state: AppState, mut shutdown: watch::Receiver<bool>) {
    let mut expiry = tokio::time::interval(SWEEP_INTERVAL);
    let mut reload = tokio::time::interval(RELOAD_INTERVAL);
    expiry.tick().await;
    reload.tick().await;

    loop {
        tokio::select! {
            _ = expiry.tick() => expire_due(&state).await,
            _ = reload.tick() => {
                if let Err(e) = reload_now(&state).await {
                    debug!("identity backstop reload failed: {e}");
                }
            }
            _ = shutdown.changed() => break,
        }
    }
}

/// The runtime key pull's own loop ([`pull_keys`] at once, then every
/// [`did_hosting_common::server::key_pull::TICK_INTERVAL`]), apart from the
/// identity sweep so a fetch waiting on the VTA never holds up an expiry or
/// a reload. The first tick is the boot pull. Stops at shutdown, a fetch in
/// flight with it.
pub async fn run_key_pull_loop(state: AppState, mut shutdown: watch::Receiver<bool>) {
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

/// Expire one generation immediately, regardless of its grace period.
///
/// The compromise response. Messages still addressed to the old key stop
/// decrypting at once: that is the point. The running listener reads its keys
/// from the resolver they leave here, so it is not rebuilt. It must not be: the
/// request may be a message that listener is handling, and closing it waits
/// for its handlers.
pub async fn retire_generation_now(state: &AppState, generation_id: u64) -> Result<(), AppError> {
    let Some(identity) = state.identity.as_ref() else {
        return Err(AppError::Config("no service identity loaded".into()));
    };
    let secret_store = create_secret_store(&state.config)?;

    identity::retire_generation_now(identity, &state.store, secret_store.as_ref(), generation_id)
        .await?;

    warn!(
        generation_id,
        "identity generation retired immediately — messages still addressed to its \
         key-agreement key will no longer decrypt"
    );
    Ok(())
}
