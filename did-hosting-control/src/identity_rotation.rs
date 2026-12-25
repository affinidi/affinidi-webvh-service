//! Rotation of the control plane's *own* DID identity.
//!
//! Three entry points, all of which end in the same place — the live set in
//! [`ServiceIdentity`](did_hosting_common::server::identity::ServiceIdentity)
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

use std::time::Duration;

use affinidi_messaging_didcomm_service::DIDCommService;
use did_hosting_common::server::didcomm_profile::rebuild_own_listener;
use did_hosting_common::server::identity::{
    self, DEFAULT_RELOAD_INTERVAL, DEFAULT_SWEEP_INTERVAL, IdentityGeneration, ReloadOutcome,
    mnemonic_from_did,
};
use did_hosting_common::server::identity_drain;
use tokio_util::sync::CancellationToken;
use tracing::{debug, error, info, warn};

use crate::messaging;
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
pub async fn on_did_published(state: &AppState, mnemonic: &str) {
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
    if let Err(e) = reload_now(state).await {
        error!("identity reload failed: {e}");
    }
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
        identity::ProtocolSet {
            didcomm: state.config.features.didcomm,
            tsp: state.config.features.tsp,
        },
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
            // Order matters: rebuild first, drain second.
            //
            // `rebuild_listener` re-points the main listener at the *new*
            // mediator. Only once it has let go of the old one is it safe to
            // attach the drain there — otherwise two connections would be
            // pulling the same queue (the live listener's websocket and its
            // periodic offline sync, racing the drain), and the same DID twice
            // on one mediator is exactly what that mediator evicts.
            //
            // The new keys already reached the running listener through the
            // secrets resolver it shares, so a rotation on the same mediator
            // and transports keeps the connection (and the TSP decryption keys
            // named on it). Rebuilt only when the mediator or the transports
            // moved.
            if listener_changed {
                rebuild_listener(state).await?;
            }

            // If the rotation moved us to a different mediator, peers holding a
            // stale DID document are still delivering to the old one. Stay
            // connected to it until the generation expires, or that queue is
            // stranded. A same-mediator key rotation short-circuits inside
            // `spawn_mediator_drain` and costs nothing.
            if let Some(retired) = identity
                .generations()
                .into_iter()
                .find(|g| g.id == retired_generation)
            {
                spawn_mediator_drain(state, retired);
            }
        }
    }

    Ok(())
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

/// Start draining an old mediator, if this generation left one behind.
///
/// A key rotation on the same mediator needs nothing here — the old secret is
/// already in the main listener's profile. Only a *mediator change* strands a
/// queue, and only then does a second connection earn its keep.
///
/// Spawned detached. The task ends when the generation leaves the live set, so
/// it needs no handle: the expiry sweep and the kill switch both act on the live
/// set, and the drain simply notices.
pub fn spawn_mediator_drain(state: &AppState, generation: IdentityGeneration) {
    let Some(identity) = state.identity.clone() else {
        return;
    };
    if !identity_drain::needs_drain(&identity, &generation) {
        return;
    }
    let Some(listener) = identity_drain::drain_listener_config("control", &identity, &generation)
    else {
        return;
    };

    let router = match messaging::build_control_router(state.clone()) {
        Ok(r) => r,
        Err(e) => {
            identity_drain::warn_drain_failed(&generation, &e.to_string());
            return;
        }
    };

    let tsp_enabled = generation.protocols.tsp;
    let drain_state = state.clone();
    let mediator = generation.mediator_did.clone().unwrap_or_default();
    let generation_id = generation.id;

    tokio::spawn(async move {
        info!(
            generation = generation_id,
            mediator = %mediator,
            "connecting to the old mediator to drain messages from peers with a stale DID document"
        );

        // The drain's own service — a *separate* `DIDCommService` instance. Safe
        // because the duplicate-DID guard is per-instance and the mediator's own
        // eviction is per-mediator, so the same DID on two different mediators
        // conflicts at neither end. See `identity_drain` for why an HTTP poll
        // cannot be used instead (it cannot send responses).
        let shutdown = CancellationToken::new();
        let config = identity_drain::drain_service_config(listener);

        let svc = {
            // The on-connect hook names the held TSP decryption keys on the
            // drain's ATM before it receives anything, as on the main listener.
            let builder = DIDCommService::builder(config, router).on_connect(
                did_hosting_common::server::didcomm_profile::identity_connect_hook(Some(
                    identity.clone(),
                )),
            );
            if tsp_enabled {
                builder.tsp_handler(crate::tsp::WebvhTspHandler::new(drain_state))
            } else {
                builder
            }
            .start(shutdown.clone())
            .await
        };

        let svc = match svc {
            Ok(svc) => svc,
            Err(e) => {
                identity_drain::warn_drain_failed(&generation, &e.to_string());
                return;
            }
        };

        // Runs until the generation expires or an operator retires it early.
        identity_drain::wait_until_generation_retires(identity, generation_id).await;

        shutdown.cancel();
        svc.shutdown().await;
        info!(
            generation = generation_id,
            mediator = %mediator,
            "old-mediator drain stopped"
        );
    });
}

/// Restart any drains a previous process had running.
///
/// Called once, after the main listener is up. A restart part-way through a
/// drain window must reconnect to the old mediator, or the queue sitting there is
/// abandoned for good — which is the whole reason the generation is persisted.
pub fn resume_mediator_drains(state: &AppState) {
    let Some(identity) = state.identity.as_ref() else {
        return;
    };
    for generation in identity_drain::generations_needing_drain(identity) {
        spawn_mediator_drain(state, generation);
    }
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
