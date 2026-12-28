//! Following the mediator the service's own DID document names, with no
//! restart and no lost message.
//!
//! # Which mediator
//!
//! `mediator_did` in the config is a pin and wins; not set, the
//! document's (TSP's service first, then DIDComm's, of the transports served).
//! Every reload records the choice ([`OwnMessaging::wanted_mediator`]);
//! [`follow`], run after it, makes it so.
//!
//! A document moves the service only when its DID method proves which version
//! it is ([`super::proven_document`]) and that version is not older than the
//! newest one seen. Otherwise whoever controls the web host the DID is
//! published on, or a cache in front of it, could move the service to a
//! mediator of its choice by serving an old document or its own. `did:web` proves
//! nothing, so a service with one stays on the mediator it has, says so in
//! health, and needs `mediator_did`.
//!
//! # The move
//!
//! A mediator allows one connection per DID, so there is at most one session
//! at each. To move from the old mediator to the new one, [`follow`]:
//!
//! 1. opens a session at the new one, with the real message handlers, while
//!    the old one goes on working. If it does not connect, nothing changed:
//!    the service stays where it is, health warns, and it is tried again;
//! 2. records the new mediator as current and the old one as draining until
//!    messages queued there have expired ([`super::hold`]), in one write;
//! 3. closes the trial session and points the main listener at the new
//!    mediator, which queues what arrives in between;
//! 4. attaches a drain listener to the old mediator. A peer with a cached copy
//!    of the old document still delivers there, and is answered: a drain runs
//!    the same handlers.
//!
//! A start moves the same way: the service comes up on the mediator it used
//! last, and [`follow`] moves it. Only a service that has used none yet has
//! nothing to stay on, and takes the new one untried.
//!
//! A drain is recorded, so a restart before its time is up connects again.
//! Moving back to a mediator that is being drained ends that drain first. At
//! most [`MAX_DRAINS`] are kept.
//!
//! # Keeping it so
//!
//! [`keep_following`] runs for the life of the service. It retries a move and
//! a drain that failed, puts back a main listener that is missing for whatever
//! reason, and reports a mediator that stopped answering.
//!
//! # Why a second session, not a poll
//!
//! `fetch_messages` over the old mediator's REST API could read the queue but
//! not answer it: a reply needs a live, authenticated connection. And two
//! fetchers of one queue (a poll beside a listener) would race.
//!
//! [`OwnMessaging::wanted_mediator`]: super::own_messaging::OwnMessaging::wanted_mediator

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use affinidi_messaging_didcomm_service::{DIDCommService, ListenerConfig, ListenerState};
use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;
use tracing::{debug, error, info, warn};

use super::auth::session::now_epoch;
use super::didcomm_profile::{build_own_listener, rebuild_own_listener};
use super::error::AppError;
use super::identity::{self, ServiceIdentity};
use super::own_messaging::{Disagreement, ListedMessaging, Transport, TransportPolicy};
use super::store::Store;
use crate::scid::same_reference;

/// How long the trial session at a new mediator has to connect.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(30);

/// How long [`start`] waits for the mediator's DID document. A mediator that
/// takes longer is connected to by [`keep_following`].
const START_WAIT: Duration = Duration::from_secs(10);

/// How often a drain checks whether its time is up.
const DRAIN_POLL: Duration = Duration::from_secs(15);

/// How often [`keep_following`] looks again when all is as it should be, and
/// the longest it waits when not.
const WATCH: Duration = Duration::from_secs(30);

/// How soon [`keep_following`] first tries again what failed.
const FIRST_RETRY: Duration = Duration::from_secs(2);

/// How many old mediators are drained at once. Each is a connection of its
/// own, and a document can name a new mediator as often as it is published.
pub const MAX_DRAINS: usize = 4;

/// A mediator this service moved away from and still collects from.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MediatorDrain {
    pub mediator_did: String,
    /// When the service moved away from it.
    pub since: u64,
    /// When messages queued there have expired.
    pub until: u64,
}

/// The drains left after moving from `old` to `new` at `now`: those not over
/// yet, less `new` (its queue is the main listener's again), plus `old`. Past
/// [`MAX_DRAINS`], the ones that would end first are given up.
pub(crate) fn after_move(
    mut drains: Vec<MediatorDrain>,
    old: Option<&str>,
    new: &str,
    now: u64,
    hold: u64,
) -> Vec<MediatorDrain> {
    drains.retain(|d| {
        d.until > now
            && !same_reference(&d.mediator_did, new)
            && !old.is_some_and(|old| same_reference(&d.mediator_did, old))
    });
    if let Some(old) = old.filter(|old| !same_reference(old, new)) {
        drains.push(MediatorDrain {
            mediator_did: old.to_string(),
            since: now,
            until: now.saturating_add(hold),
        });
    }
    drains.sort_by_key(|d| d.until);
    while drains.len() > MAX_DRAINS {
        let given_up = drains.remove(0);
        error!(
            mediator = %given_up.mediator_did,
            until = given_up.until,
            "the mediator changed more than {MAX_DRAINS} times while old ones were still being \
             drained: this one is no longer collected from, and messages still queued there are \
             lost"
        );
    }
    drains
}

/// Which mediator to use, and where the config and the document disagree
/// about it. `None`: stay where it is, as neither names one that may be used.
///
/// `proven`: the document's version is known, and not older than one already
/// seen. One that is not `proven` moves nothing (see the [module docs](self)).
/// `in_use` is the mediator the service is on.
pub(crate) fn choose(
    policy: TransportPolicy,
    pin: Option<&str>,
    listed: &ListedMessaging,
    proven: bool,
    in_use: Option<&str>,
) -> (Option<String>, Vec<Disagreement>) {
    // Only a transport that is served counts: the mediator listed for one that
    // is off on purpose is no reason to move.
    let served = |t: Transport| {
        (policy.get(t) != Some(false))
            .then(|| listed.mediator(t))
            .flatten()
    };
    let (tsp, didcomm) = (served(Transport::Tsp), served(Transport::Didcomm));
    let Some(chosen) = tsp.or(didcomm) else {
        return (pin.map(str::to_string), Vec::new());
    };
    let mut found = Vec::new();
    if let (Some(tsp), Some(didcomm)) = (tsp, didcomm)
        && !same_reference(tsp, didcomm)
    {
        found.push(Disagreement::MediatorsDiffer {
            tsp: tsp.to_string(),
            didcomm: didcomm.to_string(),
        });
    }
    match pin {
        Some(pin) if !same_reference(pin, chosen) => {
            found.push(Disagreement::MediatorPinned {
                pinned: pin.to_string(),
                listed: chosen.to_string(),
            });
            (Some(pin.to_string()), found)
        }
        // The config's spelling of the same DID, so a node that pins it sees
        // no change.
        Some(pin) => (Some(pin.to_string()), found),
        None if proven => (Some(chosen.to_string()), found),
        None => {
            if !in_use.is_some_and(|m| same_reference(m, chosen)) {
                found.push(Disagreement::MediatorNotProven {
                    listed: chosen.to_string(),
                });
            }
            (None, found)
        }
    }
}

/// The drain listeners running, by mediator.
#[derive(Default)]
pub(crate) struct RunningDrains(HashMap<String, (CancellationToken, JoinHandle<()>)>);

/// What following the mediator needs of a service. Implemented by the state of
/// the control plane (and so the daemon), the server, the witness and the
/// watcher; everything else about a move is here, once.
#[async_trait]
pub trait MessagingHost: Clone + Send + Sync + 'static {
    /// The id of the service's main listener.
    const LISTENER_ID: &'static str;

    fn identity(&self) -> Option<&Arc<ServiceIdentity>>;
    fn store(&self) -> &Store;
    /// The running messaging service, once started.
    fn messaging(&self) -> Option<&DIDCommService>;
    /// Start a messaging service with `listeners` and this service's handlers
    /// ([`super::own_messaging::own_service_builder`]).
    async fn start_service(
        &self,
        listeners: Vec<ListenerConfig>,
        shutdown: CancellationToken,
    ) -> Result<DIDCommService, AppError>;
}

/// Start the service's messaging, with its main listener if the mediator's DID
/// document can be read soon ([`START_WAIT`]), and without one otherwise:
/// [`keep_following`] adds it. So neither an unreachable mediator nor none at
/// all keeps a service from starting, or from stopping. `None` when it may not
/// message as its DID at all.
pub async fn start<H: MessagingHost>(
    host: &H,
    shutdown: CancellationToken,
) -> Result<Option<DIDCommService>, AppError> {
    let Some(identity) = host.identity() else {
        info!("no identity loaded (server_did not set?): messaging disabled");
        return Ok(None);
    };
    // Keys withdrawn by the VTA (`key_pull`), or the identity halted: no
    // listener, at boot as after a rebuild.
    if identity.withdrawn() {
        warn!(
            security_alert = true,
            "this service has stopped operating as its DID (see the key pull's alert); the \
             messaging service is not started"
        );
        return Ok(None);
    }
    let Some(mediator) = identity.mediator_did() else {
        info!(
            did = %identity.did,
            "no mediator known: messaging starts when the DID document lists one, or with \
             mediator_did in the config"
        );
        return Ok(Some(host.start_service(Vec::new(), shutdown).await?));
    };
    // On a cold start the mediator's DID may be hosted by a service that is
    // not up yet, and a listener built against it fails with a cryptic error.
    let resolved = tokio::select! {
        r = tokio::time::timeout(START_WAIT, identity.did_resolver.resolve(&mediator)) => {
            matches!(r, Ok(Ok(_)))
        }
        _ = shutdown.cancelled() => false,
    };
    if !resolved {
        warn!(
            did = %identity.did,
            %mediator,
            "the mediator's DID document cannot be read yet: the service starts without a \
             messaging connection and goes on trying"
        );
        return Ok(Some(host.start_service(Vec::new(), shutdown).await?));
    }
    let (listener, transports) =
        build_own_listener(H::LISTENER_ID, identity, &mediator, host.store()).await?;
    let service = host.start_service(vec![listener], shutdown).await?;
    identity
        .own_messaging()
        .note_connected(Some(mediator.clone()));
    info!(
        did = %identity.did,
        %mediator,
        didcomm = transports.didcomm,
        tsp = transports.tsp,
        "messaging service started"
    );
    Ok(Some(service))
}

/// [`follow`] at once and then for as long as the service runs: often while
/// something is not as it should be, every [`WATCH`] otherwise. Ends at
/// `shutdown`.
pub async fn keep_following<H: MessagingHost>(host: H, shutdown: CancellationToken) {
    let mut wait = FIRST_RETRY;
    loop {
        tokio::select! {
            _ = shutdown.cancelled() => return,
            followed = follow(&host) => match followed {
                Ok(true) => wait = WATCH,
                Ok(false) => {}
                Err(e) => warn!("following the DID document's mediator failed, trying again: {e}"),
            },
        }
        check_session(&host, now_epoch()).await;
        tokio::select! {
            _ = shutdown.cancelled() => return,
            _ = tokio::time::sleep(wait) => {}
        }
        wait = (wait * 2).min(WATCH);
    }
}

/// Record whether the main listener is connected at `now`, for health
/// ([`Disagreement::MediatorDown`]).
pub async fn check_session<H: MessagingHost>(host: &H, now: u64) {
    let (Some(identity), Some(service)) = (host.identity(), host.messaging()) else {
        return;
    };
    let own = identity.own_messaging();
    let expected = (!identity.withdrawn())
        .then(|| identity.mediator_did())
        .flatten();
    let running = listener_state::<H>(service).await == Some(ListenerState::Running);
    own.note_session(&identity.did, expected.filter(|_| !running), now);
}

async fn listener_state<H: MessagingHost>(service: &DIDCommService) -> Option<ListenerState> {
    let listeners = service.list_listeners().await;
    let main = listeners.into_iter().find(|l| l.id == H::LISTENER_ID);
    main.map(|l| l.state)
}

/// Build the main listener again on the current identity: what it carries
/// changed, or the mediator must see a fresh login. Nothing to do before the
/// messaging service is up or a mediator is known.
///
/// One at a time with [`follow`], which replaces the same listener. The work
/// runs in a task of its own, to its end: closing the listener waits for the
/// messages it is handling, so a caller that is itself handling one is given
/// up on part-way, and must not leave the service with no listener.
pub async fn rebuild<H: MessagingHost>(host: &H) -> Result<(), AppError> {
    let host = host.clone();
    tokio::spawn(async move {
        let (Some(identity), Some(service)) = (host.identity(), host.messaging()) else {
            debug!("no messaging service running: nothing to rebuild");
            return Ok(());
        };
        let _moving = identity.own_messaging().moving.lock().await;
        let Some(mediator) = identity.mediator_did() else {
            return Ok(());
        };
        rebuild_own_listener(service, H::LISTENER_ID, identity, &mediator, host.store())
            .await
            .map(|_| ())
    })
    .await
    .map_err(|e| AppError::Internal(format!("the listener rebuild did not finish: {e}")))?
}

/// Use the mediator the last reload chose, moving to it if needed, and see
/// that the main listener and every drain that is not over are running. Run
/// after each reload and by [`keep_following`]; safe to repeat, and one at a
/// time. Whether all is as it should be: `false` when something is worth
/// trying again soon.
pub async fn follow<H: MessagingHost>(host: &H) -> Result<bool, AppError> {
    let Some(identity) = host.identity() else {
        return Ok(true);
    };
    let own = identity.own_messaging();
    let mut drains = own.moving.lock().await;
    if identity.withdrawn() {
        return Ok(true);
    }
    let mut settled = true;
    if let Err(e) = identity::load_drains(identity, host.store()).await {
        warn!("the mediators to drain cannot be read, trying again: {e}");
        settled = false;
    }
    let current = identity.mediator_did();
    let moving_to = own.wanted_mediator().filter(|wanted| {
        !current
            .as_deref()
            .is_some_and(|c| same_reference(c, wanted))
    });

    match moving_to {
        None => own.note_unreachable(&identity.did, None),
        Some(new) => {
            stop_drain(&mut drains, &new).await;
            // Something works now, so the new mediator is tried first.
            let tried = match (&current, host.messaging()) {
                (Some(_), Some(_)) => try_session(host, identity, &new).await,
                _ => Ok(()),
            };
            match tried {
                Ok(()) => {
                    identity::adopt_mediator(identity, host.store(), &new).await?;
                    own.note_unreachable(&identity.did, None);
                    info!(
                        did = %identity.did,
                        from = current.as_deref().unwrap_or("none"),
                        to = %new,
                        "moving to another mediator"
                    );
                }
                Err(e) => {
                    debug!("trial session at {new}: {e}");
                    own.note_unreachable(&identity.did, Some(new));
                    settled = false;
                }
            }
        }
    }

    // The main listener first, off the old mediator, then the drain there: two
    // sessions of one DID at one mediator evict each other.
    let connected = connect_main(host, identity).await;
    resume_drains(host, identity, &mut drains);
    connected.map(|()| settled)
}

/// Point the main listener at the current mediator, unless it is there.
async fn connect_main<H: MessagingHost>(
    host: &H,
    identity: &Arc<ServiceIdentity>,
) -> Result<(), AppError> {
    let (Some(service), Some(mediator)) = (host.messaging(), identity.mediator_did()) else {
        return Ok(());
    };
    // Asked of the messaging service, not only remembered: a listener that is
    // gone, however that came about, is put back.
    let there = matches!(
        listener_state::<H>(service).await,
        Some(ListenerState::Running | ListenerState::Connecting)
    );
    if there && identity.own_messaging().connected().as_deref() == Some(mediator.as_str()) {
        return Ok(());
    }
    rebuild_own_listener(service, H::LISTENER_ID, identity, &mediator, host.store())
        .await
        .map(|_| ())
}

/// Open a session at `mediator` with the real handlers and close it again:
/// whether the service can work there.
async fn try_session<H: MessagingHost>(
    host: &H,
    identity: &Arc<ServiceIdentity>,
    mediator: &str,
) -> Result<(), AppError> {
    let alias = format!("{}-next", H::LISTENER_ID);
    let connect = async {
        let (listener, _) = build_own_listener(&alias, identity, mediator, host.store()).await?;
        let shutdown = CancellationToken::new();
        let service = host.start_service(vec![listener], shutdown).await?;
        let connected = service.wait_connected(&alias, CONNECT_TIMEOUT).await;
        service.shutdown().await;
        connected.map_err(|e| AppError::Internal(format!("no session at {mediator}: {e}")))
    };
    let connected = connect.await;
    identity.forget_connection(&alias);
    connected
}

/// Stop the drain at `mediator`, if one runs, and wait until it has.
async fn stop_drain(drains: &mut RunningDrains, mediator: &str) {
    let running: Vec<String> = drains
        .0
        .keys()
        .filter(|m| same_reference(m, mediator))
        .cloned()
        .collect();
    for key in running {
        if let Some((stop, task)) = drains.0.remove(&key) {
            stop.cancel();
            let _ = task.await;
        }
    }
}

/// Stop every drain and wait until it has: at shutdown, or before the same
/// store is started again in one process. They are not forgotten.
pub async fn stop_drains<H: MessagingHost>(host: &H) {
    let Some(identity) = host.identity() else {
        return;
    };
    let mut drains = identity.own_messaging().moving.lock().await;
    for (_, (stop, task)) in drains.0.drain() {
        stop.cancel();
        let _ = task.await;
    }
}

/// Start a drain for each mediator recorded as draining that has none running.
fn resume_drains<H: MessagingHost>(
    host: &H,
    identity: &Arc<ServiceIdentity>,
    drains: &mut RunningDrains,
) {
    drains.0.retain(|_, (_, task)| !task.is_finished());
    let current = identity.mediator_did();
    for drain in identity.own_messaging().drains() {
        let is_current = current
            .as_deref()
            .is_some_and(|c| same_reference(c, &drain.mediator_did));
        if is_current || drain.until <= now_epoch() || drains.0.contains_key(&drain.mediator_did) {
            continue;
        }
        let stop = CancellationToken::new();
        let key = drain.mediator_did.clone();
        let task = tokio::spawn(run_drain(
            host.clone(),
            identity.clone(),
            drain,
            stop.clone(),
        ));
        drains.0.insert(key, (stop, task));
    }
}

/// Collect from a mediator this service moved away from, answering as usual,
/// until its time is up, `stop`, or the keys are withdrawn.
async fn run_drain<H: MessagingHost>(
    host: H,
    identity: Arc<ServiceIdentity>,
    drain: MediatorDrain,
    stop: CancellationToken,
) {
    let mediator = drain.mediator_did.as_str();
    let alias = format!("{}-drain-{}", H::LISTENER_ID, drain.since);
    info!(
        %mediator,
        until = drain.until,
        "connecting to the old mediator to drain messages from peers with a stale DID document"
    );
    // Its own service: one refuses two listeners for one DID.
    let started = async {
        let (listener, _) = build_own_listener(&alias, &identity, mediator, host.store()).await?;
        host.start_service(vec![listener], CancellationToken::new())
            .await
    }
    .await;
    let service = match started {
        Ok(service) => service,
        Err(e) => {
            // Tried again by the next `follow`.
            warn!(
                %mediator,
                "could not connect to the old mediator to drain it: {e}. Messages queued there \
                 by peers holding a stale DID document wait until it can be. If the DID has been \
                 deregistered from that mediator, they cannot be recovered."
            );
            return;
        }
    };

    let mut poll = tokio::time::interval(DRAIN_POLL);
    let over = loop {
        tokio::select! {
            _ = stop.cancelled() => break false,
            _ = poll.tick() => {}
        }
        if identity.withdrawn() {
            break false;
        }
        if now_epoch() >= drain.until {
            break true;
        }
    };
    service.shutdown().await;
    // Its connection takes no more TSP decryption keys: release it.
    identity.forget_connection(&alias);
    if over && let Err(e) = identity::end_drain(&identity, host.store(), &drain).await {
        warn!(%mediator, "could not forget the finished drain: {e}");
    }
    info!(%mediator, over, "old-mediator drain stopped");
}

#[cfg(test)]
#[path = "own_mediator_tests.rs"]
mod tests;
