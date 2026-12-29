//! Which messaging transports this service serves, decided from its own DID
//! document and its config, and what happens to a message on one it does not.
//!
//! # The document leads, the config can overrule it
//!
//! Peers reach a service over the transports its DID document lists. Each
//! transport in the config (`features.didcomm`, `features.tsp`) is therefore a
//! three-way switch ([`TransportPolicy`]):
//!
//! - **not set** — the document decides, at start and at every reload, with no
//!   restart;
//! - **`true`** — on, whatever the document lists;
//! - **`false`** — off on purpose. A document that lists the transport does
//!   not turn it on; the disagreement is logged and reported in health.
//!
//! # No message is lost to the setting
//!
//! The messaging framework acknowledges, and so deletes, every frame of a
//! protocol its listener does not carry. Peers would lose messages in silence
//! whenever the document lists a transport the listener was not built for:
//! for good when it is off, and until the next reload when it is new. So every
//! listener of the service's own DID carries both protocols, always, and the
//! choice is made here, per message ([`GatedDidcomm`], [`GatedTsp`]):
//!
//! - a transport that is not off on purpose is served, before the reload that
//!   notices the document changed as after it;
//! - on one that is off, a request is refused with an answer (retryable, so a
//!   sender that queues keeps it), logged, and counted. It is acknowledged
//!   because it was answered, never as if it had been handled.
//!
//! Three kinds of message cannot be answered; they are logged, counted and
//! gone: a DIDComm message with no authenticated sender, a TSP payload that is
//! no Trust Task (nothing in it an answer could name), and any message whose
//! answer the mediator does not take.
//!
//! Leaving a refused message in the mediator's queue instead would block the
//! queue: the framework fetches the oldest batch first, so enough refused
//! messages would keep it from ever reaching the ones behind them.

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use affinidi_messaging_didcomm::{Message, UnpackMetadata};
use affinidi_messaging_didcomm_service::{
    DIDCommHandler, DIDCommResponse, DIDCommServiceError, HandlerContext,
    MESSAGE_PICKUP_STATUS_TYPE, TspHandler, TspResponse, transport::PROBLEM_REPORT_TYPE,
};
use async_trait::async_trait;
use serde_json::Value;
use tracing::{error, info, warn};
use trust_tasks_rs::{RejectReason, TrustTask};

use super::config::FeaturesConfig;
use super::identity::{ProtocolSet, ServiceIdentity};
use super::own_mediator::{MediatorDrain, RunningDrains};
use super::tsp_binding;

/// A messaging transport carried on the service's mediator connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Transport {
    Didcomm,
    Tsp,
}

impl Transport {
    /// Both, in the order health reports them.
    pub const ALL: [Self; 2] = [Self::Didcomm, Self::Tsp];

    /// The DID document service type that lists it.
    pub fn service_type(self) -> &'static str {
        match self {
            Self::Didcomm => "DIDCommMessaging",
            Self::Tsp => "TSPTransport",
        }
    }

    /// The config key that sets it.
    pub fn config_key(self) -> &'static str {
        match self {
            Self::Didcomm => "features.didcomm",
            Self::Tsp => "features.tsp",
        }
    }
}

/// What the config says about each transport: `None` is not set.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct TransportPolicy {
    pub didcomm: Option<bool>,
    pub tsp: Option<bool>,
}

impl TransportPolicy {
    pub fn get(self, transport: Transport) -> Option<bool> {
        match transport {
            Transport::Didcomm => self.didcomm,
            Transport::Tsp => self.tsp,
        }
    }

    /// The transports to serve. `listed` is what the DID document lists, or
    /// `None` when it could not be read: `previous`, the set served until
    /// now, then stands in for it.
    pub fn resolve(self, listed: Option<ProtocolSet>, previous: ProtocolSet) -> ProtocolSet {
        let follow = listed.unwrap_or(previous);
        ProtocolSet {
            didcomm: self.didcomm.unwrap_or(follow.didcomm),
            tsp: self.tsp.unwrap_or(follow.tsp),
        }
    }
}

impl From<&FeaturesConfig> for TransportPolicy {
    fn from(features: &FeaturesConfig) -> Self {
        Self {
            didcomm: features.didcomm,
            tsp: features.tsp,
        }
    }
}

/// A transport setting for a log or `health` line.
pub fn setting_label(setting: Option<bool>) -> &'static str {
    match setting {
        Some(true) => "on",
        Some(false) => "off",
        None => "follows the DID document",
    }
}

/// Exactly these transports, both set.
impl From<ProtocolSet> for TransportPolicy {
    fn from(set: ProtocolSet) -> Self {
        Self {
            didcomm: Some(set.didcomm),
            tsp: Some(set.tsp),
        }
    }
}

/// What a DID document says about reaching its subject over messaging.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ListedMessaging {
    /// The transports it lists a service for.
    pub transports: ProtocolSet,
    didcomm_mediator: Option<String>,
    tsp_mediator: Option<String>,
}

/// The DID a service entry's endpoint names: a plain string, `{ "uri": … }`,
/// or the first of a list of either. A URL names no mediator to connect to.
fn endpoint_did(service: &Value) -> Option<String> {
    let endpoint = service.get("serviceEndpoint")?;
    let one = |e: &Value| {
        e.as_str()
            .or_else(|| e.get("uri").and_then(Value::as_str))
            .filter(|uri| uri.starts_with("did:"))
            .map(str::to_string)
    };
    match endpoint {
        Value::Array(endpoints) => endpoints.iter().find_map(one),
        endpoint => one(endpoint),
    }
}

impl ListedMessaging {
    /// The mediator it names for `transport`, by DID.
    pub fn mediator(&self, transport: Transport) -> Option<&str> {
        match transport {
            Transport::Didcomm => self.didcomm_mediator.as_deref(),
            Transport::Tsp => self.tsp_mediator.as_deref(),
        }
    }

    pub fn from_document(document: &Value) -> Self {
        let services = document.get("service").and_then(Value::as_array);
        let lists = |transport: Transport| {
            services
                .into_iter()
                .flatten()
                .any(|s| has_type(s, transport.service_type()))
        };
        let mediator = |transport: Transport| {
            services
                .into_iter()
                .flatten()
                .filter(|s| has_type(s, transport.service_type()))
                .find_map(endpoint_did)
        };
        Self {
            transports: ProtocolSet {
                didcomm: lists(Transport::Didcomm),
                tsp: lists(Transport::Tsp),
            },
            didcomm_mediator: mediator(Transport::Didcomm),
            tsp_mediator: mediator(Transport::Tsp),
        }
    }
}

/// Whether a service entry has `wanted` as its `type`, or one of them.
fn has_type(service: &Value, wanted: &str) -> bool {
    match service.get("type") {
        Some(Value::String(t)) => t == wanted,
        Some(Value::Array(types)) => types.iter().any(|t| t.as_str() == Some(wanted)),
        _ => false,
    }
}

/// How long the main listener may be without a connection before health says
/// so: longer than a reconnect or a move takes.
pub const DOWN_AFTER_SECS: u64 = 60;

/// Something the DID document says that the service does not do, or a mediator
/// that does not answer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Disagreement {
    /// The document lists a transport that is off on purpose.
    TransportOff(Transport),
    /// `mediator_did` pins a mediator other than the one the document lists.
    MediatorPinned { pinned: String, listed: String },
    /// The document lists one mediator for TSP and another for DIDComm; a
    /// service connects to one, and uses TSP's.
    MediatorsDiffer { tsp: String, didcomm: String },
    /// The document lists a mediator other than the one in use, and nothing
    /// proves which version of the document it is, so the service does not
    /// move ([`super::own_mediator`]).
    MediatorNotProven { listed: String },
    /// The mediator chosen could not be connected to: the service stays on
    /// the one it has, and goes on trying.
    MediatorUnreachable { listed: String },
    /// The mediator in use has not been connected for over
    /// [`DOWN_AFTER_SECS`].
    MediatorDown { mediator: String },
    /// The service's own DID document, or the history that proves it, could
    /// not be read: said beside [`Self::MediatorDown`], whose cause it may be.
    DocumentUnread,
}

impl Disagreement {
    /// The code the unauthenticated health answer carries: what is wrong, with
    /// no DID or address in it.
    pub fn code(&self) -> &'static str {
        match self {
            Self::TransportOff(Transport::Didcomm) => "didcommListedButOff",
            Self::TransportOff(Transport::Tsp) => "tspListedButOff",
            Self::MediatorPinned { .. } => "mediatorPinned",
            Self::MediatorsDiffer { .. } => "mediatorsDiffer",
            Self::MediatorNotProven { .. } => "mediatorNotProven",
            Self::MediatorUnreachable { .. } => "mediatorUnreachable",
            Self::MediatorDown { .. } => "mediatorDown",
            Self::DocumentUnread => "didDocumentUnread",
        }
    }
}

impl std::fmt::Display for Disagreement {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::TransportOff(t) => write!(
                f,
                "the DID document lists {} but {} is false: peers that use it are refused. \
                 Remove the setting to follow the document, or publish a document without the \
                 service",
                t.service_type(),
                t.config_key()
            ),
            Self::MediatorPinned { pinned, listed } => write!(
                f,
                "the DID document lists the mediator {listed} but mediator_did is {pinned}, which \
                 wins: messages sent to the listed one are not collected. Remove mediator_did to \
                 follow the document, or publish a document that lists {pinned}"
            ),
            Self::MediatorsDiffer { tsp, didcomm } => write!(
                f,
                "the DID document lists the mediator {tsp} for TSP and {didcomm} for DIDComm; \
                 only TSP's is used. Publish a document that lists one mediator for both"
            ),
            Self::MediatorNotProven { listed } => write!(
                f,
                "the DID document lists the mediator {listed}, but nothing proves that it is the \
                 DID's current document, so the service does not move there: a did:web never \
                 proves it, and a did:webvh or did:webs does while its log can be read. Set \
                 mediator_did to {listed} and restart to use it"
            ),
            Self::MediatorUnreachable { listed } => write!(
                f,
                "the mediator {listed} could not be connected to: the service stays on the one it \
                 has, if any, and goes on trying"
            ),
            Self::MediatorDown { mediator } => write!(
                f,
                "the mediator {mediator} has not been connected for over a minute: no message is \
                 received or answered. The service goes on trying; check that the mediator runs \
                 and still has this DID registered"
            ),
            Self::DocumentUnread => write!(
                f,
                "this service's own DID document, or the history that proves it current, could not \
                 be read. A mediator that cannot read it either, or is given an older one, refuses \
                 the login. Check the host that serves the DID"
            ),
        }
    }
}

/// Where the config overrules the document `listed` comes from.
pub fn disagreements(policy: TransportPolicy, listed: &ListedMessaging) -> Vec<Disagreement> {
    Transport::ALL
        .into_iter()
        .filter(|t| policy.get(*t) == Some(false) && listed.transports.has(*t))
        .map(Disagreement::TransportOff)
        .collect()
}

/// The live messaging state a [`ServiceIdentity`] keeps: the policy its
/// config gives, and where the document disagrees.
#[derive(Default)]
pub struct OwnMessaging {
    policy: Mutex<TransportPolicy>,
    disagreements: Mutex<Vec<Disagreement>>,
    /// The mediator the last reload chose; the current generation's is the one
    /// in use.
    wanted_mediator: Mutex<Option<String>>,
    /// The one that was chosen and could not be connected to.
    unreachable: Mutex<Option<String>>,
    /// The mediator the main listener was built for.
    connected: Mutex<Option<String>>,
    /// The mediator the main listener should be connected to and is not, since
    /// when, and whether that was logged.
    down: Mutex<Option<(String, u64, bool)>>,
    /// Whether the last read of the DID document failed.
    document_unread: AtomicBool,
    /// The mediators moved away from and still collected from, as stored.
    drains: Mutex<Vec<MediatorDrain>>,
    /// Held while the mediator moves ([`super::own_mediator::follow`]).
    pub(crate) moving: tokio::sync::Mutex<RunningDrains>,
    refused_didcomm: AtomicU64,
    refused_tsp: AtomicU64,
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|p| p.into_inner())
}

impl OwnMessaging {
    pub fn new(policy: TransportPolicy) -> Self {
        Self {
            policy: Mutex::new(policy),
            ..Default::default()
        }
    }

    pub fn policy(&self) -> TransportPolicy {
        *lock(&self.policy)
    }

    pub(crate) fn set_policy(&self, policy: TransportPolicy) {
        *lock(&self.policy) = policy;
    }

    /// Set the policy a config would, for an integration test whose identity
    /// was built without one.
    #[cfg(any(test, feature = "test-support"))]
    pub fn set_policy_for_tests(&self, policy: TransportPolicy) {
        self.set_policy(policy);
    }

    /// What the document says and the service does not do, as last read.
    pub fn disagreements(&self) -> Vec<Disagreement> {
        let mut found = lock(&self.disagreements).clone();
        if let Some(listed) = lock(&self.unreachable).clone() {
            found.push(Disagreement::MediatorUnreachable { listed });
        }
        if let Some((mediator, _, true)) = lock(&self.down).clone() {
            found.push(Disagreement::MediatorDown { mediator });
            if self.document_unread.load(Ordering::Relaxed) {
                found.push(Disagreement::DocumentUnread);
            }
        }
        found
    }

    /// The mediator to use, as the last reload chose it.
    pub fn wanted_mediator(&self) -> Option<String> {
        lock(&self.wanted_mediator).clone()
    }

    pub(crate) fn set_wanted_mediator(&self, mediator: Option<String>) {
        *lock(&self.wanted_mediator) = mediator;
    }

    /// Record that the wanted mediator could not be connected to, or (`None`)
    /// that nothing is waiting for one; loud once per change.
    pub(crate) fn note_unreachable(&self, did: &str, mediator: Option<String>) {
        let mut held = lock(&self.unreachable);
        if *held != mediator
            && let Some(listed) = mediator.clone()
        {
            error!(did, "{}", Disagreement::MediatorUnreachable { listed });
        }
        *held = mediator;
    }

    /// The mediator the main listener was built for.
    pub fn connected(&self) -> Option<String> {
        lock(&self.connected).clone()
    }

    pub(crate) fn note_connected(&self, mediator: Option<String>) {
        *lock(&self.connected) = mediator;
    }

    /// Record whether the last read of the service's own DID document failed.
    pub(crate) fn note_document_unread(&self, unread: bool) {
        self.document_unread.store(unread, Ordering::Relaxed);
    }

    /// Record that the main listener is not connected to `missing` at `now`,
    /// or (`None`) that nothing is missing. Loud once it has lasted
    /// [`DOWN_AFTER_SECS`].
    pub(crate) fn note_session(&self, did: &str, missing: Option<String>, now: u64) {
        let mut down = lock(&self.down);
        let Some(mediator) = missing else {
            if let Some((mediator, _, true)) = down.take() {
                info!(did, %mediator, "the mediator is connected again");
            }
            return;
        };
        match down.as_mut() {
            Some((held, since, reported)) if *held == mediator => {
                if !*reported && now.saturating_sub(*since) >= DOWN_AFTER_SECS {
                    *reported = true;
                    error!(did, "{}", Disagreement::MediatorDown { mediator });
                }
            }
            _ => *down = Some((mediator, now, false)),
        }
    }

    /// The mediators still collected from.
    pub fn drains(&self) -> Vec<MediatorDrain> {
        lock(&self.drains).clone()
    }

    pub(crate) fn set_drains(&self, drains: Vec<MediatorDrain>) {
        *lock(&self.drains) = drains;
    }

    /// Record where `did`'s document disagrees with the config; loud once per
    /// change.
    pub(crate) fn note_disagreements(&self, did: &str, found: Vec<Disagreement>) {
        let mut held = lock(&self.disagreements);
        for new in found.iter().filter(|d| !held.contains(d)) {
            error!(did, "{new}");
        }
        for gone in held.iter().filter(|d| !found.contains(d)) {
            info!(
                did,
                code = gone.code(),
                "the DID document and the config agree again"
            );
        }
        *held = found;
    }

    /// How many messages were refused on `transport` since the start.
    pub fn refused(&self, transport: Transport) -> u64 {
        self.counter(transport).load(Ordering::Relaxed)
    }

    fn counter(&self, transport: Transport) -> &AtomicU64 {
        match transport {
            Transport::Didcomm => &self.refused_didcomm,
            Transport::Tsp => &self.refused_tsp,
        }
    }

    /// Count a refusal and log it: every one of the first ten, then each time
    /// the count reaches a power of two, so a stream of them cannot flood the
    /// log.
    fn note_refused(&self, transport: Transport, sender: Option<&str>) {
        let n = self.counter(transport).fetch_add(1, Ordering::Relaxed) + 1;
        if n <= 10 || n.is_power_of_two() {
            warn!(
                sender = sender.unwrap_or("unknown"),
                refused = n,
                "refused a message: {} is false, so this service does not take {} messages",
                transport.config_key(),
                transport.service_type(),
            );
        }
    }
}

/// Whether `identity` takes messages on `transport`: unless the config turned
/// it off, which counts at once, whatever an earlier generation served.
fn serves(identity: Option<&ServiceIdentity>, transport: Transport) -> bool {
    identity.is_none_or(|i| i.own_messaging().policy().get(transport) != Some(false))
}

/// Whether `doc` asks for something (and so is refused with an answer) rather
/// than answering something this service sent.
fn is_request(doc: &TrustTask<Value>) -> bool {
    !doc.type_uri.is_response() && doc.type_uri.slug() != "trust-task-error"
}

/// The refusal of `doc`: `unavailable`, which a sender retries. Unsigned, as
/// nothing was verified about it: a sender that settles only on a signed
/// reply keeps the message.
fn refusal(doc: &TrustTask<Value>) -> Option<Value> {
    let refused = doc.reject_with(
        format!("urn:uuid:{}", uuid::Uuid::new_v4()),
        RejectReason::Unavailable { retry_after: None },
    );
    serde_json::to_value(refused).ok()
}

/// The service's DIDComm handler, refusing requests while DIDComm is off on
/// purpose. See the [module docs](self).
pub struct GatedDidcomm<H> {
    inner: H,
    identity: Option<Arc<ServiceIdentity>>,
}

impl<H> GatedDidcomm<H> {
    pub fn new(inner: H, identity: Option<Arc<ServiceIdentity>>) -> Self {
        Self { inner, identity }
    }
}

/// What the gate does with a DIDComm message on a transport that is off.
#[derive(Debug, PartialEq)]
enum DidcommRefusal {
    /// Not a request of this service: the mediator's own message, or the
    /// answer to one this service sent. Handled as usual.
    Pass,
    /// Refused with this message type and body.
    Answer(String, Value),
}

fn refuse_didcomm(message: &Message, from_mediator: bool) -> DidcommRefusal {
    if from_mediator
        || message.typ == MESSAGE_PICKUP_STATUS_TYPE
        || message.typ == PROBLEM_REPORT_TYPE
    {
        return DidcommRefusal::Pass;
    }
    if message.typ == trust_tasks_didcomm::ENVELOPE_TYPE
        && let Ok(doc) = serde_json::from_value::<TrustTask<Value>>(message.body.clone())
    {
        if !is_request(&doc) {
            return DidcommRefusal::Pass;
        }
        if let Some(body) = refusal(&doc) {
            return DidcommRefusal::Answer(trust_tasks_didcomm::ENVELOPE_TYPE.to_string(), body);
        }
    }
    DidcommRefusal::Answer(
        PROBLEM_REPORT_TYPE.to_string(),
        serde_json::json!({
            // `me.res`: something on this side is unavailable, which may pass;
            // `m`: only this message is refused. A sender may retry.
            "code": "e.m.me.res.transport-off",
            "comment": "this service does not take DIDComm messages at present; send it again \
                        later, or over another transport its DID document lists",
        }),
    )
}

#[async_trait]
impl<H: DIDCommHandler> DIDCommHandler for GatedDidcomm<H> {
    async fn handle(
        &self,
        ctx: HandlerContext,
        message: Message,
        meta: UnpackMetadata,
    ) -> Result<Option<DIDCommResponse>, DIDCommServiceError> {
        let identity = self.identity.as_deref();
        if serves(identity, Transport::Didcomm) {
            return self.inner.handle(ctx, message, meta).await;
        }
        let from_mediator = match (ctx.sender_did.as_deref(), ctx.profile.dids()) {
            (Some(sender), Ok((_, mediator))) => crate::scid::same_reference(sender, mediator),
            _ => false,
        };
        let (typ, body) = match refuse_didcomm(&message, from_mediator) {
            DidcommRefusal::Pass => return self.inner.handle(ctx, message, meta).await,
            DidcommRefusal::Answer(typ, body) => (typ, body),
        };
        if let Some(identity) = identity {
            identity
                .own_messaging()
                .note_refused(Transport::Didcomm, ctx.sender_did.as_deref());
        }
        // Nobody to answer: an answer goes to an authenticated sender only.
        if ctx.sender_did.is_none() {
            return Ok(None);
        }
        Ok(Some(DIDCommResponse::new(typ, body).thid(message.id)))
    }
}

/// The service's TSP handler, refusing requests while TSP is off on purpose.
/// See the [module docs](self).
pub struct GatedTsp<H> {
    inner: H,
    identity: Option<Arc<ServiceIdentity>>,
}

impl<H> GatedTsp<H> {
    pub fn new(inner: H, identity: Option<Arc<ServiceIdentity>>) -> Self {
        Self { inner, identity }
    }
}

/// What the gate does with a TSP payload on a transport that is off.
#[derive(Debug, PartialEq)]
enum TspRefusal {
    /// The answer to something this service sent. Handled as usual.
    Pass,
    /// Refused with this frame.
    Answer(Vec<u8>),
    /// Not a Trust Task document: nothing an answer could name.
    Unanswerable,
}

fn refuse_tsp(payload: &[u8]) -> TspRefusal {
    let (document, carriage) = tsp_binding::open(payload);
    let Ok(doc) = serde_json::from_slice::<TrustTask<Value>>(&document) else {
        return TspRefusal::Unanswerable;
    };
    if !is_request(&doc) {
        return TspRefusal::Pass;
    }
    match refusal(&doc).and_then(|r| serde_json::to_vec(&r).ok()) {
        Some(bytes) => TspRefusal::Answer(tsp_binding::frame(bytes, carriage)),
        None => TspRefusal::Unanswerable,
    }
}

#[async_trait]
impl<H: TspHandler> TspHandler for GatedTsp<H> {
    async fn handle(
        &self,
        ctx: HandlerContext,
        payload: Vec<u8>,
        sender_vid: String,
    ) -> Result<Option<TspResponse>, DIDCommServiceError> {
        let identity = self.identity.as_deref();
        if serves(identity, Transport::Tsp) {
            return self.inner.handle(ctx, payload, sender_vid).await;
        }
        let answer = match refuse_tsp(&payload) {
            TspRefusal::Pass => return self.inner.handle(ctx, payload, sender_vid).await,
            TspRefusal::Answer(frame) => Some(TspResponse::new(frame)),
            TspRefusal::Unanswerable => None,
        };
        if let Some(identity) = identity {
            identity
                .own_messaging()
                .note_refused(Transport::Tsp, Some(&sender_vid));
        }
        Ok(answer)
    }

    /// Passed on whatever the setting: without the relationship an invite asks
    /// for, neither the sender's request nor this service's refusal of it
    /// would get through, and the refusal would be the silence it replaces.
    async fn handle_control(
        &self,
        ctx: HandlerContext,
        control: affinidi_messaging_sdk::protocols::tsp::ControlMessage,
        sender_vid: String,
        thread_digest: [u8; 32],
    ) {
        self.inner
            .handle_control(ctx, control, sender_vid, thread_digest)
            .await
    }
}

/// Builds a messaging service for the service's own DID: the one way the main
/// listener and every old-mediator drain are started, so none can miss the
/// gate or the on-connect hook.
///
/// The TSP handler is always installed: the service holds one handler for its
/// lifetime, and every listener carries both protocols.
pub fn own_service_builder(
    listeners: Vec<affinidi_messaging_didcomm_service::ListenerConfig>,
    didcomm: impl DIDCommHandler,
    tsp: impl TspHandler,
    identity: Option<Arc<ServiceIdentity>>,
) -> affinidi_messaging_didcomm_service::AffinidiMessageServiceBuilder {
    affinidi_messaging_didcomm_service::DIDCommService::builder(
        affinidi_messaging_didcomm_service::DIDCommServiceConfig { listeners },
        GatedDidcomm::new(didcomm, identity.clone()),
    )
    .tsp_handler(GatedTsp::new(tsp, identity.clone()))
    // Names the held TSP decryption keys on each new listener ATM (the first
    // connect, every restart, every rebuild) before the listener unpacks a
    // TSP frame.
    .on_connect(super::didcomm_profile::identity_connect_hook(identity))
}

/// The `health` command's check of the service's own DID document against its
/// config: what `/api/health` names only by code, spelled out.
pub async fn check_health(
    report: &mut super::health::HealthReport,
    did: &str,
    features: &FeaturesConfig,
    mediator_did: Option<&str>,
) {
    let policy = TransportPolicy::from(features);
    let Some(document) = resolve_document(did).await else {
        report.warn("Messaging: the service's own DID document could not be read");
        return;
    };
    let listed = ListedMessaging::from_document(&document);
    let proven = super::proven_document::has_proof(did);
    let (mediator, differ) =
        super::own_mediator::choose(policy, mediator_did, &listed, proven, None);
    let mut found = disagreements(policy, &listed);
    found.extend(differ);
    match &mediator {
        Some(m) if mediator_did.is_some() => {
            super::health::info_msg(&format!("Mediator: {m}, set by mediator_did in the config"));
        }
        Some(m) => super::health::info_msg(&format!(
            "Mediator: {m}, as the DID document lists it (mediator_did is not set)"
        )),
        None => super::health::skip("Mediator: none in the config, and none to follow"),
    }
    if let Some(m) = &mediator {
        super::health::check_did_resolution(report, "Mediator DID resolves", m).await;
    }
    if found.is_empty() {
        report.pass("Messaging: the config and the DID document agree");
    }
    for d in found {
        report.warn(&format!("Messaging: {d}"));
    }
}

async fn resolve_document(did: &str) -> Option<Value> {
    use affinidi_did_resolver_cache_sdk::{DIDCacheClient, config::DIDCacheConfigBuilder};
    let resolver = DIDCacheClient::new(DIDCacheConfigBuilder::default().build())
        .await
        .ok()?;
    serde_json::to_value(resolver.resolve(did).await.ok()?.doc).ok()
}

#[cfg(test)]
#[path = "own_messaging_tests.rs"]
mod tests;
