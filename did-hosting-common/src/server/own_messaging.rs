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
//! Leaving a refused message in the mediator's queue instead would block the
//! queue: the framework fetches the oldest batch first, so enough refused
//! messages would keep it from ever reaching the ones behind them.

use std::sync::atomic::{AtomicU64, Ordering};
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
}

impl ListedMessaging {
    pub fn from_document(document: &Value) -> Self {
        let services = document.get("service").and_then(Value::as_array);
        let lists = |transport: Transport| {
            services
                .into_iter()
                .flatten()
                .any(|s| has_type(s, transport.service_type()))
        };
        Self {
            transports: ProtocolSet {
                didcomm: lists(Transport::Didcomm),
                tsp: lists(Transport::Tsp),
            },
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

/// Something the DID document says and the config overrules.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Disagreement {
    /// The document lists a transport that is off on purpose.
    TransportOff(Transport),
}

impl Disagreement {
    /// The code the unauthenticated health answer carries: what is wrong, with
    /// no DID or address in it.
    pub fn code(&self) -> &'static str {
        match self {
            Self::TransportOff(Transport::Didcomm) => "didcommListedButOff",
            Self::TransportOff(Transport::Tsp) => "tspListedButOff",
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
#[derive(Debug, Default)]
pub struct OwnMessaging {
    policy: Mutex<TransportPolicy>,
    disagreements: Mutex<Vec<Disagreement>>,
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

    /// What the document says and the config overrules, as last read.
    pub fn disagreements(&self) -> Vec<Disagreement> {
        lock(&self.disagreements).clone()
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
/// it off, or a generation still in its grace period served it.
fn serves(identity: Option<&ServiceIdentity>, transport: Transport) -> bool {
    identity.is_none_or(|i| {
        i.own_messaging().policy().get(transport) != Some(false) || i.protocols().has(transport)
    })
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
            "code": "e.p.msg.transport-off",
            "comment": "this service does not take DIDComm messages; use another transport its \
                        DID document lists",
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
) {
    let policy = TransportPolicy::from(features);
    let Some(document) = resolve_document(did).await else {
        report.warn("Messaging: the service's own DID document could not be read");
        return;
    };
    let found = disagreements(policy, &ListedMessaging::from_document(&document));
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
