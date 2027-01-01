//! The runtime key pull: the service fetches its own keys from its VTA with
//! `vta/contexts/secrets` — 2.0, sealed, whenever the VTA serves it; 1.0 only
//! for a classical-only document — when its DID document lists keys it does
//! not hold, instead of waiting for an operator's `import-secrets
//! --vta-bundle` or `import-sealed`.
//!
//! # When
//!
//! A reload ([`super::identity::reload_service_identity`]) that finds keys
//! the document lists and the secret store does not hold — a rotation it
//! refused for want of the new key, a coverage gap, a suspended signing key —
//! marks the keys wanted ([`KeyPull::note_reload`]). It does no network work:
//! the fetch runs on the service's own tick ([`KeyPull::tick`]), bounded by
//! `timeout_secs`, so a VTA that does not answer never holds a reload up.
//! Failed attempts back off (doubling from `backoff_secs` to
//! `backoff_max_secs`) and stop after `max_attempts` for the same missing
//! keys; a reload that finds a different set missing starts again. (A refusal
//! that may mean a withdrawal is asked about until it is settled.) With
//! `interval_secs` set it also fetches on that interval. At boot it asks
//! once whatever is wanted, so a withdrawal the VTA still asserts is learnt
//! again after a restart.
//!
//! # Which version
//!
//! Chosen before anything is asked, from the VTA's own signed discovery
//! answer (`trust-task-discovery`, on the same session), never by trying
//! one and falling back ([`VersionPolicy::choose`]):
//!
//! - **2.0 whenever the VTA serves it.** The keys arrive sealed (sealed
//!   transfer v3, ML-KEM-1024 with HKDF-SHA384 and AES-256-GCM) to a fresh
//!   key the request names, so a hybrid key set — ML-DSA, ML-KEM, X-Wing —
//!   is pulled at runtime.
//! - **1.0 only for a classical-only document**, of a VTA serving no 2.0.
//!   Version 1.0 releases every active key of the context in the clear, so
//!   before any request the service reads its own DID document (fresh, never
//!   from the resolver's cache, the boot check included) and never asks 1.0
//!   if it lists any method that is not Ed25519, X25519 or P-256: such a
//!   service, on a VTA without 2.0, asks nothing, and the key set is imported
//!   offline (`import-sealed`).
//! - **Never 1.x again for a context once asked with 2.0** (2.0 producer
//!   item 2), whatever came of it, a timeout included: remembered in the
//!   store (`SEALED_PREFIX`) before the request is sent, carried by a backup, so a VTA that later stops
//!   advertising 2.0 is not asked in the clear.
//! - A VTA serving neither is not asked; the attempt is refused.
//!
//! What 1.0 cannot see: a post-quantum key the context holds and the
//! document does not publish yet (one minted ahead of a rotation). 1.0
//! releases it too, so it crosses the wire before the install refuses the
//! bundle, with a security alert. 2.0, which seals the bundle, closes that.
//!
//! # Who asks
//!
//! The VTA credential the service already holds
//! (`ServerSecrets::vta_credential`): the context-scoped admin online setup
//! minted, whose `key-export` covers its own context (`[vta] context_id`).
//! The client is `vta-sdk`'s, on the transport both DID documents advertise,
//! TSP > DIDComm > REST ([`vta_sdk::session::TransportChoice::Auto`]).
//!
//! **The credential must not be used by another process at the same time.**
//! Each fetch opens a session as the credential's DID; the mediator keeps one
//! websocket per DID, so a second process holding the same credential (a
//! `pnm` run with it, a second node configured with the same secrets) would
//! have the two sessions evict each other. Within a process the exchanges
//! take turns (`Link`). Nodes that share a store share the credential: one
//! of them listens for key changes ([`super::key_change`]), and two that fetch
//! at the same moment can still evict each other, which the backoff mends.
//!
//! # What is believed
//!
//! A 2.0 answer is bound and verified by `vta-sdk`
//! (`VtaClient::fetch_context_secrets_sealed`) before it reaches this module:
//! its `threadId`, `recipient` and type bound to the request; its proof the
//! VTA's — with an ML-DSA proof too when the VTA's DID lists an ML-DSA
//! authentication key (`ClassicalReplyProof` otherwise); the bundle opened
//! with the request's own key, its digest and DID matched. Its typed
//! refusals map as:
//!
//! - `ContextKeysWithdrawn` (a verified `failedPrecondition`): the
//!   withdrawal below, exactly as for 1.0;
//! - `KeysNotReleasable`, `NotFound`, `Forbidden`, any other believed
//!   refusal: refused, nothing changes;
//! - `KeysExposed` (key material outside the seal): refused with a security
//!   alert telling the operator to rotate the DID's keys through the VTA;
//! - `ClassicalReplyProof`, `UnsignedReply`, an answer not bound to the
//!   request: failed, with a security alert, nothing changes.
//!
//! A 1.0 reply is believed only when all of these hold ([`read_reply`]):
//!
//! - its Data Integrity proof verifies and its signer **is** the VTA's DID.
//!   The SDK checks this already — its client requires a signed reply
//!   (`require_signed_replies` is on unless `trusting_unsigned_replies` is
//!   called, which this module never does) and binds the proven signer to
//!   the credential's `vtaDid` in `verify_reply` — and this module checks it
//!   again over the document as received, so the decision to destroy keys
//!   rests on a check in this repository;
//! - its `issuer`, when it names one, is the VTA's DID too;
//! - its `recipient` is the credential's DID and its `issuedAt` is within
//!   [`MAX_REPLY_SKEW_SECS`] of now (the 1.0 policy requires both on the
//!   response);
//! - its payload validates against the pinned `vta/contexts/secrets/1.0`
//!   response schema (`trust-tasks.lock`) before anything reads it, so an
//!   unknown `keyType` or an extra member refuses the bundle, with a security
//!   alert.
//!
//! # What is installed
//!
//! A fetched bundle goes through the one install path offline imports take
//! ([`super::key_import::install_bundle`]): checked against the current DID
//! document and the hosted log, the revocation gate, the rotation lock; the
//! document must be at least as new as the identity's version mark. Then the
//! service reloads; a reload that finds the document unchanged but the store
//! holding keys of it the live set lacks loads them in place, so the keys
//! reach the resolver the messaging profile shares and the TSP decryption
//! kids exactly as at boot. Version 1.0 carries keys in the clear inside the
//! authenticated channel, so it is for classical keys only: a 1.0 bundle with
//! **any** post-quantum private key (ML-DSA, ML-KEM, X-Wing) installs
//! nothing, and a security alert names the fix.
//!
//! A 2.0 release is installed whole or not at all (`install_release`),
//! under the rotation lock:
//!
//! - checked against the service's own DID document, read fresh
//!   (`ContextSecretsRelease::check_against`, 2.0 producer item 6);
//! - its `bundleVersion` no lower than the highest installed for the DID
//!   (remembered in the store, `BUNDLE_VERSION_PREFIX`; an older bundle is
//!   refused with a security alert);
//! - none of its keys, in any state, revoked or refused by a halt;
//! - on a higher `bundleVersion`, held keys it omits remembered revoked,
//!   durably, and destroyed (holder item 7, as trust-tasks-tf#1686
//!   clarifies it). A release carrying any `staged` or `retiring` key was
//!   made to the holder of record, and withdraws every held key it omits;
//!   any other (all `active`, or empty) withdraws only the held active keys
//!   it omits, never a held staged key, and never ends a hold before
//!   `holdUntil`. Only the release in hand shows holder status, and a higher
//!   `bundleVersion` with the same keys is normal for a non-holder. The
//!   first 2.0 release has nothing to compare with and destroys nothing;
//! - never ending a key that is still in use: a release that carries, in no
//!   state, a key the service holds as active and the document still lists
//!   under a verification relationship is **incomplete** (`missing_keys`; the
//!   key is the same only by id and public key). So is one that lacks another
//!   held, listed key its omission would withdraw. An incomplete release
//!   destroys nothing, changes the state of no key, is not recorded and not
//!   answered `adopted`. The `active` keys it brings are installed beside those
//!   held, and the VTA is asked again at the backoff, however many attempts
//!   that takes, as it is while it answers `unavailable` (a change of the DID
//!   is unfinished). An operator who knows that the release is right confirms
//!   it (`confirm_withdrawn`), and the key is destroyed. A key the DID log
//!   revokes is refused and destroyed all the same, and a VTA withdraws a DID's
//!   whole key set with `failedPrecondition` (below). A signing key that the
//!   VTA's own verified notice had the service switch away from is not missing
//!   (`replaced_keys`). If the service cannot sign without it, it is kept all
//!   the same, and the VTA gets no answer;
//! - `active` keys installed; `staged` keys the document does not list yet
//!   installed to decrypt only (only keys the document lists ever sign), and
//!   a staged key the document already lists not loaded until it is released
//!   active; `retiring` key-agreement keys held to decrypt only until their
//!   `holdUntil` (a later one extends the hold), a retiring signing key not
//!   kept.
//!
//! The copies of private keys this module makes — the reply document's
//! strings, the fetched and released keys read out, the bundle handed to the
//! install — are zeroized when dropped. Copies made before they reach it (by
//! the SDK, the transport or the JSON parser, the `ContextSecretsRelease`
//! itself, which the SDK zeroizes), the `Secret`s built to derive public keys,
//! and what the secret store and the resolver keep once a key is installed,
//! are not this module's to claim.
//!
//! # Withdrawal
//!
//! A refusal `vta/contexts/secrets:failedPrecondition` whose proof is
//! believed says the context has no DID whose keys may be used: no DID is
//! recorded on it, the DID is deactivated, or every key is withdrawn. The
//! refusal does not say which (the specification gives the three one code
//! and no detail), so what the service does turns on whether this context
//! has been seen, at least once, to return a bundle for the service's own
//! DID (remembered in the store):
//!
//! - **Seen**: the keys are withdrawn. At once, in memory, the service
//!   suspends signing for good, has its messaging listener stopped, and
//!   drops every live key (decryption included) and every retired
//!   generation, so no drain keeps an old mediator's connection. Then it
//!   writes it down, within `timeout_secs`: every key it held, in the store
//!   or in memory, remembered as revoked (the tombstone), the record that it
//!   is withdrawn, both made durable, then the keys purged from the secret
//!   store. Writes that failed or stalled are retried on every tick
//!   until they hold, and a restart stays withdrawn ([`restore_withdrawal`]). At
//!   boot the pull asks once whatever is wanted, so a withdrawal the VTA
//!   still asserts is learnt again even if a restart came before it was
//!   written down. The way back for the same DID is the operator's
//!   `identity-clear-withdrawal` ([`clear_withdrawal`]), onto a fresh key set
//!   the current document lists; never the runtime pull.
//! - **Never seen**: the pull asks the VTA which DID the context has. None, or
//!   another one, is a wrong `[vta] context_id` and says nothing of this
//!   DID's keys: a failed attempt, retried after the backoff. While the VTA
//!   does not say, the keys may be withdrawn: the service goes on with them
//!   and is not bound by `max_attempts`, but asks until it is told. When it
//!   is this service's DID, the refusal is about its keys, so the service
//!   stops as for a withdrawal — every live key out of memory, signing
//!   suspended, the listener stopped, with a security alert — and
//!   refuses the keys it held live for good — halt rows
//!   (`revocation::HALTED_PREFIX`) that every key-loading and install door
//!   reads like revoked keys — and records it, so a restart stays stopped.
//!   It destroys nothing: the secret store is not read or purged, since its
//!   keys may have been imported offline, and the boot purge passes a halted
//!   key by. A retired entry holding one still expires as usual at the end
//!   of its grace period (refused until then); nothing else removes them. The halt keeps the keys, quarantined, until the operator
//!   recovers, and recovery is one explicit act: import a fresh key set the
//!   document lists, then `identity-clear-withdrawal`, which destroys every
//!   halted key the service still holds (retired ones too) before it clears
//!   the record, and refuses a halted key as the new current set. The
//!   import of the fresh set, also an operator act, destroys any halted key
//!   it replaces (dropped, not retired). There is
//!   no un-halt onto the same keys. The halt rows stay, so those keys are
//!   refused for good. (A later verified withdrawal would destroy them too,
//!   as it destroys everything held.)
//!
//! A refusal that is not believed is logged and changes nothing. The code is
//! the one `vta/contexts/secrets` declares (2.0's `errorCodes`); 1.0 declares
//! only `notFound` and `notReleasable`, so a conformant 1.0 VTA answers a
//! withdrawn key set with fewer keys, never with this code.

use std::collections::{BTreeSet, HashMap, VecDeque};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as BASE64;
use serde_json::Value;
use tracing::{debug, error, info, warn};
use vta_sdk::client::{ContextSecretsRelease, ReleasedKeyState};
use vta_sdk::credentials::CredentialBundle;
use vta_sdk::did_secrets::{DidSecretsBundle, SecretEntry};
use vta_sdk::error::VtaError;
use vta_sdk::keys::KeyType;
use vta_sdk::trust_task_proof::TrustTaskVmResolver;
use zeroize::{Zeroize, Zeroizing};

use super::config::{KeyPullConfig, VtaConfig};
use super::error::AppError;
use super::identity::{MethodRef, ReloadOutcome, ServiceIdentity};
use super::key_change::{self, KeyState, LoadedRelease};
use super::key_import::{ImportFlags, InstallTarget};
use super::key_order::{self, BEHIND_PREFIX};
use super::revocation::{self, RevokedSet};
use super::secret_store::{OperatingKey, OperatingKeyRole, SecretStore, ServerSecrets};
use super::store::{KS_IDENTITY, KeyspaceHandle, RawKvPair, Store};

/// The refusal that says the context has no DID whose keys may be used:
/// `vta/contexts/secrets` `failedPrecondition`, as the specification's
/// `errorCodes` name it.
pub const WITHDRAWN_CODE: &str = "vta/contexts/secrets:failedPrecondition";

/// The classical task: keys in the clear inside the authenticated channel,
/// asked only for a classical-only document of a VTA that serves no 2.0.
pub const TASK: &str = vta_sdk::trust_tasks::TASK_CONTEXTS_SECRETS_1_0;

/// The sealed task: keys sealed (sealed transfer v3) to a fresh ML-KEM-1024
/// key the request names, asked whenever the VTA serves it.
pub const TASK_SEALED: &str = vta_sdk::trust_tasks::TASK_CONTEXTS_SECRETS_2_0;

/// The discovery patterns the fetcher asks the VTA, before choosing a version.
pub const DISCOVERY_PATTERNS: [&str; 1] = ["vta/contexts/secrets/*"];

/// How often a service runs [`KeyPull::tick`]. Cheap when nothing is wanted:
/// it reads two numbers.
pub const TICK_INTERVAL: Duration = Duration::from_secs(15);

/// How far a reply's `issuedAt` may be from now, either way.
pub const MAX_REPLY_SKEW_SECS: u64 = 300;

/// The identity-keyspace row recording which DID a context was seen to
/// return a bundle for (`key-pull:seen:<context id>` → the DID).
const SEEN_PREFIX: &str = "key-pull:seen:";

/// The identity-keyspace row recording that the service's keys were
/// withdrawn ([`WithdrawnRecord`]).
const WITHDRAWN_KEY: &str = "key-pull:withdrawn";

/// The identity-keyspace row recording that a context was asked with
/// `vta/contexts/secrets/2.0` (`key-pull:sealed:<context id>`): from then on
/// it is never asked with 1.x (2.0 producer item 2).
const SEALED_PREFIX: &str = "key-pull:sealed:";

/// The identity-keyspace row holding the highest `bundleVersion` of a 2.0
/// release installed for a DID (`key-pull:bundle-version:<did>` → the
/// number): a lower one is refused, and a higher one destroys every key the
/// release does not carry (2.0 producer item 7).
const BUNDLE_VERSION_PREFIX: &str = "key-pull:bundle-version:";

/// The identity-keyspace row naming the held keys a release gave as `staged`
/// (`key-pull:staged:<did>` → their public keys): nothing else tells a staged
/// key from one the DID document used to list.
const STAGED_PREFIX: &str = "key-pull:staged:";

/// How a fetcher says it is about to ask with 2.0, before it does: the pull
/// records it first, so that no answer, timeout or crash after the request
/// leaves the context open to 1.x again. Recorded by the pull, not the
/// fetcher, which may run on a runtime the store is not used from.
pub struct SealedNotice(tokio::sync::mpsc::Sender<RecordReply>);

/// Where the pull answers a [`SealedNotice`].
type RecordReply = tokio::sync::oneshot::Sender<Result<(), String>>;

impl SealedNotice {
    fn channel() -> (Self, tokio::sync::mpsc::Receiver<RecordReply>) {
        let (tx, rx) = tokio::sync::mpsc::channel(1);
        (Self(tx), rx)
    }

    /// Have it recorded, durably. On an error 2.0 must not be asked: the
    /// record did not hold, or the pull has given up waiting.
    pub async fn record(&self) -> Result<(), String> {
        let gone = |_| "the key fetch was given up before anything was asked".to_string();
        let (tx, rx) = tokio::sync::oneshot::channel();
        self.0.send(tx).await.map_err(|_| gone(()))?;
        rx.await.map_err(|_| gone(()))?.map_err(|e| {
            format!(
                "that this context is asked with 2.0 could not be recorded ({e}); it was not asked"
            )
        })
    }
}

/// What the fetcher is asked for.
pub struct FetchRequest {
    /// The VTA credential the service holds.
    pub credential: CredentialBundle,
    /// The VTA context whose DID's keys are wanted (`[vta] context_id`).
    pub context_id: String,
    /// How long the whole fetch may take.
    pub timeout: Duration,
    /// The service's own DID: the only DID a 2.0 release may name.
    pub expected_did: String,
    /// Which versions may be asked ([`VersionPolicy::choose`]).
    pub versions: VersionPolicy,
    /// Called before 2.0 is asked ([`SealedNotice::record`]).
    pub sealed: Arc<SealedNotice>,
}

/// What decides the version a fetch asks with, from what the VTA serves.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VersionPolicy {
    /// The service's own DID document lists only classical keys, so 1.0 may
    /// be asked if the VTA serves no 2.0.
    pub classical_allowed: bool,
    /// The context has been asked with 2.0 before, so 1.x never again.
    pub sealed_seen: bool,
}

/// The version [`VersionPolicy::choose`] picked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Choice {
    /// `vta/contexts/secrets/2.0`.
    Sealed,
    /// `vta/contexts/secrets/1.0`.
    Classical,
    /// Neither may be asked; why.
    None(String),
}

impl VersionPolicy {
    /// The version to ask a VTA serving `served` (its discovery answer) with:
    /// 2.0 whenever it is served; 1.0 only for a classical-only document, of
    /// a VTA serving no 2.0, for a context never asked with 2.0; else none.
    pub fn choose(&self, served: &[String]) -> Choice {
        let serves = |uri: &str| served.iter().any(|s| s == uri);
        if serves(TASK_SEALED) {
            return Choice::Sealed;
        }
        if self.sealed_seen {
            return Choice::None(
                "the VTA no longer advertises vta/contexts/secrets/2.0, which this context was \
                 asked with before; it is never asked with 1.x again (2.0 producer item 2)"
                    .into(),
            );
        }
        if !self.classical_allowed {
            return Choice::None(
                "the VTA serves no vta/contexts/secrets/2.0, and 1.0 would release the \
                 post-quantum keys the DID document lists in the clear"
                    .into(),
            );
        }
        if serves(TASK) {
            return Choice::Classical;
        }
        Choice::None("the VTA advertises neither vta/contexts/secrets/2.0 nor 1.0".into())
    }
}

/// A reply document as received off the wire. It can carry private keys, so
/// every string in it is zeroized when it is dropped; it is never cloned.
pub struct ReplyDocument(Value);

impl ReplyDocument {
    /// Hold `document`.
    pub fn new(document: Value) -> Self {
        Self(document)
    }

    /// The document, to read.
    pub fn get(&self) -> &Value {
        &self.0
    }
}

impl Drop for ReplyDocument {
    fn drop(&mut self) {
        scrub(&mut self.0);
    }
}

/// Zeroize every string in `value`.
fn scrub(value: &mut Value) {
    match value {
        Value::String(s) => s.zeroize(),
        Value::Array(items) => items.iter_mut().for_each(scrub),
        Value::Object(map) => map.values_mut().for_each(scrub),
        _ => {}
    }
}

/// What a fetch brought back.
pub enum Fetched {
    /// A 1.0 reply document, which the SDK verified and bound to the request:
    /// its `threadId` is the request's `id` (Trust Tasks SPEC 4.9), its type
    /// answers it. A fetcher never returns one that is not, since only it
    /// knows the request: that is an error, a failed attempt. [`read_reply`]
    /// checks the rest again before anything is believed.
    Reply(ReplyDocument),
    /// The SDK refused a 1.0 reply as unsigned (`VtaError::UnsignedReply`):
    /// a result or a refusal, it is evidence of nothing.
    Unsigned(String),
    /// The answer to a 2.0 request: the release the SDK bound to the request,
    /// verified as the VTA's and opened, or its typed refusal.
    Sealed(Box<Result<ContextSecretsRelease, VtaError>>),
    /// Nothing was asked: the policy allowed no version the VTA serves.
    NotAsked(String),
}

/// Asks the VTA for the keys. [`VtaKeyFetcher`] in service; a test injects
/// its own.
#[async_trait::async_trait]
pub trait KeyFetcher: Send + Sync {
    /// One exchange: ask which `vta/contexts/secrets` versions the VTA serves,
    /// pick one with `request.versions` ([`VersionPolicy::choose`]), and ask
    /// it — or nothing, when no version may be asked
    /// ([`Fetched::NotAsked`]). An error is a failed attempt (transport,
    /// timeout, a discovery that did not answer); a refusal is a reply.
    ///
    /// Before it sends a 2.0 request it calls `request.sealed`
    /// ([`SealedNotice::record`]), and sends none if that fails.
    async fn fetch(&self, request: &FetchRequest) -> Result<Fetched, String>;

    /// The DID the VTA has recorded as the request's context's own, `None`
    /// when it has none. Asked after a `failedPrecondition`, which does not
    /// say whether it is about this service's DID at all.
    async fn context_did(&self, request: &FetchRequest) -> Result<Option<String>, String>;

    /// Whether the VTA's last discovery answer, in a fetch or in
    /// [`Self::ask_served`], listed the answer to a key change
    /// ([`key_change::ADOPTED`]). Until one does the service never listens.
    fn hears(&self) -> bool {
        false
    }

    /// Ask the VTA which tasks it serves, and nothing else
    /// ([`Self::hears`]).
    async fn ask_served(
        &self,
        _credential: &CredentialBundle,
        _timeout: Duration,
    ) -> Result<(), String> {
        Ok(())
    }

    /// Listen for the VTA's notices of key changes and give each to `heard`:
    /// documents that say they are one, with nothing in them checked yet
    /// ([`KeyPull::hear`]). It ends after a while, as soon as another exchange
    /// of this fetcher needs the credential's one connection, and at once with
    /// a VTA that cannot be listened to.
    async fn listen(
        &self,
        _credential: &CredentialBundle,
        _heard: tokio::sync::mpsc::Sender<Value>,
    ) -> Result<(), String> {
        Ok(())
    }

    /// Send the answer to a key change. The VTA's reply document, a refusal
    /// as much as a result, verified as the VTA's and bound to the request.
    async fn answer(&self, _request: &AnswerRequest) -> Result<Value, String> {
        Err("this fetcher answers no key change".into())
    }
}

/// An answer to a key change ([`key_change::ADOPTED`]).
pub struct AnswerRequest {
    /// The VTA credential the service holds: the holder of record.
    pub credential: CredentialBundle,
    pub payload: Value,
    pub timeout: Duration,
}

/// The fetcher that talks to the VTA: `vta-sdk`'s client over the transport
/// both DID documents advertise, authenticated as the held credential.
#[derive(Default)]
pub struct VtaKeyFetcher {
    link: Arc<Link>,
}

/// How long one [`KeyFetcher::listen`] keeps its connection.
const LISTEN_FOR: Duration = Duration::from_secs(3600);
/// How long each wait for a message is, while listening.
const LISTEN_SLICE_SECS: u64 = 30;
/// How many notices wait to be read, and how many messages are looked through
/// for one when a connection is closed.
pub(super) const MAX_PARKED: usize = 8;
/// How long closing a connection may take. It is held for that long too.
const CLOSE_WITHIN: Duration = Duration::from_secs(5);

/// What the exchanges of one [`VtaKeyFetcher`] share. A mediator holds one
/// connection for each DID, and all of them are the credential's: they take
/// turns, and listening gives way.
struct Link {
    turn: Arc<tokio::sync::Mutex<()>>,
    /// How many exchanges want the connection.
    wanted: tokio::sync::watch::Sender<usize>,
    /// See [`KeyFetcher::hears`].
    hears: AtomicBool,
    /// Notices that came during another exchange.
    parked: Mutex<VecDeque<Value>>,
}

impl Default for Link {
    fn default() -> Self {
        Self {
            turn: Arc::default(),
            wanted: tokio::sync::watch::Sender::new(0),
            hears: AtomicBool::new(false),
            parked: Mutex::default(),
        }
    }
}

/// An exchange's turn. The count goes before the turn does, so a listener
/// that gets the turn next is not told to give way to an exchange that ended.
struct Turn<'a> {
    link: &'a Link,
    _turn: Option<tokio::sync::OwnedMutexGuard<()>>,
}

impl Drop for Turn<'_> {
    fn drop(&mut self) {
        self.link.wanted.send_modify(|n| *n -= 1);
    }
}

impl Link {
    /// Have a listener let the connection go, and wait for the turn.
    async fn turn(&self) -> Turn<'_> {
        self.wanted.send_modify(|n| *n += 1);
        let mut turn = Turn {
            link: self,
            _turn: None,
        };
        turn._turn = Some(self.turn.clone().lock_owned().await);
        turn
    }

    fn hears(&self) -> bool {
        self.hears.load(Ordering::SeqCst)
    }

    fn parked(&self) -> std::sync::MutexGuard<'_, VecDeque<Value>> {
        self.parked.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// Keep `notice` for the next time somebody listens.
    fn park(&self, notice: Value) {
        let mut parked = self.parked();
        if parked.len() == MAX_PARKED {
            parked.pop_front();
        }
        parked.push_back(notice);
    }

    /// Keep the notices that came on `client` while it was used for something
    /// else, then close it. Within [`CLOSE_WITHIN`]: past it, the client is
    /// dropped.
    async fn close(&self, client: vta_sdk::client::VtaClient) {
        let closed = async {
            if self.hears() {
                for _ in 0..MAX_PARKED {
                    let Ok(Some(message)) = client.receive_next(0).await else {
                        break;
                    };
                    if let Some(notice) = notice_in(&message) {
                        self.park(notice);
                    }
                }
            }
            client.shutdown().await;
        };
        if tokio::time::timeout(CLOSE_WITHIN, closed).await.is_err() {
            debug!("the connection to the VTA did not close in time; it is dropped");
        }
    }
}

/// The notice of a key change in a received message, if it is one: a TSP
/// message is the document itself, a DIDComm message has it as its body.
fn notice_in(message: &str) -> Option<Value> {
    let mut message: Value = serde_json::from_str(message).ok()?;
    let is_notice = |v: &Value| v["type"].as_str() == Some(key_change::CHANGED);
    if is_notice(&message) {
        return Some(message);
    }
    message
        .get_mut("body")
        .map(Value::take)
        .filter(|body| is_notice(body))
}

/// The key the one session is held under in [`MemorySessions`].
const SESSION_KEY: &str = "key-pull";

/// A session store that lives only as long as one fetch: the credential is
/// already in the secret store, and is never written anywhere else.
#[derive(Default)]
struct MemorySessions(Mutex<HashMap<String, Zeroizing<String>>>);

impl vta_sdk::session::SessionBackend for MemorySessions {
    fn load(&self, key: &str) -> Option<String> {
        self.0
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .get(key)
            .map(|v| v.to_string())
    }

    fn save(&self, key: &str, value: &str) -> Result<(), Box<dyn std::error::Error>> {
        self.0
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .insert(key.to_string(), Zeroizing::new(value.to_string()));
        Ok(())
    }

    fn clear(&self, key: &str) {
        self.0.lock().unwrap_or_else(|p| p.into_inner()).remove(key);
    }
}

#[async_trait::async_trait]
impl KeyFetcher for VtaKeyFetcher {
    async fn fetch(&self, request: &FetchRequest) -> Result<Fetched, String> {
        let credential = request.credential.clone();
        let context_id = request.context_id.clone();
        let expected_did = request.expected_did.clone();
        let versions = request.versions;
        let sealed = request.sealed.clone();
        let timeout = request.timeout;
        let link = self.link.clone();
        on_own_runtime(timeout, async move || {
            fetch_over_sdk(
                &link,
                &credential,
                &context_id,
                &expected_did,
                versions,
                &sealed,
                timeout,
            )
            .await
        })
        .await
    }

    async fn context_did(&self, request: &FetchRequest) -> Result<Option<String>, String> {
        let credential = request.credential.clone();
        let context_id = request.context_id.clone();
        let link = self.link.clone();
        on_own_runtime(request.timeout, async move || {
            let _turn = link.turn().await;
            context_did(&credential, &context_id).await
        })
        .await
    }

    fn hears(&self) -> bool {
        self.link.hears()
    }

    async fn ask_served(
        &self,
        credential: &CredentialBundle,
        timeout: Duration,
    ) -> Result<(), String> {
        let link = self.link.clone();
        let credential = credential.clone();
        on_own_runtime(timeout, async move || {
            let _turn = link.turn().await;
            // As one that may be sent notices: a VTA that serves the answer
            // since its upgrade may have sent one already, which is then kept.
            let client = connect(&credential, true).await?;
            let served = served_tasks(&link, &client).await;
            link.close(client).await;
            served.map(|_| ())
        })
        .await
    }

    async fn listen(
        &self,
        credential: &CredentialBundle,
        heard: tokio::sync::mpsc::Sender<Value>,
    ) -> Result<(), String> {
        let parked = std::mem::take(&mut *self.link.parked());
        for notice in parked {
            if heard.send(notice).await.is_err() {
                return Ok(());
            }
        }
        // The connection is opened and closed on a thread of its own, which
        // outlives this future: it is told when the future is dropped, and
        // holds the turn until the connection is closed.
        let gone = tokio_util::sync::CancellationToken::new();
        let _gone = gone.clone().drop_guard();
        let turn = self.link.turn.clone().lock_owned().await;
        let link = self.link.clone();
        let credential = credential.clone();
        on_own_runtime(LISTEN_FOR * 2, async move || {
            let _turn = turn;
            listen_over_sdk(&link, &credential, &gone, heard).await
        })
        .await
    }

    async fn answer(&self, request: &AnswerRequest) -> Result<Value, String> {
        let link = self.link.clone();
        let credential = request.credential.clone();
        let payload = request.payload.clone();
        let timeout = request.timeout;
        on_own_runtime(timeout, async move || {
            let _turn = link.turn().await;
            let client = connect(&credential, true).await?;
            let reply = client
                .dispatch_trust_task_document(
                    key_change::ADOPTED,
                    payload,
                    timeout.as_secs().max(1),
                )
                .await;
            link.close(client).await;
            reply.map_err(|e| e.to_string())
        })
        .await
    }
}

/// Listen as `credential`, giving each notice to `heard`, until the connection
/// is wanted for another exchange, or `gone` says nobody waits any more.
async fn listen_over_sdk(
    link: &Link,
    credential: &CredentialBundle,
    gone: &tokio_util::sync::CancellationToken,
    heard: tokio::sync::mpsc::Sender<Value>,
) -> Result<(), String> {
    let mut wanted = link.wanted.subscribe();
    let give_way = async {
        tokio::select! {
            _ = gone.cancelled() => {}
            _ = wanted.wait_for(|n| *n > 0) => {}
            _ = tokio::time::sleep(LISTEN_FOR) => {}
        }
    };
    tokio::pin!(give_way);
    let client = tokio::select! {
        biased;
        _ = &mut give_way => return Ok(()),
        client = connect(credential, true) => client?,
    };
    let ended = loop {
        let message = tokio::select! {
            biased;
            _ = &mut give_way => break Ok(()),
            message = client.receive_next(LISTEN_SLICE_SECS) => message,
        };
        match message {
            Ok(Some(message)) => {
                if let Some(notice) = notice_in(&message) {
                    // Its reader may be in the exchange that wants the
                    // connection: do not wait for it then.
                    tokio::select! {
                        biased;
                        room = heard.reserve() => match room {
                            Ok(room) => room.send(notice),
                            Err(_) => break Ok(()),
                        },
                        _ = &mut give_way => {
                            link.park(notice);
                            break Ok(());
                        }
                    }
                }
            }
            Ok(None) => {}
            Err(VtaError::UnsupportedTransport(why)) => {
                debug!(reason = %why, "the VTA cannot be listened to for key changes");
                link.hears.store(false, Ordering::SeqCst);
                break Ok(());
            }
            Err(e) => break Err(format!("the connection to the VTA ended: {e}")),
        }
    };
    link.close(client).await;
    ended
}

/// Run `exchange` with the VTA for at most `timeout`. The SDK's transport
/// selection holds a non-`Send` error across its awaits, so it runs on a
/// runtime of its own, on a blocking thread.
async fn on_own_runtime<T, F>(timeout: Duration, exchange: F) -> Result<T, String>
where
    T: Send + 'static,
    F: AsyncFnOnce() -> Result<T, String> + Send + 'static,
{
    tokio::task::spawn_blocking(move || {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(|e| format!("no runtime for the key fetch: {e}"))?;
        runtime.block_on(async move {
            tokio::time::timeout(timeout, exchange())
                .await
                .unwrap_or_else(|_| {
                    Err(format!(
                        "the VTA did not answer within {} s",
                        timeout.as_secs()
                    ))
                })
        })
    })
    .await
    .map_err(|e| format!("the key fetch stopped: {e}"))?
}

/// One exchange over `vta-sdk`'s client, on one session: the VTA's
/// discovery (`trust-task-discovery`), then the version
/// [`VersionPolicy::choose`] picks from it.
async fn fetch_over_sdk(
    link: &Link,
    credential: &CredentialBundle,
    context_id: &str,
    expected_did: &str,
    versions: VersionPolicy,
    sealed: &SealedNotice,
    timeout: Duration,
) -> Result<Fetched, String> {
    let _turn = link.turn().await;
    let client = connect(credential, link.hears()).await?;
    let request = (context_id, expected_did);
    let fetched = exchange(link, &client, request, versions, sealed, timeout).await;
    link.close(client).await;
    fetched
}

/// The DID that the VTA holding `credential` has recorded as `context_id`'s,
/// `None` when it has none: the DID whose keys a pull with that context asks
/// for.
pub(super) async fn context_did(
    credential: &CredentialBundle,
    context_id: &str,
) -> Result<Option<String>, String> {
    let client = connect(credential, false).await?;
    let context = client.get_context(context_id).await;
    client.shutdown().await;
    context
        .map(|context| context.did)
        .map_err(|e| format!("the VTA did not say which DID the context has: {e}"))
}

/// A session with the VTA as `credential`, held in memory only.
///
/// `follows`: the VTA may send notices on it. Messages that wait at the
/// mediator are then delivered, not deleted, and the session is on one
/// transport: over both, the SDK's client shows only what comes by DIDComm,
/// while the VTA sends by the transport the credential last used.
async fn connect(
    credential: &CredentialBundle,
    follows: bool,
) -> Result<vta_sdk::client::VtaClient, String> {
    use vta_sdk::didcomm_session::ConnectOptions;
    use vta_sdk::session::{SessionStore, TransportChoice, VtaEndpoint, resolve_vta_endpoint};
    let mut sessions = SessionStore::with_backend(Box::new(MemorySessions::default()));
    if follows {
        sessions = sessions.with_connect_options(ConnectOptions::keep_inbox());
    }
    sessions
        .store_direct(
            SESSION_KEY,
            &credential.did,
            &credential.private_key_multibase,
            &credential.vta_did,
        )
        .map_err(|e| format!("the VTA session could not be prepared: {e}"))?;
    // TSP > DIDComm > REST, from what the VTA's DID document advertises; the
    // credential's REST URL is used only if REST is what it comes to. The
    // client this returns requires signed replies (never
    // `trusting_unsigned_replies` here) and binds their signer to
    // `credential.vta_did`.
    if follows
        && let Ok(VtaEndpoint::Tsp {
            didcomm_mediator_did,
            ..
        }) = resolve_vta_endpoint(&credential.vta_did).await
    {
        let mut one = vec![TransportChoice::Tsp];
        one.extend(didcomm_mediator_did.map(|_| TransportChoice::Didcomm));
        for transport in one {
            let url = credential.vta_url.as_deref();
            match sessions
                .connect_with_transport(SESSION_KEY, url, None, transport)
                .await
            {
                Ok(client) => return Ok(client),
                Err(e) => debug!("the VTA is not reached over {transport:?}: {e}"),
            }
        }
    }
    sessions
        .connect_with_transport(
            SESSION_KEY,
            credential.vta_url.as_deref(),
            None,
            TransportChoice::Auto,
        )
        .await
        .map_err(|e| format!("could not connect to the VTA: {e}"))
}

/// The tasks the VTA serves, of those the pull asks about: its own dispatch
/// table, signed like every reply. Notes whether it takes the answer to a key
/// change ([`KeyFetcher::hears`]).
async fn served_tasks(
    link: &Link,
    client: &vta_sdk::client::VtaClient,
) -> Result<Vec<String>, String> {
    let served = client
        .supported_trust_tasks(&DISCOVERY_PATTERNS)
        .await
        .map_err(|e| format!("the VTA's discovery did not answer: {e}"))?
        .supported_types;
    link.hears.store(
        [TASK_SEALED, key_change::ADOPTED]
            .iter()
            .all(|uri| served.iter().any(|s| s == uri)),
        Ordering::SeqCst,
    );
    Ok(served)
}

/// What [`fetch_over_sdk`] does on the connected client.
async fn exchange(
    link: &Link,
    client: &vta_sdk::client::VtaClient,
    (context_id, expected_did): (&str, &str),
    versions: VersionPolicy,
    sealed: &SealedNotice,
    timeout: Duration,
) -> Result<Fetched, String> {
    // The version is chosen from what the VTA serves before anything is asked,
    // never by trying 2.0 and falling back (2.0 producer item 2 forbids asking
    // 1.x after any refusal of a 2.0 request).
    let served = served_tasks(link, client).await?;
    match versions.choose(&served) {
        Choice::Sealed => {
            sealed.record().await?;
            Ok(Fetched::Sealed(Box::new(
                client
                    .fetch_context_secrets_sealed(context_id, Some(expected_did))
                    .await,
            )))
        }
        Choice::Classical => {
            // The client binds the reply, result or refusal, to this request
            // by `threadId` for every `vta/contexts/secrets` version. One
            // that names another request, or none, is an error here: a failed
            // attempt, which installs, halts and destroys nothing.
            let reply = client
                .dispatch_trust_task_document(
                    TASK,
                    serde_json::json!({ "id": context_id }),
                    timeout.as_secs().max(1),
                )
                .await;
            match reply {
                Ok(document) => Ok(Fetched::Reply(ReplyDocument::new(document))),
                Err(VtaError::UnsignedReply(why)) => Ok(Fetched::Unsigned(why)),
                Err(e) => Err(format!("the key fetch failed: {e}")),
            }
        }
        Choice::None(why) => Ok(Fetched::NotAsked(why)),
    }
}

/// One key of a fetched bundle. The private key is zeroized when dropped.
pub struct FetchedKey {
    pub key_id: String,
    pub key_type: KeyType,
    pub private_key_multibase: Zeroizing<String>,
}

/// A bundle read off a believed reply ([`read_reply`]).
pub struct FetchedBundle {
    /// The DID recorded on the context.
    pub did: String,
    pub secrets: Vec<FetchedKey>,
}

/// The SDK's bundle type, for the install path, zeroized when dropped.
pub(crate) struct InstallBundle(pub(crate) DidSecretsBundle);

impl From<&FetchedBundle> for InstallBundle {
    fn from(fetched: &FetchedBundle) -> Self {
        Self(DidSecretsBundle {
            did: fetched.did.clone(),
            secrets: fetched
                .secrets
                .iter()
                .map(|k| SecretEntry {
                    key_id: k.key_id.clone(),
                    key_type: k.key_type.clone(),
                    private_key_multibase: k.private_key_multibase.to_string(),
                })
                .collect(),
        })
    }
}

impl Drop for InstallBundle {
    fn drop(&mut self) {
        for entry in &mut self.0.secrets {
            entry.private_key_multibase.zeroize();
        }
    }
}

/// What a reply says, once read.
pub enum Reply {
    /// The task's response, believed and schema-valid.
    Bundle(FetchedBundle),
    /// A `trust-task-error` refusal: its `code`, and why it is not believed,
    /// if it is not.
    Refused {
        code: String,
        unbelieved: Option<String>,
    },
}

/// Why a reply was not read.
#[derive(Debug, PartialEq, Eq)]
pub enum ReadError {
    /// A response whose proof, signer, recipient or freshness does not hold:
    /// nothing in it is used.
    Unbelieved(String),
    /// A believed reply that does not conform to the pinned schema, or is not
    /// this task's: refused, with a security alert.
    Nonconformant(String),
}

/// What [`read_reply`] holds a reply to.
pub struct ReplyExpectation<'a> {
    /// The VTA's DID: the only signer believed.
    pub vta_did: &'a str,
    /// The DID that asked (the credential's): the reply's `recipient`.
    pub requester_did: &'a str,
    /// Now, a Unix second, for `issuedAt`.
    pub now: u64,
}

/// Read a reply: believed only when its proof verifies, its signer is the
/// VTA, it names no other `issuer`, its `recipient` is the requester and its
/// `issuedAt` is fresh (`check_provenance`); and a response only when its
/// payload validates against the pinned response schema.
pub async fn read_reply(
    mut document: ReplyDocument,
    expect: &ReplyExpectation<'_>,
    resolver: &TrustTaskVmResolver,
) -> Result<Reply, ReadError> {
    let kind = document
        .get()
        .get("type")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_string();
    let provenance = check_provenance(document.get(), expect, resolver).await;
    if is_error_type(&kind) {
        let code = document
            .get()
            .pointer("/payload/code")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_string();
        let conforms = match crate::tasks::payload_schema(&kind) {
            Some(schema) => trust_tasks_rs::validate::against_schema(
                schema,
                document.get().get("payload").unwrap_or(&Value::Null),
            )
            .map_err(|e| format!("the refusal does not match its schema: {e:?}")),
            None => Ok(()),
        };
        return Ok(Reply::Refused {
            code,
            unbelieved: provenance.and(conforms).err(),
        });
    }
    if kind.strip_suffix("#response") != Some(TASK) {
        return Err(ReadError::Nonconformant(format!(
            "the VTA answered the key fetch with a `{kind}` document"
        )));
    }
    provenance.map_err(ReadError::Unbelieved)?;
    let schema = crate::tasks::payload_schema(&kind).ok_or_else(|| {
        ReadError::Nonconformant(format!("{kind} is not pinned in trust-tasks.lock"))
    })?;
    let payload = document
        .0
        .get_mut("payload")
        .ok_or_else(|| ReadError::Nonconformant("the response carries no payload".into()))?;
    trust_tasks_rs::validate::against_schema(schema, payload).map_err(|e| {
        ReadError::Nonconformant(format!(
            "the response does not match the pinned schema: {e:?}"
        ))
    })?;
    take_bundle(payload)
        .map(Reply::Bundle)
        .map_err(ReadError::Nonconformant)
}

/// Whether `kind` is the framework's `trust-task-error`, any version.
fn is_error_type(kind: &str) -> bool {
    let family = trust_tasks_rs::TRUST_TASK_ERROR_TYPE_URI
        .rsplit_once('/')
        .map(|(family, _)| family)
        .unwrap_or(trust_tasks_rs::TRUST_TASK_ERROR_TYPE_URI);
    kind.strip_prefix(family)
        .is_some_and(|rest| rest.starts_with('/'))
}

/// Whether `document` is the VTA's answer to this requester, now: a proof
/// that verifies over the document as received, by the VTA's DID; no other
/// `issuer`; the requester as `recipient`; an `issuedAt` within
/// [`MAX_REPLY_SKEW_SECS`]. That it answers this request, and not another, is
/// checked where the request is known ([`Fetched::Reply`]).
async fn check_provenance(
    document: &Value,
    expect: &ReplyExpectation<'_>,
    resolver: &TrustTaskVmResolver,
) -> Result<(), String> {
    if document.get("proof").is_none_or(Value::is_null) {
        return Err("it carries no proof".into());
    }
    let signer = vta_sdk::trust_task_proof::verify_trust_task_proof_signer_only(document, resolver)
        .await
        .map_err(|e| format!("its proof does not verify ({e})"))?;
    if signer != expect.vta_did {
        return Err(format!(
            "it is signed by {signer}, not the VTA ({})",
            expect.vta_did
        ));
    }
    // The proof says who signed, `issuer` who claims to speak: a reply the VTA
    // signed in another's name is not its answer. The two are compared as
    // exact strings (SPEC §4.8). `issuer` is optional: a reply that names none
    // speaks for its signer.
    if let Some(issuer) = document.get("issuer").filter(|issuer| !issuer.is_null())
        && issuer.as_str() != Some(expect.vta_did)
    {
        return Err(format!(
            "it is issued by {issuer}, not the VTA ({})",
            expect.vta_did
        ));
    }
    let recipient = document
        .get("recipient")
        .and_then(Value::as_str)
        .unwrap_or_default();
    let recipient = recipient.split('#').next().unwrap_or_default();
    if recipient != expect.requester_did {
        return Err(format!(
            "it is addressed to `{recipient}`, not to the credential's DID"
        ));
    }
    let issued = document
        .get("issuedAt")
        .and_then(Value::as_str)
        .ok_or("it carries no issuedAt")?;
    let issued = super::time::parse_epoch_secs(issued)
        .map_err(|e| format!("its issuedAt cannot be read ({e})"))?;
    if issued.abs_diff(expect.now) > MAX_REPLY_SKEW_SECS {
        return Err(format!(
            "it was issued at {issued}, more than {MAX_REPLY_SKEW_SECS} s from now ({})",
            expect.now
        ));
    }
    Ok(())
}

/// The bundle in a schema-valid response payload, its private keys moved out
/// (not copied) into zeroizing strings.
fn take_bundle(payload: &mut Value) -> Result<FetchedBundle, String> {
    let did = payload
        .get("did")
        .and_then(Value::as_str)
        .ok_or("the response names no DID")?
        .to_string();
    let entries = payload
        .get_mut("secrets")
        .and_then(Value::as_array_mut)
        .ok_or("the response carries no secrets array")?;
    let mut secrets = Vec::with_capacity(entries.len());
    for entry in entries.iter_mut() {
        let key_id = entry
            .get("keyId")
            .and_then(Value::as_str)
            .ok_or("an entry names no keyId")?
            .to_string();
        let stated = entry.get("keyType").cloned().unwrap_or(Value::Null);
        let key_type: KeyType = serde_json::from_value(stated.clone())
            .map_err(|_| format!("{key_id}: keyType {stated} is not one this service knows"))?;
        let private = match entry.get_mut("privateKeyMultibase") {
            Some(Value::String(s)) => Zeroizing::new(std::mem::take(s)),
            _ => return Err(format!("{key_id}: no privateKeyMultibase")),
        };
        secrets.push(FetchedKey {
            key_id,
            key_type,
            private_key_multibase: private,
        });
    }
    Ok(FetchedBundle { did, secrets })
}

/// The key ids of every entry of `bundle` that is not a classical key: its
/// stated type is not Ed25519, X25519 or P-256, or its private key's
/// multicodec is not one of theirs. Empty when the bundle may be installed
/// from a 1.0 answer.
pub fn non_classical_keys(bundle: &FetchedBundle) -> Vec<String> {
    const CLASSICAL: [u64; 3] = [
        affinidi_encoding::ED25519_PRIV,
        affinidi_encoding::X25519_PRIV,
        affinidi_encoding::P256_PRIV,
    ];
    bundle
        .secrets
        .iter()
        .filter(|entry| {
            let stated = matches!(
                entry.key_type,
                KeyType::Ed25519 | KeyType::X25519 | KeyType::P256
            );
            let encoded =
                affinidi_encoding::decode_multikey_with_codec(&entry.private_key_multibase)
                    .is_ok_and(|(codec, mut raw)| {
                        raw.zeroize();
                        CLASSICAL.contains(&codec)
                    });
            !(stated && encoded)
        })
        .map(|entry| entry.key_id.clone())
        .collect()
}

/// What one [`KeyPull::tick`] did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PullOutcome {
    /// Nothing was due.
    Idle,
    /// A bundle was installed: the caller reloads the identity.
    Installed { notes: Vec<String> },
    /// The bundle held no key the service does not already hold.
    NothingNew,
    /// The bundle was refused whole (post-quantum keys, a nonconformant
    /// reply); nothing was installed.
    Refused { reason: String },
    /// A believed refusal withdrew the keys: destroyed, recorded, signing
    /// suspended. The caller stops its messaging listener.
    Withdrawn,
    /// A believed refusal from a context never seen to hold this service's
    /// DID: every live key dropped, signing suspended and recorded, and the
    /// caller stops its listener, but no key is destroyed.
    Halted { reason: String },
    /// The attempt failed (transport, timeout, an unbelieved or other
    /// refusal, an install the plan refused, a withdrawal not yet written
    /// down); it is retried.
    Failed { reason: String },
}

/// What the live service gives a tick.
pub struct PullContext<'a> {
    pub identity: &'a ServiceIdentity,
    pub store: &'a Store,
    pub secret_store: &'a dyn SecretStore,
    /// The configured `server_did`.
    pub server_did: Option<&'a str>,
    /// How long keys an install retires are kept (`[identity]
    /// rotation_grace_period`).
    pub retain_secs: u64,
}

#[derive(Debug, Default)]
struct PullState {
    /// The keys wanted (what the last reload found missing, by kid), if any.
    /// What the attempts are counted against: the same set still missing
    /// keeps its count, whatever words the reload used.
    want: Option<BTreeSet<String>>,
    /// Why, in the reload's words, for the logs.
    want_why: String,
    /// The one pull a service makes at boot whatever is wanted
    /// ([`KeyPull::new`]), until a believed answer (or no credential) ends it.
    probe_pending: bool,
    /// Attempts for `want` that did not end it: failures, refusals, a bundle
    /// with nothing new, an install the next reload still finds short.
    attempts: u32,
    /// No attempt before this Unix second.
    not_before: u64,
    /// When the last attempt finished (for `interval_secs`).
    last_attempt: u64,
    /// Why the last attempt failed, for the "gave up" logs.
    last_failure: String,
    /// The VTA refused the keys, and whether that is a withdrawal is not
    /// settled ([`KeyPull::precondition_failed`]): asked until it is, however
    /// many attempts that takes. An answer that is not believed settles
    /// nothing. Also set by an incomplete release ([`missing_keys`])
    /// and by `unavailable`.
    unsettled: bool,
    /// The answer in hand is an incomplete release: what it brought may be
    /// installed, and the VTA is asked again all the same.
    incomplete: bool,
    /// The VTA sent a notice of a key change ([`KeyPull::hear`]), and the keys
    /// were not fetched since.
    prompted: bool,
    /// Whether "attempts exhausted" was already said for `want`.
    exhausted_said: bool,
    /// A withdrawal or halt acted on in memory and not yet written down.
    pending_withdrawal: Option<PendingWithdrawal>,
    /// Whether the caller has stopped the listener since the identity
    /// stopped operating.
    listener_stopped: bool,
}

/// A withdrawal or halt acted on in memory and not yet written down
/// ([`KeyPull::persist_withdrawal`]).
#[derive(Debug, Clone)]
struct PendingWithdrawal {
    /// The public keys that were live, refused for good either way (a
    /// believed refusal means they may not be used again): remembered revoked
    /// for a withdrawal, written as halt rows (which no purge destroys) for
    /// a halt.
    tombstone: RevokedSet,
    /// A withdrawal (`true`): the held keys are remembered revoked too, then
    /// purged. A halt (`false`): the secret store is neither read nor
    /// written, and nothing it holds is destroyed, then or at a later boot.
    destroy: bool,
    /// What the record says, and what a restart reads back.
    reason: String,
}

/// What [`WITHDRAWN_KEY`] holds.
#[derive(serde::Serialize, serde::Deserialize)]
struct WithdrawnRecord {
    did: String,
    at: u64,
    reason: String,
    /// A halt (a context never seen to hold the DID) rather than a
    /// withdrawal: the keys were refused for good but not destroyed.
    #[serde(default)]
    halt: bool,
}

/// What a cleared record recorded ([`clear_withdrawal`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WithdrawalKind {
    /// The keys were withdrawn: remembered revoked and destroyed.
    Withdrawn,
    /// The service halted on a context never seen to hold the DID: the keys
    /// it held live are refused for good (halt rows), and none was destroyed.
    Halted,
}

/// The runtime key pull of one service identity.
pub struct KeyPull {
    config: KeyPullConfig,
    context_id: String,
    fetcher: Arc<dyn KeyFetcher>,
    state: Mutex<PullState>,
    /// The key changes the VTA announces ([`super::key_change`]).
    changes: key_change::Changes,
    /// A tick is running (a service runs ticks off its own loop).
    in_flight: AtomicBool,
}

/// What is missing without `[vta] context_id`, and what does not work then.
pub(super) const CONTEXT_MISSING: &str = "the runtime key pull is off: the config has no \
    `context_id` under [vta], so this service can't fetch its keys from its VTA. When the VTA \
    changes them (a rotation, a raise to key roles, a new posture), the service can't sign with \
    the new ones until they are imported by hand, and a change that waits for it stays open. Set \
    context_id = \"<context>\" under [vta] to the VTA context whose DID is this service's own, \
    not to one shared with another service, and restart. It also needs the VTA credential that \
    online setup stores. To keep it off, set [identity.key_pull] enabled = false";

/// Whether the service has a VTA whose keys it would fetch, but no context to
/// fetch them from.
pub(super) fn context_missing(identity: &super::config::IdentityConfig, vta: &VtaConfig) -> bool {
    identity.mode == super::config::IdentityMode::Vta
        && identity.key_pull.enabled
        && vta.did.is_some()
        && vta.context_id.as_deref().is_none_or(str::is_empty)
}

impl KeyPull {
    /// The pull a service configured with `config` and `vta` runs, with
    /// `fetcher`; `None` when it is turned off or `[vta] context_id` is not
    /// set. Without a held VTA credential it is built but never fetches.
    pub fn new(
        config: &KeyPullConfig,
        vta: &VtaConfig,
        fetcher: Arc<dyn KeyFetcher>,
    ) -> Option<Arc<Self>> {
        if !config.enabled {
            info!("the runtime key pull is turned off ([identity.key_pull] enabled = false)");
            return None;
        }
        let Some(context_id) = vta.context_id.clone().filter(|c| !c.is_empty()) else {
            if vta.did.is_some() {
                warn!("{CONTEXT_MISSING}");
            }
            return None;
        };
        Some(Arc::new(Self {
            config: config.clone(),
            context_id,
            fetcher,
            // One pull at boot, whatever is wanted: a withdrawal the VTA
            // still asserts is learnt again after a restart, even one this
            // service never managed to write down before it stopped. Like
            // every attempt, it is never sent while the DID document lists a
            // post-quantum key and the VTA serves no 2.0
            // ([`Self::version_policy`]).
            state: Mutex::new(PullState {
                probe_pending: true,
                ..PullState::default()
            }),
            changes: key_change::Changes::default(),
            in_flight: AtomicBool::new(false),
        }))
    }

    /// [`Self::new`] with the fetcher that talks to the VTA.
    pub fn for_vta(config: &KeyPullConfig, vta: &VtaConfig) -> Option<Arc<Self>> {
        Self::new(config, vta, Arc::new(VtaKeyFetcher::default()))
    }

    pub(super) fn fetcher(&self) -> &dyn KeyFetcher {
        self.fetcher.as_ref()
    }

    pub(super) fn changes(&self) -> &key_change::Changes {
        &self.changes
    }

    pub(super) fn context_id(&self) -> &str {
        &self.context_id
    }

    /// How long one exchange with the VTA may take.
    pub(super) fn timeout(&self) -> Duration {
        Duration::from_secs(self.config.timeout_secs.max(1))
    }

    /// Have the next tick fetch the keys, whatever is wanted or was tried.
    pub(super) fn fetch_soon(&self) {
        let mut state = self.state();
        state.prompted = true;
        state.attempts = 0;
        state.not_before = 0;
    }

    fn state(&self) -> std::sync::MutexGuard<'_, PullState> {
        self.state.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// Claim the right to run a tick; `None` while another runs. Released
    /// when the guard drops.
    pub fn try_begin(&self) -> Option<InFlight<'_>> {
        self.in_flight
            .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
            .ok()
            .map(|_| InFlight(&self.in_flight))
    }

    /// Whether the caller still has to stop the listener: the identity has
    /// stopped operating ([`ServiceIdentity::withdrawn`]) and the listener
    /// was not stopped since.
    pub fn listener_needs_stopping(&self, identity: &ServiceIdentity) -> bool {
        identity.withdrawn() && !self.state().listener_stopped
    }

    /// The caller stopped the listener.
    pub fn note_listener_stopped(&self) {
        self.state().listener_stopped = true;
    }

    /// After a reload: mark the keys wanted when the document lists keys the
    /// service does not hold — `outcome` refused a rotation for want of its
    /// key, coverage has gaps, the current key-agreement key is missing, or
    /// signing is suspended for a key the document lists and the service
    /// does not hold — and not wanted otherwise. Cheap and synchronous: the
    /// fetch happens on the next [`Self::tick`]. The same keys still missing
    /// keep their attempts and backoff; only a change of what is missing
    /// (keys that came, or others missing) starts again.
    pub fn note_reload(&self, identity: &ServiceIdentity, outcome: Option<&ReloadOutcome>) {
        let wanted = wanted(identity, outcome);
        let mut state = self.state();
        let want = wanted.as_ref().map(|(kids, _)| kids.clone());
        if state.want == want {
            return;
        }
        if let Some((kids, why)) = &wanted {
            info!(missing = ?kids, reason = %why, "the DID document lists keys this service \
                   does not hold; asking the VTA for them");
        }
        state.want_why = wanted.map(|(_, why)| why).unwrap_or_default();
        state.want = want;
        state.attempts = 0;
        state.not_before = 0;
        state.exhausted_said = false;
    }

    /// Whether an attempt is due at `now` (a Unix second).
    fn due(&self, now: u64) -> bool {
        let mut state = self.state();
        if now < state.not_before {
            return false;
        }
        if state.unsettled || state.prompted {
            return true;
        }
        if state.want.is_some() || state.probe_pending {
            if state.attempts < self.config.max_attempts.max(1) {
                return true;
            }
            if !state.exhausted_said {
                state.exhausted_said = true;
                if state.want.is_some() {
                    error!(
                        security_alert = true,
                        attempts = state.attempts,
                        missing = ?state.want,
                        reason = %state.want_why,
                        last_failure = %state.last_failure,
                        "the runtime key pull gave up asking the VTA for the keys the DID \
                         document lists; import them offline (`import-secrets --vta-bundle` or \
                         `import-sealed`)"
                    );
                } else {
                    error!(
                        security_alert = true,
                        attempts = state.attempts,
                        last_failure = %state.last_failure,
                        "the boot check gave up without a usable answer from the VTA; unless \
                         `interval_secs` is set, this service will not learn of a withdrawal of \
                         its keys until a reload finds keys missing or it restarts"
                    );
                }
            }
        }
        self.config.interval_secs > 0
            && now >= state.last_attempt.saturating_add(self.config.interval_secs)
    }

    /// Record an attempt that finished at `now`. While keys are wanted, every
    /// attempt counts and backs off — a bundle with nothing new, and an
    /// install, as much as a failure — because only the reload that finds
    /// nothing missing ends the question ([`Self::note_reload`]); a VTA that
    /// legitimately withholds a key is then asked at most `max_attempts`
    /// times, not every tick.
    fn record(&self, outcome: &PullOutcome, now: u64) {
        let mut state = self.state();
        state.last_attempt = now;
        if let PullOutcome::Failed { reason } = outcome {
            state.last_failure = reason.clone();
        }
        let incomplete = std::mem::take(&mut state.incomplete);
        if !incomplete
            && matches!(
                outcome,
                PullOutcome::Installed { .. } | PullOutcome::NothingNew
            )
        {
            state.unsettled = false;
        }
        // A notice is worth `max_attempts` attempts; the VTA repeats it.
        let last = state.attempts.saturating_add(1) >= self.config.max_attempts.max(1);
        if last || !matches!(outcome, PullOutcome::Failed { .. }) {
            state.prompted = false;
        }
        if matches!(
            outcome,
            PullOutcome::Idle | PullOutcome::Withdrawn | PullOutcome::Halted { .. }
        ) {
            state.probe_pending = false;
            return;
        }
        // The boot pull ends on any believed answer; only a failure to get
        // one retries it, under the same backoff.
        if state.probe_pending && !matches!(outcome, PullOutcome::Failed { .. }) {
            state.probe_pending = false;
            state.attempts = 0;
            state.not_before = 0;
        }
        if state.want.is_none() && !state.probe_pending && !state.unsettled && !state.prompted {
            return;
        }
        state.attempts = state.attempts.saturating_add(1);
        let doubling = 1u64 << state.attempts.saturating_sub(1).min(32);
        let wait = self
            .config
            .backoff_secs
            .max(1)
            .saturating_mul(doubling)
            .min(self.config.backoff_max_secs.max(1));
        state.not_before = now.saturating_add(wait);
    }

    /// Run an attempt if one is due: fetch (within `timeout_secs`), then
    /// install, refuse, withdraw or halt. The caller reloads the identity
    /// after [`PullOutcome::Installed`], and stops its listener whenever
    /// [`Self::listener_needs_stopping`].
    pub async fn tick(&self, ctx: &PullContext<'_>) -> PullOutcome {
        self.tick_at(ctx, super::auth::session::now_epoch()).await
    }

    /// [`Self::tick`] at `now` (a Unix second).
    pub async fn tick_at(&self, ctx: &PullContext<'_>, now: u64) -> PullOutcome {
        // A withdrawal acted on but not written down is retried on every
        // tick, before anything else, until it holds.
        if self.state().pending_withdrawal.is_some() {
            // Out of memory again first: nothing may have put a key back, and
            // if something did, it goes before any write is waited on.
            drop_every_key(ctx.identity).await;
            return self.persist_withdrawal(ctx, now).await;
        }
        if ctx.identity.withdrawn() || !self.due(now) {
            return PullOutcome::Idle;
        }
        let outcome = self.ask(ctx, now, false).await;
        match &outcome {
            PullOutcome::Idle | PullOutcome::Withdrawn | PullOutcome::Halted { .. } => {}
            PullOutcome::Installed { notes } => {
                info!(notes = ?notes, "keys fetched from the VTA and installed");
            }
            PullOutcome::NothingNew => {
                info!("the VTA's bundle holds no key this service does not hold");
            }
            PullOutcome::Refused { reason } => {
                warn!(reason = %reason, "the bundle fetched from the VTA was refused");
            }
            PullOutcome::Failed { reason } => {
                warn!(reason = %reason, "the runtime key pull failed; retrying after a backoff");
            }
        }
        if outcome == PullOutcome::Idle {
            // No credential: there is nothing to ask, at boot or later.
            self.state().probe_pending = false;
        } else {
            self.record(&outcome, now);
        }
        outcome
    }

    /// Which versions may be asked: from the service's own DID document,
    /// read fresh (never the resolver's cache, so a document that has just
    /// gained a post-quantum key is seen to have), whether it lists only
    /// classical keys (Ed25519, X25519, P-256) — the condition for ever
    /// asking 1.0 — and the post-quantum methods it lists; and from the store,
    /// whether this context was asked with 2.0 before. A document that cannot
    /// be read is not shown to be anything, and fails before anything is
    /// asked: no answer could be checked against it either.
    async fn version_policy(
        &self,
        ctx: &PullContext<'_>,
    ) -> Result<(VersionPolicy, Vec<String>), PullOutcome> {
        let identity = ctx.identity;
        identity.did_resolver.remove(&identity.did).await;
        let Some((document, _)) = super::identity::own_document_versioned(
            ctx.store,
            &identity.did,
            &identity.did_resolver,
        )
        .await
        else {
            return Err(PullOutcome::Failed {
                reason: "the service's own DID document cannot be read, so it is not known to \
                         list only classical keys, and no answer could be checked against it; \
                         nothing is asked of the VTA"
                    .into(),
            });
        };
        let listed = non_classical_methods(&document);
        // A row that cannot be read is taken as "asked with 2.0 before": the
        // reading that never sends 1.x.
        let sealed_seen = self.sealed_seen(ctx.store).await.unwrap_or_else(|e| {
            warn!("whether this context was asked with 2.0 cannot be read ({e}); 1.x is not asked");
            true
        });
        Ok((
            VersionPolicy {
                classical_allowed: listed.is_empty(),
                sealed_seen,
            },
            listed,
        ))
    }

    /// What nothing being asked means ([`Fetched::NotAsked`]): a refusal,
    /// logged by why.
    fn not_asked(&self, why: String, listed: &[String]) -> PullOutcome {
        let probe_only = self.state().want.is_none();
        if listed.is_empty() {
            warn!(reason = %why, "the VTA was not asked for the service's keys");
        } else if probe_only {
            info!(
                keys = ?listed,
                reason = %why,
                "the DID document lists post-quantum keys: the boot check does not ask the VTA"
            );
        } else {
            error!(
                keys = ?listed,
                reason = %why,
                "the DID document lists post-quantum keys and the VTA serves no \
                 vta/contexts/secrets/2.0, which seals them; 1.0 would release them in the \
                 clear, so the VTA is not asked. Import the key set offline (`import-sealed`), \
                 or upgrade the VTA"
            );
        }
        let reason = if listed.is_empty() {
            why
        } else {
            format!(
                "{why}. The DID document lists post-quantum keys ({}); import the key set \
                 offline with `import-sealed`, or upgrade the VTA to serve \
                 vta/contexts/secrets/2.0",
                listed.join(", ")
            )
        };
        PullOutcome::Refused { reason }
    }

    /// Fetch and act on the answer. `again`: the second request of an attempt
    /// whose first was refused ([`Self::precondition_failed`]).
    async fn ask(&self, ctx: &PullContext<'_>, now: u64, again: bool) -> PullOutcome {
        let credential = match read_credential(ctx.secret_store).await {
            Ok(Some(credential)) => credential,
            Ok(None) => {
                debug!("no VTA credential is held: the runtime key pull does not run");
                return PullOutcome::Idle;
            }
            Err(reason) => return PullOutcome::Failed { reason },
        };
        // 2.0 seals the keys, so it is asked whenever the VTA serves it. 1.0
        // releases every active key of the context in the clear, so it is
        // never asked while the DID document lists a post-quantum key (the
        // reply would carry that key across the wire before it could be
        // refused, and the VTA would audit a full export), nor once the
        // context has been asked with 2.0.
        let (versions, listed) = match self.version_policy(ctx).await {
            Ok(policy) => policy,
            Err(refused) => return refused,
        };
        let timeout = self.timeout();
        let (sealed, mut asking) = SealedNotice::channel();
        let request = FetchRequest {
            credential,
            context_id: self.context_id.clone(),
            timeout,
            expected_did: ctx.identity.did.clone(),
            versions,
            sealed: Arc::new(sealed),
        };
        let exchange = async {
            let mut fetch = self.fetcher.fetch(&request);
            loop {
                tokio::select! {
                    fetched = &mut fetch => break fetched,
                    // Before 2.0 is asked: never with 1.x again, whatever
                    // comes of the request.
                    Some(reply) = asking.recv() => {
                        let _ = reply.send(self.record_sealed(ctx.store).await);
                    }
                }
            }
        };
        let fetched = match tokio::time::timeout(timeout, exchange).await {
            Ok(Ok(fetched)) => fetched,
            Ok(Err(reason)) => return PullOutcome::Failed { reason },
            Err(_) => {
                return PullOutcome::Failed {
                    reason: format!("the VTA did not answer within {} s", timeout.as_secs()),
                };
            }
        };
        let document = match fetched {
            Fetched::Sealed(answer) => {
                return self.sealed_answer(ctx, &request, *answer, now, again).await;
            }
            Fetched::NotAsked(why) => return self.not_asked(why, &listed),
            // A 1.0 answer where 1.0 may not be asked: a fetcher out of step
            // with the policy. Nothing in it is read.
            Fetched::Reply(_) | Fetched::Unsigned(_)
                if versions.choose(&[TASK.to_string()]) != Choice::Classical =>
            {
                error!(
                    security_alert = true,
                    "a vta/contexts/secrets/1.0 answer arrived where 1.0 may not be asked; \
                     nothing in it is used"
                );
                return PullOutcome::Refused {
                    reason: "a 1.0 answer where 1.0 may not be asked".into(),
                };
            }
            Fetched::Reply(document) => document,
            Fetched::Unsigned(why) => {
                warn!(
                    security_alert = true,
                    reason = %why,
                    "the VTA's reply to the key fetch was not signed; nothing in it is used"
                );
                return PullOutcome::Failed {
                    reason: "an unsigned reply".into(),
                };
            }
        };
        let expect = ReplyExpectation {
            vta_did: &request.credential.vta_did,
            requester_did: &request.credential.did,
            now,
        };
        let resolver = TrustTaskVmResolver::new(ctx.identity.did_resolver.clone());
        match read_reply(document, &expect, &resolver).await {
            Ok(Reply::Bundle(bundle)) => {
                if bundle.did == ctx.identity.did
                    && let Err(e) = self.record_seen(ctx.store, &bundle.did).await
                {
                    error!(
                        security_alert = true,
                        "could not record that the context holds this DID ({e}): a withdrawal \
                         the VTA reports later would be taken as a halt, which refuses the \
                         keys for good but destroys none"
                    );
                }
                install_fetched(ctx, &bundle).await
            }
            Ok(Reply::Refused {
                code,
                unbelieved: None,
            }) if code == WITHDRAWN_CODE => {
                self.precondition_failed(ctx, &request, now, again).await
            }
            Ok(Reply::Refused {
                code,
                unbelieved: Some(why),
            }) => {
                warn!(
                    security_alert = true,
                    claimed = %code,
                    reason = %why,
                    "a refusal of the key fetch that is not believed; it is ignored"
                );
                PullOutcome::Failed {
                    reason: format!("a refusal that is not believed ({why})"),
                }
            }
            // A believed refusal is an answer (it ends the boot pull), and
            // counts against the bound like any other attempt.
            Ok(Reply::Refused { code, .. }) => PullOutcome::Refused {
                reason: format!("the VTA refused the key fetch: {code}"),
            },
            Err(ReadError::Unbelieved(why)) => {
                warn!(
                    security_alert = true,
                    reason = %why,
                    "the VTA's answer to the key fetch is not believed; nothing in it is used"
                );
                PullOutcome::Failed {
                    reason: format!("a reply that is not believed ({why})"),
                }
            }
            Err(ReadError::Nonconformant(why)) => {
                error!(
                    security_alert = true,
                    reason = %why,
                    "the VTA's answer to the key fetch does not conform to \
                     vta/contexts/secrets/1.0; nothing from it is installed"
                );
                PullOutcome::Refused { reason: why }
            }
        }
    }

    /// Remember that this context returned a bundle for `did`.
    async fn record_seen(&self, store: &Store, did: &str) -> Result<(), String> {
        let ks = store.keyspace(KS_IDENTITY).map_err(|e| e.to_string())?;
        let key = format!("{SEEN_PREFIX}{}", self.context_id).into_bytes();
        if ks
            .get::<String>(key.clone())
            .await
            .map_err(|e| e.to_string())?
            .as_deref()
            == Some(did)
        {
            return Ok(());
        }
        ks.insert(key, &did.to_string())
            .await
            .map_err(|e| e.to_string())?;
        // Durable now: a withdrawal reported after a crash must still find it.
        store.persist().await.map_err(|e| e.to_string())
    }

    /// Whether this context was asked with 2.0 before ([`SEALED_PREFIX`]).
    async fn sealed_seen(&self, store: &Store) -> Result<bool, String> {
        let ks = store.keyspace(KS_IDENTITY).map_err(|e| e.to_string())?;
        Ok(ks
            .get_raw(format!("{SEALED_PREFIX}{}", self.context_id).into_bytes())
            .await
            .map_err(|e| e.to_string())?
            .is_some())
    }

    /// Remember that this context was asked with 2.0, durably: a restart
    /// never asks it with 1.x either.
    ///
    /// Written and persisted every time, whatever the store already shows: a
    /// row an earlier attempt wrote and could not persist reads back too.
    async fn record_sealed(&self, store: &Store) -> Result<(), String> {
        let ks = store.keyspace(KS_IDENTITY).map_err(|e| e.to_string())?;
        ks.insert_raw(
            format!("{SEALED_PREFIX}{}", self.context_id).into_bytes(),
            b"2.0".to_vec(),
        )
        .await
        .map_err(|e| e.to_string())?;
        store.persist().await.map_err(|e| e.to_string())
    }

    /// The answer to a 2.0 request, which the SDK bound to the request (its
    /// `threadId`, `recipient` and type), verified as the VTA's — with an
    /// ML-DSA proof when the VTA's DID lists an ML-DSA authentication key —
    /// and opened, before it reached here.
    async fn sealed_answer(
        &self,
        ctx: &PullContext<'_>,
        request: &FetchRequest,
        answer: Result<ContextSecretsRelease, VtaError>,
        now: u64,
        again: bool,
    ) -> PullOutcome {
        let release = match answer {
            Ok(release) => release,
            // Believed: the SDK makes this variant only from a refusal whose
            // proof verified as the VTA's (2.0 producer item 9).
            Err(VtaError::ContextKeysWithdrawn(_)) => {
                return self.precondition_failed(ctx, request, now, again).await;
            }
            Err(VtaError::KeysExposed(why)) => {
                error!(
                    did = %ctx.identity.did,
                    security_alert = true,
                    reason = %why,
                    "the VTA answered the sealed key fetch with key material outside the seal \
                     (2.0 producer item 2): nothing was installed, and those keys must be treated \
                     as exposed. Rotate this DID's keys through the VTA"
                );
                return PullOutcome::Refused {
                    reason: format!(
                        "key material arrived outside the seal and is exposed ({why}); rotate \
                         the DID's keys through the VTA"
                    ),
                };
            }
            Err(e @ (VtaError::ClassicalReplyProof(_) | VtaError::UnsignedReply(_))) => {
                error!(
                    security_alert = true,
                    reason = %e,
                    "the VTA's answer to the sealed key fetch is not believed; nothing in it is \
                     used"
                );
                return PullOutcome::Failed {
                    reason: format!("a reply that is not believed ({e})"),
                };
            }
            // A believed refusal is an answer (it ends the boot pull), and
            // counts against the bound like any other attempt.
            Err(
                e @ (VtaError::KeysNotReleasable(_)
                | VtaError::NotFound(_)
                | VtaError::Forbidden(_)
                | VtaError::Rejected { .. }),
            ) => {
                return PullOutcome::Refused {
                    reason: format!("the VTA refused the key fetch: {e}"),
                };
            }
            // A change of the DID's keys is unfinished at the VTA, which
            // releases them when it is (2.0 Conformance item 8), or the VTA
            // is briefly out of service. Asked until it answers.
            Err(VtaError::Unavailable { .. }) => {
                self.state().unsettled = true;
                info!(
                    did = %ctx.identity.did,
                    "the VTA cannot release this DID's keys yet; every held key is kept, and the \
                     VTA is asked again"
                );
                return PullOutcome::Failed {
                    reason: "the VTA cannot release the keys yet".into(),
                };
            }
            // A reply not bound to the request, a bundle that did not open
            // or bind: nothing in it is used.
            Err(e @ VtaError::Protocol(_)) => {
                warn!(
                    security_alert = true,
                    reason = %e,
                    "the VTA's answer to the sealed key fetch was refused; nothing in it is used"
                );
                return PullOutcome::Failed {
                    reason: format!("the sealed answer was refused ({e})"),
                };
            }
            Err(e) => {
                return PullOutcome::Failed {
                    reason: format!("the sealed key fetch failed: {e}"),
                };
            }
        };
        if release.did() == ctx.identity.did
            && let Err(e) = self.record_seen(ctx.store, release.did()).await
        {
            error!(
                security_alert = true,
                "could not record that the context holds this DID ({e}): a withdrawal the VTA \
                 reports later would be taken as a halt, which refuses the keys for good but \
                 destroys none"
            );
        }
        // The cleartext lives in `release` until this returns, and is dropped
        // (zeroized) then: installed in the secret store, never kept beside it
        // (2.0 producer item 8).
        match install_release(ctx, &release, now).await {
            Ok(outcome) => {
                if matches!(
                    outcome,
                    PullOutcome::Installed { .. } | PullOutcome::NothingNew
                ) && let Err(e) = self.note_release(ctx, &release).await
                {
                    warn!("which bundle is loaded could not be recorded: {e}");
                }
                outcome
            }
            Err(Incomplete { reason, installed }) => {
                // Asked until a complete one comes: the VTA may be part-way
                // through a change of this DID's keys.
                {
                    let mut state = self.state();
                    state.unsettled = true;
                    state.incomplete = true;
                }
                error!(
                    did = %ctx.identity.did,
                    security_alert = true,
                    reason = %reason,
                    "the VTA's sealed release is incomplete or cannot be taken over: every held \
                     key is kept, and the VTA is asked again"
                );
                match installed {
                    Some(notes) => PullOutcome::Installed { notes },
                    None => PullOutcome::Failed { reason },
                }
            }
        }
    }

    /// Note `release` on the key change being followed, if any.
    async fn note_release(
        &self,
        ctx: &PullContext<'_>,
        release: &ContextSecretsRelease,
    ) -> Result<(), String> {
        let keys = released_entries(release)?
            .into_iter()
            .map(|entry| {
                let state = match entry.state {
                    ReleasedKeyState::Active => KeyState::Active,
                    ReleasedKeyState::Staged => KeyState::Staged,
                    ReleasedKeyState::Retiring { .. } => KeyState::Retiring,
                    _ => KeyState::Other,
                };
                (entry.key.kid.clone(), (entry.public, state))
            })
            .collect();
        let loaded = LoadedRelease {
            digest: release.bundle_digest().to_string(),
            version: release.bundle_version(),
            keys,
        };
        key_change::note_release(ctx.store, &ctx.identity.did, &loaded).await
    }

    /// Whether this context has been seen to return a bundle for the
    /// service's own DID.
    async fn seen_holding(&self, ctx: &PullContext<'_>) -> Result<bool, String> {
        let ks = ctx.store.keyspace(KS_IDENTITY).map_err(|e| e.to_string())?;
        let seen = ks
            .get::<String>(format!("{SEEN_PREFIX}{}", self.context_id).into_bytes())
            .await
            .map_err(|e| e.to_string())?;
        Ok(seen.as_deref() == Some(ctx.identity.did.as_str()))
    }

    /// A believed `failedPrecondition`: the context has no DID whose keys may
    /// be used. From a context seen to hold this DID it is a withdrawal. From
    /// one never seen to (or whose record cannot be read), it is about this
    /// service only if the VTA also says that the context's DID is this
    /// service's. A context with no DID or another one is a wrong `[vta]
    /// context_id`, no word on this DID's keys: a failed attempt.
    ///
    /// The DID may have been recorded on the context after the refusal and
    /// before that answer, and the refusal is then out of date. So the keys
    /// are asked for once more, and only a refusal of that request (`again`)
    /// halts the service; any other answer to it is taken as it is.
    async fn precondition_failed(
        &self,
        ctx: &PullContext<'_>,
        request: &FetchRequest,
        now: u64,
        again: bool,
    ) -> PullOutcome {
        let unreadable = match self.seen_holding(ctx).await {
            Ok(true) => return self.begin_withdrawal(ctx, now).await,
            Ok(false) => None,
            Err(e) => Some(e),
        };
        if again {
            return self.halt(ctx, unreadable, now).await;
        }
        self.state().unsettled = true;
        if let Some(e) = &unreadable {
            error!(
                did = %ctx.identity.did,
                security_alert = true,
                "the VTA answered {WITHDRAWN_CODE} for context `{}`, and the record of whether \
                 this context ever released this service's keys cannot be read ({e}); asking the \
                 VTA which DID the context has",
                self.context_id
            );
        }
        let has = match tokio::time::timeout(request.timeout, self.fetcher.context_did(request))
            .await
            .unwrap_or_else(|_| Err("the VTA did not answer in time".into()))
        {
            Ok(Some(did)) if crate::scid::same_log(&did, &ctx.identity.did) => {
                return Box::pin(self.ask(ctx, now, true)).await;
            }
            Ok(Some(did)) => format!("has another DID, {did}"),
            Ok(None) => "has no DID recorded".into(),
            Err(why) => {
                error!(
                    did = %ctx.identity.did,
                    security_alert = true,
                    reason = %why,
                    "the VTA answered {WITHDRAWN_CODE} for context `{}`, and which DID the \
                     context has could not be read: this service's keys may be withdrawn, and it \
                     goes on with them and keeps asking until the VTA says. Check with `pnm \
                     contexts get {}`",
                    self.context_id, self.context_id
                );
                return PullOutcome::Failed {
                    reason: format!(
                        "the VTA answered {WITHDRAWN_CODE} for context `{}`, and which DID the \
                         context has could not be read: {why}",
                        self.context_id
                    ),
                };
            }
        };
        self.state().unsettled = false;
        PullOutcome::Failed {
            reason: format!(
                "the VTA context `{}` {has}, so it has no keys for this service ({}), which goes \
                 on with the keys it holds. Correct [vta] context_id, or record this DID on the \
                 context (`pnm contexts update-did`)",
                self.context_id, ctx.identity.did
            ),
        }
    }

    /// A believed `failedPrecondition` for this service's DID from a context
    /// never seen to release its keys (or whose record cannot be read): stop
    /// operating as in a withdrawal — every live key out of memory, signing suspended, the
    /// listener stopped — and record it, so a restart stays stopped; but
    /// destroy nothing, since the keys may have been imported offline. The
    /// operator clears it with `identity-clear-withdrawal`.
    async fn halt(
        &self,
        ctx: &PullContext<'_>,
        unreadable: Option<String>,
        now: u64,
    ) -> PullOutcome {
        let identity = ctx.identity;
        let reason = format!(
            "the VTA answered {WITHDRAWN_CODE} for context `{}`, whose keys this service has \
             never been seen to receive{}: its DID is deactivated, or its keys were withdrawn. \
             The service has stopped operating as its DID and stays stopped across restarts. \
             The keys it held are refused for good, never used again, but not destroyed. \
             Import a fresh key set the DID's document lists (or, if `[vta] context_id` is \
             wrong, correct it as well), then run `identity-clear-withdrawal`",
            self.context_id,
            unreadable
                .map(|e| format!(" (the record cannot be read: {e})"))
                .unwrap_or_default()
        );
        error!(did = %identity.did, security_alert = true, "{reason}");
        self.stop(identity, false, reason).await;
        self.persist_withdrawal(ctx, now).await
    }

    /// The keys are withdrawn: in memory at once (every live key dropped,
    /// signing suspended for good), then written down
    /// ([`Self::persist_withdrawal`]).
    async fn begin_withdrawal(&self, ctx: &PullContext<'_>, now: u64) -> PullOutcome {
        let identity = ctx.identity;
        error!(
            did = %identity.did,
            security_alert = true,
            "the VTA says, by a refusal whose proof verifies against its DID, that this \
             service's keys are withdrawn ({WITHDRAWN_CODE}): destroying them, suspending \
             signing and stopping the messaging listener"
        );
        // At once, in memory only, so nothing here can stall: signing is
        // suspended and the listener flagged to stop before waiting for the
        // rotation lock (a reload may hold it, waiting on the network). Then,
        // under the lock so no reload puts a key back, what is live is taken
        // for the tombstone and every key leaves memory — decryption included.
        self.stop(identity, true, withdrawn_reason()).await;
        // Then written down — the tombstone, the record, the purge — so that
        // a restart stays withdrawn and refuses every key. Bounded: a write
        // that stalls counts as one that failed, and is retried every tick.
        self.persist_withdrawal(ctx, now).await
    }

    /// Stop operating, in memory only, so nothing here can stall: signing
    /// suspended and the listener flagged to stop, every live key out of the
    /// resolver, all before waiting for the rotation lock (a reload may hold
    /// it, waiting on the network); then, under the lock so no reload puts a
    /// key back, what is live is taken for the tombstone and dropped from the
    /// live set, with every retired generation.
    async fn stop(&self, identity: &ServiceIdentity, destroy: bool, reason: String) {
        identity.withdraw(reason.clone()).await;
        super::identity::unresolve_live(identity).await;
        let _rotation = identity.rotation_guard().await;
        let tombstone = super::identity::live_public_keys(identity);
        self.state().pending_withdrawal = Some(PendingWithdrawal {
            tombstone,
            destroy,
            reason,
        });
        super::identity::drop_all_live(identity).await;
    }

    /// Write a withdrawal down: the tombstone first (every key held, in the
    /// store or in memory, remembered as revoked), then the record that the
    /// service is withdrawn, then the keys purged from the secret store.
    /// Anything failing, or the whole not done within `timeout_secs`, leaves
    /// the withdrawal pending, retried next tick; a restart in between still
    /// refuses every tombstoned key.
    async fn persist_withdrawal(&self, ctx: &PullContext<'_>, now: u64) -> PullOutcome {
        let Some(pending) = self.state().pending_withdrawal.clone() else {
            return PullOutcome::Idle;
        };
        let halt = !pending.destroy;
        let identity = ctx.identity;
        let timeout = Duration::from_secs(self.config.timeout_secs.max(1));
        let written = async {
            let _rotation = identity.rotation_guard().await;
            // A halt never writes the secret store, and what it must write
            // down does not wait on reading it.
            let held = if pending.destroy {
                ctx.secret_store
                    .get()
                    .await
                    .map_err(|e| format!("the held secrets cannot be read: {e}"))?
            } else {
                None
            };
            let identity_ks = ctx
                .store
                .keyspace(KS_IDENTITY)
                .map_err(|e| format!("the identity keyspace: {e}"))?;
            let mut withdrawn = pending.tombstone;
            if let Some(held) = &held {
                withdrawn.union(&revocation::held_keys(held));
            }
            // A suspended key is held but not live, so a halt, which refuses
            // every key held, finds it by its row. The secret store is read
            // only when there is one, and after the live keys are remembered.
            let suspended = if pending.destroy {
                Vec::new()
            } else {
                let known = revocation::remembered(&identity_ks)
                    .await
                    .map_err(|e| format!("the suspended keys cannot be read: {e}"))?;
                known
                    .suspended()
                    .iter()
                    .chain(known.uncleared())
                    .filter(|k| known.is_suspended_only(k))
                    .cloned()
                    .collect::<Vec<String>>()
            };
            // Nor does an operator take back what they confirmed before it.
            let confirmed = revocation::confirmed(&identity_ks)
                .await
                .map_err(|e| format!("the confirmed keys cannot be read: {e}"))?;
            withdrawn.add(confirmed.iter().map(|(public, _)| public));
            // A withdrawal remembers them revoked (and the purge follows); a
            // halt remembers them refused: rows never deleted; the keys stay
            // until the operator's clear destroys them.
            if pending.destroy {
                revocation::remember(&identity_ks, &withdrawn).await
            } else {
                revocation::remember_halted(&identity_ks, &withdrawn).await
            }
            .map_err(|e| format!("the withdrawn keys could not be remembered: {e}"))?;
            identity_ks
                .insert(
                    WITHDRAWN_KEY.as_bytes().to_vec(),
                    &WithdrawnRecord {
                        did: identity.did.clone(),
                        at: now,
                        reason: pending.reason.clone(),
                        halt,
                    },
                )
                .await
                .map_err(|e| format!("the withdrawal could not be recorded: {e}"))?;
            // Durable before the keys are purged, as the offline clear makes
            // its change durable: a crash after the purge must not leave a
            // store that has neither the keys nor the record that they went.
            ctx.store
                .persist()
                .await
                .map_err(|e| format!("the tombstone and record could not be made durable: {e}"))?;
            if !suspended.is_empty()
                && let Some(held) = ctx
                    .secret_store
                    .get()
                    .await
                    .map_err(|e| format!("the held secrets cannot be read: {e}"))?
            {
                let mut refused = revocation::held_keys(&held).keys().to_vec();
                refused.retain(|k| suspended.contains(k));
                revocation::remember_halted(&identity_ks, &RevokedSet::from_keys(&refused))
                    .await
                    .map_err(|e| format!("the suspended keys could not be refused: {e}"))?;
                ctx.store
                    .persist()
                    .await
                    .map_err(|e| format!("the halt could not be made durable: {e}"))?;
            }
            if let Some(mut held) = held {
                let report = revocation::purge(&mut held, &withdrawn);
                revocation::alert(&report);
                ctx.secret_store
                    .set(&held)
                    .await
                    .map_err(|e| format!("the secret store could not be written: {e}"))?;
            }
            Ok::<(), String>(())
        };
        let written = tokio::time::timeout(timeout, written)
            .await
            .unwrap_or_else(|_| {
                Err(format!(
                    "writing the withdrawal down did not finish within {}s",
                    timeout.as_secs()
                ))
            });
        match written {
            Ok(()) => {
                self.state().pending_withdrawal = None;
                if halt {
                    PullOutcome::Halted {
                        reason: pending.reason,
                    }
                } else {
                    PullOutcome::Withdrawn
                }
            }
            Err(reason) => {
                error!(
                    did = %identity.did,
                    security_alert = true,
                    reason = %reason,
                    "the stop is in force in memory but not yet written down; retrying every \
                     tick"
                );
                PullOutcome::Failed { reason }
            }
        }
    }
}

/// Every key out of the resolver at once, then out of the live set under the
/// rotation lock: what a pending stop's retry does before writing again.
async fn drop_every_key(identity: &ServiceIdentity) {
    super::identity::unresolve_live(identity).await;
    let _rotation = identity.rotation_guard().await;
    super::identity::drop_all_live(identity).await;
}

/// Held while a tick runs ([`KeyPull::try_begin`]).
pub struct InFlight<'a>(&'a AtomicBool);

impl Drop for InFlight<'_> {
    fn drop(&mut self) {
        self.0.store(false, Ordering::SeqCst);
    }
}

fn withdrawn_reason() -> String {
    format!(
        "the VTA withdrew this service's keys ({WITHDRAWN_CODE}); they are destroyed. Import a \
         new identity and restart"
    )
}

/// At boot: if the store records that `identity`'s keys were withdrawn, stop
/// operating as the DID again — every live key dropped, signing suspended,
/// no listener. Returns whether it did. A record that cannot be read is
/// treated as a withdrawal (fail closed).
pub async fn restore_withdrawal(identity: &ServiceIdentity, store: &Store) -> bool {
    let record = match store.keyspace(KS_IDENTITY) {
        Ok(ks) => ks
            .get::<WithdrawnRecord>(WITHDRAWN_KEY.as_bytes().to_vec())
            .await
            .map_err(|e| e.to_string()),
        Err(e) => Err(e.to_string()),
    };
    let reason = match record {
        Ok(Some(record)) if record.did == identity.did => record.reason,
        Ok(_) => return false,
        Err(e) => format!(
            "whether this service's keys were withdrawn cannot be read ({e}); not operating \
             until it can"
        ),
    };
    error!(
        did = %identity.did,
        security_alert = true,
        reason = %reason,
        "this service's keys were withdrawn by its VTA: not operating as the DID"
    );
    super::identity::drop_all_live(identity).await;
    identity.withdraw(reason).await;
    true
}

/// The key pull's own rows, for a backup to carry: the record that the
/// service's keys were withdrawn (or that it halted), which DID each
/// context was seen to hold, which contexts were asked with 2.0 and the
/// highest `bundleVersion` installed, so a restored service stays stopped, a
/// later withdrawal is still told apart from a halt, 1.x is never asked
/// again and an older bundle is still refused. The keys refused are carried
/// by [`revocation::rows`].
pub async fn state_rows(identity_ks: &KeyspaceHandle) -> Result<Vec<RawKvPair>, AppError> {
    let mut rows = identity_ks
        .prefix_iter_raw(SEEN_PREFIX.as_bytes().to_vec())
        .await?;
    for prefix in [
        SEALED_PREFIX,
        BUNDLE_VERSION_PREFIX,
        STAGED_PREFIX,
        BEHIND_PREFIX,
    ] {
        rows.extend(
            identity_ks
                .prefix_iter_raw(prefix.as_bytes().to_vec())
                .await?,
        );
    }
    if let Some(record) = identity_ks
        .get_raw(WITHDRAWN_KEY.as_bytes().to_vec())
        .await?
    {
        rows.push((WITHDRAWN_KEY.as_bytes().to_vec(), record));
    }
    Ok(rows)
}

/// Whether `key` is one of the key pull's own rows: what a restore routes
/// through [`restore_state_rows`] instead of writing it as it is.
pub fn is_state_row(key: &[u8]) -> bool {
    key.starts_with(b"key-pull:")
}

/// Check the rows [`state_rows`] carried before anything is written: a
/// withdrawal record that does not parse is refused, so a restore never
/// writes a record nothing can read.
pub fn check_state_rows(pairs: &[RawKvPair]) -> Result<(), AppError> {
    for (key, value) in pairs {
        if key.as_slice() == WITHDRAWN_KEY.as_bytes()
            && serde_json::from_slice::<WithdrawnRecord>(value).is_err()
        {
            return Err(AppError::Config(format!(
                "the backup's `{WITHDRAWN_KEY}` record does not parse; refusing the restore \
                 (nothing was written)"
            )));
        }
    }
    Ok(())
}

/// Restore the rows [`state_rows`] carried, only ever adding to what the
/// store holds, so a restore can stop a service but never start one
/// (`identity-clear-withdrawal` is the way back). A backup is trusted
/// operator input; even a stale or crafted one can only stop a service.
///
/// - A seen row is written where the store has none for that context: the
///   store's own is newer, and a seen row only ever makes a later withdrawal
///   stricter.
/// - The withdrawal record is written where the store has none, or where
///   the store records a halt of the same DID and the backup a withdrawal
///   (the stricter). A stored record is never replaced by a record of
///   another DID: which DID the service will operate as is not known here
///   (an environment override may set it), and replacing it could restart
///   the DID it stops. An unreadable stored record stays too.
/// - A sealed row (this context was asked with 2.0) is written where the
///   store has none: it only ever keeps 1.x from being asked.
/// - A staged row (which held keys are staged) is written where the store has
///   none and it parses.
/// - So is the row of the listed keys that are not to be used
///   (`key_order`).
/// - A `bundleVersion` is written where the store has none or a lower one:
///   only ever raised, so a restore never lets an older bundle in.
/// - A record that does not parse is refused ([`check_state_rows`]).
///
/// Anything else is ignored. A backup's record dropped because the store's
/// names another DID is logged as a security alert and counted.
pub async fn restore_state_rows(
    identity_ks: &KeyspaceHandle,
    pairs: &[RawKvPair],
) -> Result<StateRestore, AppError> {
    check_state_rows(pairs)?;
    let mut outcome = StateRestore::default();
    for (key, value) in pairs {
        let Ok(name) = std::str::from_utf8(key) else {
            continue;
        };
        let write = if name.starts_with(SEEN_PREFIX) || name.starts_with(SEALED_PREFIX) {
            identity_ks.get_raw(key.clone()).await?.is_none()
        } else if name.starts_with(STAGED_PREFIX) {
            serde_json::from_slice::<Vec<String>>(value).is_ok()
                && identity_ks.get_raw(key.clone()).await?.is_none()
        } else if name.starts_with(BEHIND_PREFIX) {
            serde_json::from_slice::<Vec<MethodRef>>(value).is_ok()
                && identity_ks.get_raw(key.clone()).await?.is_none()
        } else if name.starts_with(BUNDLE_VERSION_PREFIX) {
            // Only ever raised: a restore never lets an older bundle in.
            let held = identity_ks.get::<u64>(key.clone()).await;
            match (held, serde_json::from_slice::<u64>(value)) {
                (Ok(None), Ok(_)) => true,
                (Ok(Some(held)), Ok(carried)) => carried > held,
                _ => false,
            }
        } else if name == WITHDRAWN_KEY {
            let carried: WithdrawnRecord = serde_json::from_slice(value)?;
            match identity_ks.get_raw(key.clone()).await? {
                None => true,
                Some(held) => match serde_json::from_slice::<WithdrawnRecord>(&held) {
                    // Unreadable: kept, which restore_withdrawal reads as stopped.
                    Err(_) => false,
                    Ok(held) if held.did == carried.did => held.halt && !carried.halt,
                    Ok(held) => {
                        error!(
                            security_alert = true,
                            stored_did = %held.did,
                            backup_did = %carried.did,
                            backup_halt = carried.halt,
                            "the backup's record that the service stopped names another DID than \
                             the store's; the store's is kept and the backup's is dropped. The \
                             backup's DID's refused keys are still restored, but not that it \
                             stopped"
                        );
                        outcome.dropped_other_did += 1;
                        false
                    }
                },
            }
        } else {
            false
        };
        if write {
            identity_ks.insert_raw(key.clone(), value.clone()).await?;
            outcome.written += 1;
        }
    }
    Ok(outcome)
}

/// What [`restore_state_rows`] did.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct StateRestore {
    /// Rows written.
    pub written: usize,
    /// Backup records dropped because the store's names another DID.
    pub dropped_other_did: usize,
}

/// Whether the store records that `did`'s keys were withdrawn.
pub async fn withdrawal_recorded(store: &Store, did: &str) -> Result<bool, String> {
    let ks = store.keyspace(KS_IDENTITY).map_err(|e| e.to_string())?;
    let record = ks
        .get::<WithdrawnRecord>(WITHDRAWN_KEY.as_bytes().to_vec())
        .await
        .map_err(|e| format!("the withdrawal record cannot be read: {e}"))?;
    Ok(record.is_some_and(|r| r.did == did))
}

/// Clear the record that `did`'s keys were withdrawn (or that the service
/// halted), so the service operates as the DID again: the operator's way back
/// once the VTA has rotated the DID to a fresh key set and that set has been
/// imported. Never done by the runtime pull. Answers which the record was.
///
/// Clearing is also when the keys a halt refused are destroyed: the halt kept
/// them, quarantined, until the operator recovered, and recovery is this one
/// act. Every halted key the secret store still holds (a retired entry's
/// included) is purged and zeroized. They are first remembered revoked (the
/// halt rows stay too, so every door refuses them for good) and that is made
/// durable; then the secret store is written; only then is the record
/// removed and made durable. A failure at any step returns an error with the
/// record in place, so the service stays halted.
///
/// Refused for a deactivated DID (or a hosted log that does not validate),
/// and unless the secret store now holds a key set that passes the
/// revocation gate — no key of the current set (signing, key agreement,
/// operating keys) is one the service remembers revoked or halted, or one
/// `document` or the hosted log states revoked, and no retired key is revoked
/// (retired halted keys are destroyed, not refused on) — and, once the halted
/// keys are gone, every held key (operating and retired ones included) is one
/// `document`, the DID's current document, lists, and its signing and
/// key-agreement keys are the ones the document gives (with a
/// `publicKeyMultibase` to check the signing key against). A record that
/// cannot be read is cleared under the same conditions.
pub async fn clear_withdrawal(
    store: &Store,
    secret_store: &dyn SecretStore,
    did: &str,
    document: &Value,
) -> Result<WithdrawalKind, String> {
    let ks = store.keyspace(KS_IDENTITY).map_err(|e| e.to_string())?;
    let record = ks
        .get_raw(WITHDRAWN_KEY.as_bytes().to_vec())
        .await
        .map_err(|e| format!("the identity keyspace cannot be read: {e}"))?;
    if record.is_none() {
        return Err(format!(
            "{did} is not recorded as withdrawn: nothing to clear"
        ));
    }
    // A record that cannot be read is taken as a withdrawal, the stricter.
    let kind = match ks
        .get::<WithdrawnRecord>(WITHDRAWN_KEY.as_bytes().to_vec())
        .await
    {
        Ok(Some(record)) if record.halt => WithdrawalKind::Halted,
        _ => WithdrawalKind::Withdrawn,
    };
    match super::identity::own_log_deactivated(store, did).await {
        Ok(false) => {}
        Ok(true) => {
            return Err(format!(
                "{did} is deactivated: its keys are never usable again, and nothing is \
                 cleared. A recovered service needs a new DID"
            ));
        }
        Err(e) => {
            return Err(format!(
                "this store hosts {did}'s log but it cannot be read or validated ({e}), so it is \
                 not known not to be deactivated; nothing is cleared"
            ));
        }
    }
    let held = secret_store
        .get()
        .await
        .map_err(|e| format!("the secret store cannot be read: {e}"))?
        .ok_or("the secret store holds no keys: import the DID's new key set first")?;
    let revoked = RevokedSet::load_for(store, Some(did), Some(document))
        .await
        .map_err(|e| format!("the revoked keys cannot be read ({e}); nothing is cleared"))?;
    // Every key a halt refused, whether or not also remembered revoked since
    // (an earlier clear that stopped part-way remembers them so).
    let halted = RevokedSet::from_keys(revoked.halted());
    // The current set never includes a refused key, halted or revoked.
    let current_set = {
        let mut current = held.clone();
        current.retired.clear();
        revocation::held_keys(&current)
    };
    let tombstoned: Vec<String> = revocation::held_keys(&held)
        .keys()
        .iter()
        .filter(|k| revoked.contains(k) && (current_set.keys().contains(k) || !halted.contains(k)))
        .cloned()
        .collect();
    if !tombstoned.is_empty() {
        return Err(format!(
            "the secret store still holds revoked keys ({}) — the keys held when the service \
             stopped, withdrawn or halted, are never usable again. Import the DID's new key set \
             (`import-secrets --vta-bundle` or `import-sealed`) first{}",
            tombstoned.join(", "),
            if tombstoned.iter().any(|k| revoked.is_suspended_only(k)) {
                ". One is only suspended: `identity-lift-suspension` lists it, and says how it \
                 is used again"
            } else {
                ""
            }
        ));
    }
    // What is left refused is halted keys in retired entries: destroyed by
    // this clear, so the checks below read the store as it will be.
    let halted_held: Vec<String> = revocation::held_keys(&held)
        .keys()
        .iter()
        .filter(|k| halted.contains(k))
        .cloned()
        .collect();
    let mut held = held;
    if !halted_held.is_empty() {
        revocation::purge(&mut held, &RevokedSet::from_keys(&halted_held));
    }
    let unlisted = keys_not_in_document(&held, document);
    if !unlisted.is_empty() {
        return Err(format!(
            "the secret store holds keys the DID's current document does not list ({}). A key \
             the document no longer lists must not come back to decrypt: drop it \
             (`identity-retire-now` for a retired generation) or publish the rotated document \
             and import its key set first",
            unlisted.join(", ")
        ));
    }
    let doc = super::identity::kids_from_document(did, document)
        .ok_or("the DID's current document names no signing and key-agreement keys")?;
    if doc.signing_public_multibase.is_none() {
        return Err(format!(
            "the current document's signing key {} carries no publicKeyMultibase, so the held \
             signing key cannot be checked against it",
            doc.signing_kid
        ));
    }
    if super::key_import::staged_raise_pair(did, Some(document), Some(&held)).is_none() {
        return Err(
            "the held signing and key-agreement keys are not the ones the DID's current \
             document lists. Publish the rotated document and import its key set first"
                .into(),
        );
    }
    if !halted_held.is_empty() {
        // Remembered revoked and made durable before they are destroyed, as a
        // withdrawal is. A failure from here on clears nothing; the keys may
        // already be remembered revoked, which a rerun or the next start's
        // purge completes.
        let pending = |what: String| {
            format!(
                "{what}. The halted keys may now be remembered revoked: a rerun of \
                 `identity-clear-withdrawal`, or the next start's purge, destroys them. Nothing \
                 is cleared, and the service stays halted"
            )
        };
        revocation::remember(&ks, &RevokedSet::from_keys(&halted_held))
            .await
            .map_err(|e| {
                pending(format!(
                    "the halted keys could not be remembered revoked ({e})"
                ))
            })?;
        store.persist().await.map_err(|e| {
            pending(format!(
                "the halted keys' revocation could not be made durable ({e})"
            ))
        })?;
        secret_store.set(&held).await.map_err(|e| {
            pending(format!(
                "the halted keys could not be purged from the secret store ({e})"
            ))
        })?;
        error!(
            did = %did,
            security_alert = true,
            keys = %halted_held.join(", "),
            reason = "halt cleared by operator",
            "destroyed the keys a halt refused: purged from the secret store and zeroized"
        );
    }
    ks.remove(WITHDRAWN_KEY.as_bytes().to_vec())
        .await
        .map_err(|e| format!("the withdrawal record could not be removed: {e}"))?;
    store.persist().await.map_err(|e| {
        format!(
            "the record was removed, and any halted keys destroyed, but the removal could not be \
             made durable ({e}): if the store loses it, the record comes back and the service \
             starts stopped again; `identity-clear-withdrawal` then clears it, the keys being \
             gone already"
        )
    })?;
    warn!(
        did = %did,
        security_alert = true,
        kind = ?kind,
        "the record that this service stopped operating as its DID was cleared by the \
         operator; it will operate as the DID again on the new key set"
    );
    Ok(kind)
}

/// Every verification method `document` lists that is not shown to be a
/// classical key (Ed25519, X25519, P-256) by its `publicKeyMultibase`, by id
/// — failing closed. Named too: a method with no `publicKeyMultibase` (a
/// `publicKeyJwk` one, say) or one that does not decode; one carrying any
/// other key field beside it; a string reference
/// in a relationship that `verificationMethod` does not define (relative
/// `#fragment`s resolved against the document's `id`); an entry that is
/// neither a method nor a reference; and a `verificationMethod` or
/// relationship value that is not an array.
fn non_classical_methods(document: &Value) -> Vec<String> {
    const RELATIONSHIPS: [&str; 5] = [
        "authentication",
        "assertionMethod",
        "keyAgreement",
        "capabilityInvocation",
        "capabilityDelegation",
    ];
    let doc_id = document.get("id").and_then(Value::as_str).unwrap_or("");
    let absolute = |id: &str| {
        if id.starts_with('#') {
            format!("{doc_id}{id}")
        } else {
            id.to_string()
        }
    };
    // Decided on every key field present: a method that carries any key
    // material besides `publicKeyMultibase` (a `publicKeyJwk` beside it, a
    // `publicKeyBase58`, …) is not shown to be classical.
    let classical = |vm: &Value| {
        let other_key_field = vm.as_object().is_some_and(|m| {
            m.keys().any(|k| {
                (k.starts_with("publicKey") && k != "publicKeyMultibase")
                    || k == "blockchainAccountId"
                    || k == "ethereumAddress"
            })
        });
        !other_key_field
            && vm
                .get("publicKeyMultibase")
                .and_then(Value::as_str)
                .and_then(KeyType::from_public_multibase)
                .is_some_and(|t| matches!(t, KeyType::Ed25519 | KeyType::X25519 | KeyType::P256))
    };
    let named = |vm: &Value| {
        vm.get("id")
            .and_then(Value::as_str)
            .map(absolute)
            .unwrap_or_else(|| "(a method with no id)".to_string())
    };
    let mut out: Vec<String> = Vec::new();
    let mut defined: Vec<String> = Vec::new();
    match document.get("verificationMethod") {
        None => {}
        Some(Value::Array(methods)) => {
            for vm in methods {
                if !vm.is_object() {
                    out.push("(a verificationMethod entry that is not a method)".into());
                    continue;
                }
                if let Some(id) = vm.get("id").and_then(Value::as_str) {
                    defined.push(absolute(id));
                }
                if !classical(vm) {
                    out.push(named(vm));
                }
            }
        }
        Some(_) => out.push("(verificationMethod is not an array)".into()),
    }
    for relationship in RELATIONSHIPS {
        match document.get(relationship) {
            None => {}
            Some(Value::Array(entries)) => {
                for entry in entries {
                    match entry {
                        Value::Object(_) => {
                            if !classical(entry) {
                                out.push(named(entry));
                            }
                        }
                        Value::String(reference) => {
                            let reference = absolute(reference);
                            if !defined.contains(&reference) {
                                out.push(format!("{reference} (in {relationship}, not defined)"));
                            }
                        }
                        _ => out.push(format!(
                            "(an entry of {relationship} that is neither a method nor a reference)"
                        )),
                    }
                }
            }
            Some(_) => out.push(format!("({relationship} is not an array)")),
        }
    }
    out.sort();
    out.dedup();
    out
}

/// Every held key `document` does not list as a verification method (by its
/// public key), named: the current pair, the operating keys, and every
/// retired generation's keys. A key that cannot be read is named too.
fn keys_not_in_document(
    held: &super::secret_store::ServerSecrets,
    document: &Value,
) -> Vec<String> {
    use affinidi_tdk::secrets_resolver::secrets::Secret;
    let listed: Vec<&str> = document
        .get("verificationMethod")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .chain(
            [
                "authentication",
                "assertionMethod",
                "keyAgreement",
                "capabilityInvocation",
                "capabilityDelegation",
            ]
            .iter()
            .filter_map(|r| document.get(*r).and_then(Value::as_array))
            .flatten()
            .filter(|v| v.is_object()),
        )
        .filter_map(|vm| vm.get("publicKeyMultibase").and_then(Value::as_str))
        .collect();
    let is_listed = |public: &str| listed.iter().any(|l| revocation::same_multikey(l, public));
    let public_of = |private: &str| {
        Secret::from_multibase(private, None)
            .and_then(|s| s.get_public_keymultibase())
            .ok()
    };
    let mut held_keys: Vec<(String, Option<String>)> = Vec::new();
    for (label, private) in [
        ("the signing key".to_string(), held.signing_key.as_str()),
        (
            "the key-agreement key".to_string(),
            held.key_agreement_key.as_str(),
        ),
    ] {
        if !private.is_empty() {
            held_keys.push((label, public_of(private)));
        }
    }
    for retired in &held.retired {
        for (kid, private) in [
            (&retired.signing_kid, retired.signing_key.as_str()),
            (&retired.ka_kid, retired.key_agreement_key.as_str()),
        ] {
            if !private.is_empty() {
                held_keys.push((format!("{kid} (retired)"), public_of(private)));
            }
        }
    }
    for (key, retired) in held.operating_keys.iter().map(|k| (k, false)).chain(
        held.retired
            .iter()
            .flat_map(|r| r.operating_keys.iter().map(|k| (k, true))),
    ) {
        let public = key
            .to_secret()
            .ok()
            .and_then(|s| s.get_public_keymultibase().ok());
        let label = if retired {
            format!("{} (retired)", key.kid)
        } else {
            key.kid.clone()
        };
        held_keys.push((label, public));
    }
    let unreadable = held.operating_keys.unreadable_count()
        + held
            .retired
            .iter()
            .map(|r| r.operating_keys.unreadable_count())
            .sum::<usize>();
    if unreadable > 0 {
        held_keys.push((format!("{unreadable} unreadable operating key(s)"), None));
    }
    held_keys
        .into_iter()
        .filter(|(_, public)| !public.as_deref().is_some_and(is_listed))
        .map(|(label, _)| label)
        .collect()
}

/// At boot: restore a recorded withdrawal ([`restore_withdrawal`]), then
/// attach the runtime key pull `identity` (`[identity]`, `[vta]`) is
/// configured for, talking to the VTA: not in self-managed mode (there is
/// no VTA), nor without `[vta] context_id`, nor when turned off.
pub async fn attach(
    identity: &ServiceIdentity,
    identity_config: &super::config::IdentityConfig,
    vta: &VtaConfig,
    store: &Store,
) {
    restore_withdrawal(identity, store).await;
    if identity_config.mode != super::config::IdentityMode::Vta {
        return;
    }
    if let Some(pull) = KeyPull::for_vta(&identity_config.key_pull, vta) {
        identity.attach_key_pull(pull);
    }
}

/// The keys wanted after a reload, if any: the set of kids found missing,
/// and the reload's own words for the logs.
fn wanted(
    identity: &ServiceIdentity,
    outcome: Option<&ReloadOutcome>,
) -> Option<(BTreeSet<String>, String)> {
    if identity.withdrawn() {
        return None;
    }
    let mut kids = BTreeSet::new();
    let mut why: Vec<String> = Vec::new();
    let mut note = |text: String, otherwise: &str| {
        let found = kids_named(&identity.did, &text);
        if found.is_empty() {
            kids.insert(otherwise.to_string());
        } else {
            kids.extend(found);
        }
        why.push(text);
    };
    if let Some(ReloadOutcome::Refused { reason }) = outcome {
        note(reason.clone(), "(a key of the document a reload refused)");
    }
    for gap in identity.coverage_gaps() {
        note(gap, "(an advertised key)");
    }
    if identity.key_agreement_missing() {
        note(
            "the current key-agreement key is not held".into(),
            "(the current key-agreement key)",
        );
    }
    if let Some(reason) = identity.signing_suspension()
        && !identity.suspended_for_revocation()
    {
        note(reason, "(the signing key)");
    }
    (!kids.is_empty()).then(|| (kids, why.join("; ")))
}

/// Every key id of `did` (`<did>#<fragment>`) named in `text`.
fn kids_named(did: &str, text: &str) -> BTreeSet<String> {
    let prefix = format!("{did}#");
    let mut kids = BTreeSet::new();
    let mut rest = text;
    while let Some(at) = rest.find(&prefix) {
        let tail = &rest[at..];
        let end = tail[prefix.len()..]
            .find(|c: char| !(c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.')))
            .map_or(tail.len(), |n| n + prefix.len());
        if end > prefix.len() {
            kids.insert(tail[..end].trim_end_matches('.').to_string());
        }
        rest = &tail[end.max(prefix.len())..];
    }
    kids
}

/// The VTA credential the secret store holds, if any: base64url of a JSON
/// `CredentialBundle` (online setup's form), or the JSON itself.
pub(super) async fn read_credential(
    secret_store: &dyn SecretStore,
) -> Result<Option<CredentialBundle>, String> {
    let Some(encoded) = secret_store
        .get()
        .await
        .map_err(|e| format!("the secret store cannot be read: {e}"))?
        .and_then(|held| held.vta_credential.clone())
    else {
        return Ok(None);
    };
    let encoded = Zeroizing::new(encoded);
    let json = match BASE64.decode(encoded.trim().as_bytes()) {
        Ok(bytes) => Zeroizing::new(bytes),
        Err(_) => Zeroizing::new(encoded.as_bytes().to_vec()),
    };
    serde_json::from_slice(&json)
        .map(Some)
        .map_err(|_| "the held VTA credential cannot be read".to_string())
}

/// Install a fetched bundle through the one install path, or refuse it.
async fn install_fetched(ctx: &PullContext<'_>, fetched: &FetchedBundle) -> PullOutcome {
    let non_classical = non_classical_keys(fetched);
    if !non_classical.is_empty() {
        error!(
            security_alert = true,
            keys = ?non_classical,
            "the VTA's bundle holds post-quantum (or unrecognised) private keys, which \
             vta/contexts/secrets/1.0 carries in the clear: nothing from it is installed, and \
             the service keeps running on the keys it holds. Import it offline with \
             `import-sealed`, or upgrade the VTA to serve vta/contexts/secrets/2.0"
        );
        return PullOutcome::Refused {
            reason: format!(
                "post-quantum keys in a 1.0 bundle ({}); import it offline with `import-sealed`, \
                 or upgrade the VTA to serve vta/contexts/secrets/2.0",
                non_classical.join(", ")
            ),
        };
    }
    if fetched.did != ctx.identity.did {
        return PullOutcome::Refused {
            reason: format!(
                "the bundle is for {}, and this service is {}",
                fetched.did, ctx.identity.did
            ),
        };
    }
    let bundle = InstallBundle::from(fetched);
    match install(ctx, &bundle.0).await {
        Ok(Some(notes)) => PullOutcome::Installed { notes },
        Ok(None) => PullOutcome::NothingNew,
        Err(reason) => PullOutcome::Failed { reason },
    }
}

/// The install under the rotation lock: the document (local log first, as a
/// reload reads it) must be at least as new as the identity's version mark;
/// then [`super::key_import::install_bundle`]. `None` when every key of the
/// bundle is held already.
async fn install(
    ctx: &PullContext<'_>,
    bundle: &DidSecretsBundle,
) -> Result<Option<Vec<String>>, String> {
    let identity = ctx.identity;
    let _rotation = identity.rotation_guard().await;
    let (document, version) =
        super::identity::own_document_versioned(ctx.store, &identity.did, &identity.did_resolver)
            .await
            .ok_or("the service's own DID document cannot be read")?;
    let mark = identity.seen_version();
    if let (Some(v), Some(mark)) = (version, mark)
        && v < mark
    {
        return Err(format!(
            "the DID document read is version {v}, older than the version {mark} this service \
             has followed; nothing is installed against it"
        ));
    }
    let existing = ctx
        .secret_store
        .get()
        .await
        .map_err(|e| format!("the held secrets cannot be read: {e}"))?;
    if existing
        .as_ref()
        .is_some_and(|held| super::key_import::holds_every_key(held, bundle))
    {
        return Ok(None);
    }
    let target = InstallTarget {
        document: Some(&document),
        server_did: ctx.server_did,
        now: super::auth::session::now_epoch(),
        retain_secs: ctx.retain_secs,
    };
    super::key_import::install_bundle(
        ctx.store,
        ctx.secret_store,
        bundle,
        target,
        existing.as_ref(),
        &ImportFlags::default(),
    )
    .await
    .map(|plan| Some(plan.notes))
}

/// A key of a 2.0 release, read out of it for the install: its kid, type
/// and private key (zeroized when dropped, as every [`OperatingKey`] is), the
/// public key derived from it, and its state.
struct ReleasedEntry {
    key: OperatingKey,
    public: String,
    state: ReleasedKeyState,
}

/// A retiring key held to decrypt until `hold_until` (a Unix second).
struct Retiring {
    key: OperatingKey,
    hold_until: u64,
}

/// Every key of `release`, read through the one decoder every VTA-bundle
/// consumer shares (`vta_sdk::did_key::secret_from_entry`, the
/// `MLKEM768-X25519` seed chosen by `keyType`), with its public key.
fn released_entries(release: &ContextSecretsRelease) -> Result<Vec<ReleasedEntry>, String> {
    release
        .keys()
        .map(|key| {
            let key_type: KeyType = serde_json::to_value(key.key_type())
                .ok()
                .and_then(|v| serde_json::from_value(v).ok())
                .ok_or_else(|| format!("{}: a keyType this service does not know", key.key_id()))?;
            let operating = OperatingKey {
                kid: key.key_id().to_string(),
                role: OperatingKeyRole::of_key_type(&key_type),
                key_type,
                private: key.private_key_multibase().to_string(),
            };
            let public = operating
                .to_secret()
                .and_then(|s| s.get_public_keymultibase().map_err(|e| e.to_string()))
                .map_err(|e| format!("{}: the key cannot be read ({e})", key.key_id()))?;
            Ok(ReleasedEntry {
                key: operating,
                public,
                state: key.state(),
            })
        })
        .collect()
}

/// Whether `document` names `kid` as one of its verification methods, under
/// `verificationMethod` or embedded in a relationship, or references it from
/// one.
fn document_lists(document: &Value, kid: &str) -> bool {
    let did = document.get("id").and_then(Value::as_str).unwrap_or("");
    let names = |id: &str| id == kid || (id.starts_with('#') && kid.strip_prefix(did) == Some(id));
    [
        "verificationMethod",
        "authentication",
        "assertionMethod",
        "keyAgreement",
        "capabilityInvocation",
        "capabilityDelegation",
    ]
    .iter()
    .filter_map(|h| document.get(*h).and_then(Value::as_array))
    .flatten()
    .any(|entry| match entry {
        Value::String(id) => names(id),
        Value::Object(_) => entry.get("id").and_then(Value::as_str).is_some_and(names),
        _ => false,
    })
}

/// Whether the release in hand was made to the holder of record: it carries
/// a `staged` or `retiring` key, which the VTA releases to no one else
/// (trust-tasks-tf#1686). Nothing else shows it.
fn holder_of_record(entries: &[ReleasedEntry]) -> bool {
    entries
        .iter()
        .any(|e| !matches!(e.state, ReleasedKeyState::Active))
}

/// What a release says of the held signing keys it leaves out
/// ([`replaced_keys`]).
#[derive(Default)]
struct Replaced {
    /// They are no longer to sign.
    keys: RevokedSet,
    /// Replaced as well, but the service cannot sign without them: the new keys
    /// are of algorithms that do not do the same for it. As long as there is
    /// one, no key is given up.
    needed: Vec<MethodRef>,
}

/// The held signing keys the release leaves out because they are no longer to
/// sign. They leave the secret store without counting as revoked: what they
/// signed stays good.
///
/// - One the document lists no more, that is not staged.
/// - One the VTA's verified notice replaces (`switched`), also while the
///   document lists it, when the release gives every new signing key of the
///   notice as `active` and the document lists each. A `retire` notice names
///   the keys it replaces. A `switch` names only the new ones, so it replaces
///   signing keys that were held when it came. The VTA makes one new key for
///   each it replaces, so a release that lacks more than that is faulty, and
///   then none counts as replaced. A key got later is not among them, and
///   neither a finished change nor a raise replaces any.
///
/// The new key may be of another algorithm, because a rotation can change it.
///
/// The second is `vta/contexts/secrets/2.0`, "A replaced signing key". The VTA
/// releases no signing key past its switch, and takes it out of the document
/// only after the service has answered, so without this rule no change of a
/// signing key would end. On no other ground is a listed key taken to be
/// replaced ([`missing_keys`]).
fn replaced_keys(
    did: &str,
    keys: &[HeldKey],
    document: &Value,
    entries: &[ReleasedEntry],
    revoked: &RevokedSet,
    switched: &key_change::Switched,
) -> Replaced {
    let listed = listed_methods(did, document);
    let is_listed = |public: &str| {
        listed.iter().any(|m| {
            let key = m.public_multibase.as_deref();
            key.is_some_and(|p| revocation::same_multikey(p, public))
        })
    };
    let left_out: Vec<&HeldKey> = keys
        .iter()
        .filter(|k| k.active && !k.key.is_key_agreement())
        .filter(|k| {
            !entries
                .iter()
                .any(|e| revocation::same_multikey(&e.public, &k.public))
        })
        .collect();
    let lacking = left_out
        .iter()
        .filter(|k| is_listed(&k.public) && !revoked.contains(&k.public))
        .count();
    let applies = new_signing_keys(&listed, entries, &switched.to)
        .is_some_and(|new| new > 0 && (!switched.one_for_one() || lacking <= new));
    let (mut gone, mut needed) = (Vec::new(), Vec::new());
    for key in left_out {
        if applies && switched.replaces(&key.key.kid, &key.public) {
            if signs_for_the_service(did, document, key)
                && !entries.iter().any(|e| {
                    matches!(e.state, ReleasedKeyState::Active)
                        && e.key.key_type == key.key.key_type
                        && in_signing_set(did, document, &e.key.key_type, &e.public)
                })
            {
                needed.push(MethodRef {
                    kid: key.key.kid.clone(),
                    public_multibase: Some(key.public.clone()),
                });
            }
        } else if key.slot || is_listed(&key.public) {
            continue;
        }
        gone.push(key.public.as_str());
    }
    Replaced {
        keys: RevokedSet::from_keys(gone),
        needed,
    }
}

/// How many of the keys `named` in a notice sign, when `entries` gives each of
/// those as `active` and the DID document lists it (`listed`); else `None`. One
/// that is neither given nor listed is not known to be a key-agreement key, and
/// counts as a missing signing key.
fn new_signing_keys(
    listed: &[MethodRef],
    entries: &[ReleasedEntry],
    named: &[String],
) -> Option<usize> {
    let named: BTreeSet<&String> = named.iter().collect();
    let mut signing = 0;
    for kid in named {
        let methods = || listed.iter().filter(|m| m.kid == *kid);
        let Some(entry) = entries.iter().find(|e| e.key.kid == *kid) else {
            let agrees = |m: &MethodRef| {
                let public = m.public_multibase.as_deref();
                public
                    .and_then(KeyType::from_public_multibase)
                    .is_some_and(|t| super::secret_store::is_key_agreement_type(&t))
            };
            if methods().any(agrees) {
                continue;
            }
            return None;
        };
        if entry.key.is_key_agreement() {
            continue;
        }
        let same = |m: &MethodRef| {
            let public = m.public_multibase.as_deref();
            public.is_some_and(|p| revocation::same_multikey(p, &entry.public))
        };
        if !matches!(entry.state, ReleasedKeyState::Active) || !methods().any(same) {
            return None;
        }
        signing += 1;
    }
    Some(signing)
}

/// Whether the service signs with keys like `key`, as `document` has them: with
/// an Ed25519 key always, and with an ML-DSA-65 key while the document lists
/// one, because its readers then expect both signatures.
fn signs_for_the_service(did: &str, document: &Value, key: &HeldKey) -> bool {
    match key.key.key_type {
        KeyType::Ed25519 => {
            key.slot || in_signing_set(did, document, &KeyType::Ed25519, &key.public)
        }
        KeyType::MlDsa65 => in_signing_set(did, document, &KeyType::MlDsa65, &key.public),
        _ => false,
    }
}

/// Whether `document` lists `public`, a key of `key_type`, among those the
/// service signs with.
fn in_signing_set(did: &str, document: &Value, key_type: &KeyType, public: &str) -> bool {
    let set = match key_type {
        KeyType::Ed25519 => super::identity::ed25519_signing_set(did, document),
        KeyType::MlDsa65 => super::identity::pq_signing_set(did, document),
        _ => Vec::new(),
    };
    set.iter().any(|m| {
        let key = m.public_multibase.as_deref();
        key.is_some_and(|p| revocation::same_multikey(p, public))
    })
}

/// The held keys that are `active` here: the pair in the pair slots and the
/// operating keys, those the DID document lists. Not a staged key (an
/// operating key the document does not list yet), not a pair key the document
/// has moved on from (held to decrypt until its grace period ends), and not a
/// key in the retired set.
///
/// `pair_by_document` is false for a document that cannot be verified: the
/// pair then counts as active whatever it says, so leaving a key out of it
/// does not save that key from a withdrawal.
fn held_active_keys(held: &ServerSecrets, document: &Value, pair_by_document: bool) -> RevokedSet {
    use affinidi_tdk::secrets_resolver::secrets::Secret;
    let published = RevokedSet::from_keys(revocation::published_in(document));
    let mut set = RevokedSet::default();
    for private in [held.signing_key.as_str(), held.key_agreement_key.as_str()] {
        if private.is_empty() {
            continue;
        }
        if let Ok(public) =
            Secret::from_multibase(private, None).and_then(|s| s.get_public_keymultibase())
            && (!pair_by_document || published.contains(&public))
        {
            set.add([public]);
        }
    }
    for key in held
        .operating_keys
        .iter()
        .filter(|k| document_lists(document, &k.kid))
    {
        if let Ok(public) = key
            .to_secret()
            .and_then(|s| s.get_public_keymultibase().map_err(|e| e.to_string()))
        {
            set.add([public]);
        }
    }
    set
}

/// The held keys a release at a higher `bundleVersion` withdraws by omitting
/// them (item 7 of [`install_release`]): revoked, to be destroyed, on the
/// VTA's verified answer. A key a halt refused is refused already, and left
/// for a verified withdrawal or the operator's clear to destroy.
///
/// Without holder status an operating key is withdrawn only for being active,
/// and that is read from `document`. When the DID's history is not
/// `validated`, whoever serves the document could have added a held staged key
/// to it, so such a key is suspended: refused, and kept for an operator.
///
/// A signing key another has taken the place of (`replaced`, [`replaced_keys`])
/// is not withdrawn: it is left out because it is no longer to sign.
fn omitted_keys(
    held: &ServerSecrets,
    document: &Value,
    entries: &[ReleasedEntry],
    revoked: &RevokedSet,
    replaced: &RevokedSet,
    validated: bool,
) -> RevokedSet {
    let mut carried = RevokedSet::from_keys(entries.iter().map(|e| e.public.as_str()));
    carried.union(replaced);
    let omitted = |set: &RevokedSet| -> Vec<String> {
        set.keys()
            .iter()
            .filter(|k| !carried.contains(k) && !revoked.is_halted_only(k))
            .cloned()
            .collect()
    };
    let mut dropped = RevokedSet::default();
    if holder_of_record(entries) {
        dropped.add(omitted(&revocation::held_keys(held)));
    } else if validated {
        dropped.add(omitted(&held_active_keys(held, document, true)));
    } else {
        // With no document, only the current pair is active.
        dropped.add(omitted(&held_active_keys(held, &Value::Null, false)));
        let by_document = omitted(&held_active_keys(held, document, false));
        dropped.add_suspended(
            by_document
                .into_iter()
                .filter(|k| !dropped.contains(k))
                .collect::<Vec<_>>(),
        );
    }
    dropped
}

/// A release that lacks a key the service still needs ([`missing_keys`]).
struct Incomplete {
    /// Which keys, and what the operator can do. Also for a release that lacks
    /// none, but replaces a key the service cannot sign without.
    reason: String,
    /// The notes of the install, when the release brought new `active` keys.
    installed: Option<Vec<String>>,
}

/// A held key, for the test whether a release is incomplete.
struct HeldKey {
    key: OperatingKey,
    public: String,
    /// It is in one of the two slots of the secret store, which say no id.
    slot: bool,
    /// Held as `active`: not staged, and not only held to decrypt.
    active: bool,
}

/// Every key `held` holds, each under its id. A key in a slot has the id
/// `document` lists it under, else the one it was last used under; without
/// either it is left out.
fn keys_held(
    identity: &ServiceIdentity,
    held: &ServerSecrets,
    document: Option<&Value>,
    staged: &[String],
) -> Vec<HeldKey> {
    let did = &identity.did;
    let listed = document.map(|d| listed_methods(did, d)).unwrap_or_default();
    let generations = identity.generations();
    let named = |public: &str| {
        let same = |p: Option<&String>| p.is_some_and(|p| revocation::same_multikey(p, public));
        listed
            .iter()
            .find(|m| same(m.public_multibase.as_ref()))
            .map(|m| m.kid.clone())
            .or_else(|| {
                generations.iter().find_map(|g| {
                    if same(g.signing_public_multibase.as_ref()) {
                        Some(g.signing_kid.clone())
                    } else {
                        same(g.ka_public_multibase.as_ref()).then(|| g.ka_kid.clone())
                    }
                })
            })
    };
    let mut out: Vec<HeldKey> = Vec::new();
    for (private, key_type) in [
        (&held.signing_key, vta_sdk::keys::KeyType::Ed25519),
        (&held.key_agreement_key, vta_sdk::keys::KeyType::X25519),
    ] {
        let public = affinidi_tdk::secrets_resolver::secrets::Secret::from_multibase(private, None)
            .and_then(|s| s.get_public_keymultibase());
        let Ok(public) = public else { continue };
        if let Some(kid) = named(&public) {
            out.push(HeldKey {
                key: OperatingKey {
                    kid,
                    role: OperatingKeyRole::of_key_type(&key_type),
                    key_type,
                    private: private.clone(),
                },
                public,
                slot: true,
                active: true,
            });
        }
    }
    let public_of = |key: &OperatingKey| {
        let secret = key.to_secret().ok()?;
        secret.get_public_keymultibase().ok()
    };
    let is_staged = |p: &str| staged.iter().any(|s| revocation::same_multikey(s, p));
    for key in held.operating_keys.iter() {
        if let Some(public) = public_of(key)
            && !out.iter().any(|k| k.public == public)
        {
            out.push(HeldKey {
                active: !is_staged(&public),
                key: key.clone(),
                public,
                slot: false,
            });
        }
    }
    for old in &held.retired {
        let pair = OperatingKey {
            kid: old.ka_kid.clone(),
            role: OperatingKeyRole::of_key_type(&vta_sdk::keys::KeyType::X25519),
            key_type: vta_sdk::keys::KeyType::X25519,
            private: old.key_agreement_key.clone(),
        };
        for key in std::iter::once(&pair).chain(old.operating_keys.iter()) {
            let Some(public) = public_of(key) else {
                continue;
            };
            // Filed as retiring beside its place among the others.
            match out.iter_mut().find(|k| k.public == public) {
                Some(held) => held.active = false,
                None => out.push(HeldKey {
                    key: key.clone(),
                    public,
                    slot: false,
                    active: false,
                }),
            }
        }
    }
    out
}

/// The keys `document` lists under a verification relationship.
fn listed_methods(did: &str, document: &Value) -> Vec<MethodRef> {
    [
        "authentication",
        "assertionMethod",
        "keyAgreement",
        "capabilityInvocation",
        "capabilityDelegation",
    ]
    .into_iter()
    .flat_map(|list| super::identity::listed_in_order(did, document, list))
    .collect()
}

/// The keys that make a release incomplete (`vta/contexts/secrets/2.0`, "An
/// incomplete bundle"): of `keys`, those held as `active` and those the release
/// would withdraw (`dropped`), which it carries in no state while the DID
/// document lists them. Without a document (`None`: none that can be acted on)
/// each one it does not carry counts.
///
/// A key is the same only by id and public key; one in a slot has no id of its
/// own. A key the service refuses (`revoked`) is meant to be gone, one it does
/// not hold is never tested, and one another has taken the place of
/// (`replaced`, [`replaced_keys`]) is not missing.
fn missing_keys(
    did: &str,
    keys: &[HeldKey],
    document: Option<&Value>,
    entries: &[ReleasedEntry],
    revoked: &RevokedSet,
    replaced: &RevokedSet,
    dropped: &RevokedSet,
) -> Vec<MethodRef> {
    let listed = document.map(|d| listed_methods(did, d));
    let same = |kid: &str, public: &str, key: &HeldKey| {
        (key.slot || kid == key.key.kid) && revocation::same_multikey(public, &key.public)
    };
    keys.iter()
        .filter(|k| k.active || dropped.contains(&k.public))
        .filter(|k| !revoked.contains(&k.public) && !replaced.contains(&k.public))
        .filter(|k| !entries.iter().any(|e| same(&e.key.kid, &e.public, k)))
        .filter(|k| {
            listed.as_ref().is_none_or(|listed| {
                listed.iter().any(|m| {
                    m.public_multibase
                        .as_deref()
                        .is_some_and(|p| same(&m.kid, p, k))
                })
            })
        })
        .map(|k| MethodRef {
            kid: k.key.kid.clone(),
            public_multibase: Some(k.public.clone()),
        })
        .collect()
}

/// The keys the last release lacked, for the operator
/// (`key-pull:missing:<did>` → their [`MethodRef`]s), and those the operator
/// confirmed as withdrawn (`key-pull:confirmed:<did>`). Neither is in a backup:
/// the next fetch finds out again.
const MISSING_PREFIX: &str = "key-pull:missing:";
const CONFIRMED_PREFIX: &str = "key-pull:confirmed:";

async fn method_row(store: &Store, prefix: &str, did: &str) -> Result<Vec<MethodRef>, String> {
    let ks = store.keyspace(KS_IDENTITY).map_err(|e| e.to_string())?;
    ks.get::<Vec<MethodRef>>(format!("{prefix}{did}").into_bytes())
        .await
        .map(Option::unwrap_or_default)
        .map_err(|e| format!("the keys the VTA's release lacks cannot be read: {e}"))
}

/// Set the row; one that is empty is removed.
async fn set_method_row(
    store: &Store,
    prefix: &str,
    did: &str,
    keys: &[MethodRef],
) -> Result<(), String> {
    if method_row(store, prefix, did).await? == keys {
        return Ok(());
    }
    let ks = store.keyspace(KS_IDENTITY).map_err(|e| e.to_string())?;
    let row = format!("{prefix}{did}").into_bytes();
    let written = if keys.is_empty() {
        ks.remove(row).await
    } else {
        ks.insert(row, &keys).await
    };
    written.map_err(|e| e.to_string())?;
    store.persist().await.map_err(|e| e.to_string())
}

/// The keys the VTA's last release lacked and the operator has not confirmed.
pub async fn keys_the_release_lacks(store: &Store, did: &str) -> Result<Vec<MethodRef>, String> {
    method_row(store, MISSING_PREFIX, did).await
}

/// Record that the operator confirms: `public`, one of
/// [`keys_the_release_lacks`], is withdrawn. The service destroys it at its next
/// fetch, unless the release then carries it. Returns its key id.
pub async fn confirm_withdrawn(store: &Store, did: &str, public: &str) -> Result<String, String> {
    let mut missing = method_row(store, MISSING_PREFIX, did).await?;
    let Some(key) = without(&mut missing, public) else {
        return Err(format!(
            "{public} is not a key the VTA's last release lacked; nothing is confirmed"
        ));
    };
    let kid = key.kid.clone();
    let mut confirmed = method_row(store, CONFIRMED_PREFIX, did).await?;
    if !confirmed.contains(&key) {
        confirmed.push(key);
    }
    set_method_row(store, CONFIRMED_PREFIX, did, &confirmed).await?;
    set_method_row(store, MISSING_PREFIX, did, &missing).await?;
    error!(
        did,
        kid = %kid,
        security_alert = true,
        "an operator confirmed that a key the VTA's release lacks is withdrawn: the service \
         destroys it at its next fetch"
    );
    Ok(kid)
}

/// The keys the operator confirmed as withdrawn: those the next fetch destroys,
/// and the public key and id of those destroyed and refused since.
pub async fn confirmed_keys(
    store: &Store,
    did: &str,
) -> Result<(Vec<MethodRef>, Vec<(String, String)>), String> {
    let ks = store.keyspace(KS_IDENTITY).map_err(|e| e.to_string())?;
    let refused = revocation::confirmed(&ks).await;
    Ok((
        method_row(store, CONFIRMED_PREFIX, did).await?,
        refused.map_err(|e| e.to_string())?,
    ))
}

fn without(keys: &mut Vec<MethodRef>, public: &str) -> Option<MethodRef> {
    let at = keys.iter().position(|m| {
        let key = m.public_multibase.as_deref();
        key.is_some_and(|p| revocation::same_multikey(p, public))
    })?;
    Some(keys.remove(at))
}

/// Take back the operator's word that `public` is withdrawn: the service takes
/// the key again when a release gives it. A destroyed key does not come back by
/// this. `document` is the DID's current one when its log is not hosted here
/// ([`revocation::current_document`]). Refused for a key that is refused on any
/// other ground too. Returns its key id. For a stopped service.
pub async fn undo_confirmation(
    store: &Store,
    did: &str,
    document: Option<&Value>,
    public: &str,
) -> Result<String, String> {
    let ks = store.keyspace(KS_IDENTITY).map_err(|e| e.to_string())?;
    let revoked = revocation::remembered(&ks)
        .await
        .map_err(|e| e.to_string())?;
    let mut confirmed = method_row(store, CONFIRMED_PREFIX, did).await?;
    let waiting = without(&mut confirmed, public);
    let kid = match &waiting {
        // Not carried out yet.
        Some(key) if !revoked.contains(public) => key.kid.clone(),
        _ => revocation::forget_confirmed(store, did, document, public)
            .await
            .map_err(|e| e.to_string())?,
    };
    if waiting.is_some() {
        set_method_row(store, CONFIRMED_PREFIX, did, &confirmed).await?;
    }
    Ok(kid)
}

/// What to do about the keys a release lacks.
enum Lacking {
    /// Nothing is lacking, or not any more.
    None,
    /// Keys the operator confirmed were destroyed: look again.
    Destroyed(Vec<String>),
    /// These, and the operator is told.
    Keys(Vec<MethodRef>),
}

/// Destroy those of `missing` the operator confirmed as withdrawn, else write
/// `missing` down for the operator. Under the rotation lock.
async fn settle_missing(ctx: &PullContext<'_>, missing: Vec<MethodRef>) -> Result<Lacking, String> {
    let did = &ctx.identity.did;
    let confirmed = method_row(ctx.store, CONFIRMED_PREFIX, did).await?;
    let gone: Vec<&MethodRef> = missing.iter().filter(|m| confirmed.contains(m)).collect();
    if !gone.is_empty() {
        let ks = ctx.store.keyspace(KS_IDENTITY).map_err(|e| e.to_string())?;
        for key in &gone {
            if let Some(public) = &key.public_multibase {
                revocation::remember_confirmed(&ks, &key.kid, public)
                    .await
                    .map_err(|e| e.to_string())?;
            }
        }
        super::identity::enforce_revocations(
            ctx.identity,
            ctx.store,
            ctx.secret_store,
            &RevokedSet::default(),
        )
        .await
        .map_err(|e| format!("a key confirmed as withdrawn could not be destroyed yet: {e}"))?;
        return Ok(Lacking::Destroyed(
            gone.iter().map(|m| m.kid.clone()).collect(),
        ));
    }
    // One the release carries again, or the document lists no more, is
    // withdrawn no longer on that word.
    set_method_row(ctx.store, CONFIRMED_PREFIX, did, &[]).await?;
    set_method_row(ctx.store, MISSING_PREFIX, did, &missing).await?;
    Ok(if missing.is_empty() {
        Lacking::None
    } else {
        Lacking::Keys(missing)
    })
}

/// Why a release that lacks `missing` is incomplete, for the operator.
fn incomplete_reason(version: u64, carried: usize, missing: &[MethodRef], unread: bool) -> String {
    let names: Vec<String> = missing
        .iter()
        .map(|m| {
            let public = m.public_multibase.as_deref().unwrap_or("?");
            format!("{} ({public})", m.kid)
        })
        .collect();
    let why = if unread {
        "and the DID document cannot be read to tell whether they are still in use"
    } else {
        "which the DID document still lists"
    };
    format!(
        "the VTA's release (bundleVersion {version}, {carried} key(s)) is incomplete: it does not \
         carry {}, {why}. No key is withdrawn. If the VTA is part-way through changing this DID's \
         keys, finish that change. If such a key is no longer this service's, stop the service and \
         confirm that with `identity-confirm-withdrawn`",
        names.join(" or ")
    )
}

/// Why the service keeps `needed` though the VTA replaces it, for the operator.
fn needed_reason(version: u64, needed: &[MethodRef]) -> String {
    let names: Vec<&str> = needed.iter().map(|m| m.kid.as_str()).collect();
    format!(
        "the VTA replaces {} (bundleVersion {version}) by keys of other algorithms, and this \
         service cannot sign without a key of the old one: it needs an Ed25519 key, and an \
         ML-DSA-65 key as long as its DID document lists one. It goes on with the old keys, and \
         the VTA gets no answer to the change. Leaving the change open causes no outage, but the \
         old keys stay in use, which matters if one of them was the reason for the change, and no \
         other planned change of that role's keys can start. To end it, plan an outage: have an \
         administrator confirm the change at the VTA (`pnm did-mgmt key-changes advance`), and \
         then add a key of the old algorithm again (`pnm did-mgmt role-keys add`), which the VTA \
         refuses before. From the moment the DID document drops the old key until the service has \
         the next one, it refuses requests, because it cannot sign its replies. See \"A key \
         replaced by another algorithm\" in docs/identity-rotation-runbook.md",
        names.join(" and ")
    )
}

/// Keep in `secrets` every key of `held` that it lacks now, in the state it was
/// held in: an incomplete release destroys none and moves none to the retired
/// ones. A key id that names another key by now is not kept twice.
fn keep_held(
    secrets: &mut ServerSecrets,
    held: &ServerSecrets,
    keys: &[HeldKey],
    revoked: &RevokedSet,
) {
    for key in keys.iter().filter(|k| k.active) {
        let private = &key.key.private;
        let there = secrets.signing_key == *private
            || secrets.key_agreement_key == *private
            || secrets
                .operating_keys
                .iter()
                .any(|k| k.kid == key.key.kid || k.private == *private);
        if !there && !(revoked.contains(&key.public) && !revoked.is_uncleared_only(&key.public)) {
            secrets.operating_keys.push(key.key.clone());
        }
    }
    let kept: Vec<String> = secrets
        .operating_keys
        .iter()
        .map(|k| k.private.clone())
        .collect();
    // The plan filed what the release lacks as replaced.
    secrets.retired.retain(|r| {
        held.retired.iter().any(|h| h.ka_kid == r.ka_kid)
            || !(r.key_agreement_key.is_empty() || kept.contains(&r.key_agreement_key))
            || r.operating_keys.iter().any(|k| !kept.contains(&k.private))
    });
    revocation::purge(secrets, revoked);
}

/// The highest `bundleVersion` installed for `did`, if any.
async fn stored_bundle_version(store: &Store, did: &str) -> Result<Option<u64>, String> {
    let ks = store.keyspace(KS_IDENTITY).map_err(|e| e.to_string())?;
    ks.get::<u64>(format!("{BUNDLE_VERSION_PREFIX}{did}").into_bytes())
        .await
        .map_err(|e| format!("the installed bundleVersion cannot be read: {e}"))
}

/// Record `version` as the highest installed for `did`, durably; never
/// lowers it.
async fn record_bundle_version(store: &Store, did: &str, version: u64) -> Result<(), String> {
    if stored_bundle_version(store, did)
        .await?
        .is_some_and(|held| held >= version)
    {
        return Ok(());
    }
    let ks = store.keyspace(KS_IDENTITY).map_err(|e| e.to_string())?;
    ks.insert(
        format!("{BUNDLE_VERSION_PREFIX}{did}").into_bytes(),
        &version,
    )
    .await
    .map_err(|e| e.to_string())?;
    store.persist().await.map_err(|e| e.to_string())
}

/// The public keys a release gave as `staged` and the service still holds
/// ([`STAGED_PREFIX`]).
async fn staged_keys(store: &Store, did: &str) -> Result<Vec<String>, String> {
    let ks = store.keyspace(KS_IDENTITY).map_err(|e| e.to_string())?;
    ks.get::<Vec<String>>(format!("{STAGED_PREFIX}{did}").into_bytes())
        .await
        .map(Option::unwrap_or_default)
        .map_err(|e| format!("which held keys are staged cannot be read: {e}"))
}

async fn record_staged_keys(store: &Store, did: &str, keys: &[String]) -> Result<(), String> {
    let ks = store.keyspace(KS_IDENTITY).map_err(|e| e.to_string())?;
    ks.insert(format!("{STAGED_PREFIX}{did}").into_bytes(), &keys)
        .await
        .map_err(|e| e.to_string())?;
    store.persist().await.map_err(|e| e.to_string())
}

/// The held staged keys `entries` neither carries nor withdraws, with their
/// public keys: `staged` names them, and neither `document` nor a generation
/// the service follows has ever taken one up. An install keeps them: the
/// release was not made to the holder of record, so it says nothing of them.
fn staged_still_held(
    identity: &ServiceIdentity,
    held: &ServerSecrets,
    document: &Value,
    entries: &[ReleasedEntry],
    staged: &[String],
    refused: &RevokedSet,
) -> Vec<(OperatingKey, String)> {
    let staged = RevokedSet::from_keys(staged);
    let generations = identity.generations();
    let taken_up = |kid: &str| {
        document_lists(document, kid)
            || generations.iter().any(|g| {
                g.signing_kid == kid
                    || g.ka_kid == kid
                    || g.key_agreement_set
                        .iter()
                        .chain(&g.pq_signing_set)
                        .any(|m| m.kid == kid)
            })
    };
    held.operating_keys
        .iter()
        .filter_map(|key| {
            let public = key.to_secret().ok()?.get_public_keymultibase().ok()?;
            let keep = staged.contains(&public)
                && !taken_up(&key.kid)
                && !entries
                    .iter()
                    .any(|e| e.key.kid == key.kid || revocation::same_multikey(&e.public, &public))
                && (!refused.contains(&public) || refused.is_uncleared_only(&public));
            keep.then(|| (key.clone(), public))
        })
        .collect()
}

/// Hold each `retiring` key in the retired set, to decrypt only, until its
/// `holdUntil`: in an entry of its own (filed under its kid), out of the
/// operating keys and out of any other retired entry, so only its own hold
/// ends it and nothing ever signs or encrypts with it. A later `holdUntil`
/// for a key already held extends the hold, never shortens it. Returns
/// whether anything changed.
fn hold_retiring(
    secrets: &mut ServerSecrets,
    retiring: &[Retiring],
    notes: &mut Vec<String>,
) -> bool {
    use super::secret_store::RetiredKeys;
    let mut any = false;
    for r in retiring {
        let mut changed = false;
        let same = |k: &OperatingKey| k.kid == r.key.kid && k.private == r.key.private;
        let before = secrets.operating_keys.len();
        secrets.operating_keys.retain(|k| !same(k));
        changed |= secrets.operating_keys.len() != before;
        let mut held_until = None;
        for entry in secrets.retired.iter_mut() {
            if entry.ka_kid == r.key.kid
                && entry.signing_kid.is_empty()
                && entry.operating_keys.iter().any(same)
            {
                held_until = entry.expires_at;
                continue;
            }
            let before = entry.operating_keys.len();
            entry.operating_keys.retain(|k| !same(k));
            changed |= entry.operating_keys.len() != before;
            if entry.key_agreement_key == r.key.private {
                use zeroize::Zeroize;
                entry.key_agreement_key.zeroize();
                entry.key_agreement_key.clear();
                changed = true;
            }
        }
        secrets.retired.retain(|e| {
            !e.key_agreement_key.is_empty()
                || !e.operating_keys.is_empty()
                || !e.signing_key.is_empty()
        });
        let until = held_until.unwrap_or(0).max(r.hold_until);
        match secrets.retired.iter_mut().find(|e| {
            e.ka_kid == r.key.kid && e.signing_kid.is_empty() && e.operating_keys.iter().any(same)
        }) {
            Some(entry) => {
                if entry.expires_at != Some(until) {
                    entry.expires_at = Some(until);
                    changed = true;
                }
            }
            None => {
                secrets.retired.push(RetiredKeys {
                    ka_kid: r.key.kid.clone(),
                    key_agreement_key: String::new(),
                    signing_kid: String::new(),
                    signing_key: String::new(),
                    operating_keys: vec![r.key.clone()].into(),
                    expires_at: Some(until),
                });
                changed = true;
            }
        }
        if changed {
            notes.push(format!(
                "{} is retiring: held to decrypt only, until {}",
                r.key.kid,
                super::time::rfc3339_at(until)
            ));
        }
        any |= changed;
    }
    any
}

/// Install a 2.0 release, under the rotation lock, or refuse it whole:
///
/// 1. the service's own DID document, read fresh (the local log first, the
///    resolver's cache dropped), no older than the version the identity
///    follows;
/// 2. [`ContextSecretsRelease::check_against`] that document (2.0 producer
///    item 6): every `active` key a verification method of it, each key the
///    document names with its public key;
/// 3. its `bundleVersion` no lower than the highest installed for the DID;
/// 4. no key of it, in any state, one the service refuses (revoked, refused
///    by a halt, or suspended until an operator decides): the rule of an
///    import. A key the DID's history merely does not clear
///    ([`RevokedSet::is_uncleared`]) is taken, and held suspended until an
///    entry clears it;
/// 5. on a `bundleVersion` higher than the one installed, held keys the
///    release omits withdrawn (2.0 holder item 7, as trust-tasks-tf#1686
///    clarifies it). Only once the whole install is planned and every check
///    has passed: they are remembered revoked, durably, then purged by the
///    install's one write, and leave memory even when that write fails. A
///    release that cannot be installed withdraws nothing. Which keys turns on the release in
///    hand alone ([`holder_of_record`]): one carrying any `staged` or
///    `retiring` key was made to the holder of record, and every held key it
///    omits is withdrawn; any other (all `active`, or empty) withdraws only
///    the held *active* keys it omits ([`held_active_keys`]), never a held
///    staged key or a key held to decrypt, whose hold runs to its end. A key
///    only an unverified document shows to be active is suspended, not
///    destroyed ([`omitted_keys`]). A release that lacks a key still in use
///    ([`missing_keys`]) is [`Incomplete`]: it withdraws and replaces nothing
///    and is not recorded, and of steps 6 and 7 only the install of its
///    `active` keys happens, beside every key held. Those the operator
///    confirmed as withdrawn ([`confirm_withdrawn`]) are destroyed instead,
///    and the release is looked at again;
/// 6. the `active` keys, and the `staged` keys the document does not list
///    yet, through the one install path ([`super::key_import::install_bundle_with`]);
///    a `staged` key loads to decrypt only and never signs, because only the
///    keys the document lists sign. A held staged key the release neither
///    carries nor withdraws stays staged ([`staged_still_held`]). The `retiring` key-agreement keys are
///    held, to decrypt only, until their `holdUntil` ([`hold_retiring`]);
///    a retiring signing key is not kept (it may never sign);
/// 7. the `bundleVersion` recorded.
///
/// Where the document lists several keys of one kind, those the release does
/// not give as `active` go behind one it does ([`key_order`]), from step 3 on
/// and in every later reading of the document. That is how the service moves
/// to a new key while the document still lists the old one first.
async fn install_release(
    ctx: &PullContext<'_>,
    release: &ContextSecretsRelease,
    now: u64,
) -> Result<PullOutcome, Incomplete> {
    let refused = |reason: String| {
        error!(
            did = %ctx.identity.did,
            security_alert = true,
            reason = %reason,
            "the VTA's sealed release was refused whole; nothing from it is installed"
        );
        Ok(PullOutcome::Refused { reason })
    };
    if release.did() != ctx.identity.did {
        return refused(format!(
            "the release is for {}, and this service is {}",
            release.did(),
            ctx.identity.did
        ));
    }
    let identity = ctx.identity;
    let rotation = identity.rotation_guard().await;
    // Never a cached copy: the document the keys are checked against is the
    // one the service would load them against now.
    identity.did_resolver.remove(&identity.did).await;
    let read =
        super::identity::own_document_versioned(ctx.store, &identity.did, &identity.did_resolver)
            .await;
    let unusable = match &read {
        None => Some("the service's own DID document cannot be read".to_string()),
        Some((_, Some(v))) if identity.seen_version().is_some_and(|mark| *v < mark) => {
            Some(format!(
                "the DID document read is version {v}, older than the version {} this service has \
                 followed",
                identity.seen_version().unwrap_or_default()
            ))
        }
        Some(_) => None,
    };
    let (mut document, _) = match (read, unusable) {
        (Some(read), None) => read,
        (_, why) => {
            let why = why.unwrap_or_default();
            return without_document(ctx, release, &why).await;
        }
    };
    if let Err(e) = release.check_against(&document) {
        return refused(format!(
            "the release does not match the DID document (2.0 producer item 6): {e}"
        ));
    }
    let version = release.bundle_version();
    let installed = match stored_bundle_version(ctx.store, &identity.did).await {
        Ok(v) => v,
        Err(reason) => return Ok(PullOutcome::Failed { reason }),
    };
    if let Some(held) = installed
        && version < held
    {
        return refused(format!(
            "the release is bundleVersion {version}, lower than the {held} already installed; \
             an older bundle is never installed over a newer one"
        ));
    }
    let mut entries = match released_entries(release) {
        Ok(entries) => entries,
        Err(e) => return refused(e),
    };
    let revoked = match RevokedSet::load_for_import(
        ctx.store,
        &identity.did,
        Some(&document),
        ctx.server_did,
        false,
    )
    .await
    {
        Ok(set) => set,
        Err(e) => {
            return Ok(PullOutcome::Failed {
                reason: format!(
                    "the revoked keys this service has seen cannot be read ({e}); nothing is \
                     installed"
                ),
            });
        }
    };
    // As an import: a key that is only uncleared (a staged or retiring key
    // the latest entry does not publish, while the history revokes a key that
    // cannot be read) is stored, suspended, and refused by every loader until
    // an entry clears it. Refusing the release for it would leave the service
    // without the active keys beside it.
    let refused_keys: Vec<&str> = entries
        .iter()
        .filter(|e| revoked.contains(&e.public) && !revoked.is_uncleared_only(&e.public))
        .map(|e| e.key.kid.as_str())
        .collect();
    let suspended: Vec<&str> = entries
        .iter()
        .filter(|e| revoked.is_suspended_only(&e.public) && !revoked.is_uncleared_only(&e.public))
        .map(|e| e.key.kid.as_str())
        .collect();
    if !suspended.is_empty() && suspended.len() == refused_keys.len() {
        return refused(format!(
            "the release carries keys an operator has to decide on ({}): an unverified DID \
             document marked them revoked, so they are suspended. If that was false, correct the \
             document and run `identity-lift-suspension` with the service stopped; if it was \
             true, rotate them through the VTA. Nothing is installed",
            suspended.join(", ")
        ));
    }
    if !refused_keys.is_empty() {
        let confirmed = match confirmed_keys(ctx.store, &identity.did).await {
            Ok((_, refused)) => refused,
            Err(reason) => return Ok(PullOutcome::Failed { reason }),
        };
        let taken_back: Vec<&str> = confirmed
            .iter()
            .map(|(public, _)| public.as_str())
            .filter(|p| {
                let mut given = entries.iter();
                given.any(|e| revocation::same_multikey(&e.public, p))
            })
            .collect();
        if !taken_back.is_empty() {
            return refused(format!(
                "the release carries keys that an operator confirmed as withdrawn ({}). Nothing \
                 is installed until that is taken back, with the service stopped: \
                 `identity-confirm-withdrawn --undo <key>`",
                taken_back.join(", ")
            ));
        }
        return refused(format!(
            "the release carries keys this service refuses for good — revoked, or refused when \
             it halted ({}); a refused key is never used, so nothing is installed",
            refused_keys.join(", ")
        ));
    }
    let existing = match ctx.secret_store.get().await {
        Ok(existing) => existing,
        Err(e) => {
            return Ok(PullOutcome::Failed {
                reason: format!("the held secrets cannot be read: {e}"),
            });
        }
    };

    let staged_before = match staged_keys(ctx.store, &identity.did).await {
        Ok(keys) => keys,
        Err(reason) => return Ok(PullOutcome::Failed { reason }),
    };
    let held_now = existing
        .as_ref()
        .map(|held| keys_held(identity, held, Some(&document), &staged_before))
        .unwrap_or_default();
    let switched = match key_change::switched(ctx.store, &identity.did).await {
        Ok(switched) => switched,
        Err(reason) => return Ok(PullOutcome::Failed { reason }),
    };

    // Item 7: a key the VTA no longer releases is withdrawn. Decided here,
    // and remembered only once the whole install is planned: a release that
    // cannot be installed must not cost the service the keys it runs on. A
    // key a halt refused is refused already and left for a verified
    // withdrawal to destroy. Only the release in hand shows holder status:
    // never an earlier release, never a `changed` notice. A higher
    // `bundleVersion` with the same keys is normal for a non-holder (it
    // counts the DID's whole set).
    let Replaced {
        keys: mut replaced,
        needed,
    } = replaced_keys(
        &identity.did,
        &held_now,
        &document,
        &entries,
        &revoked,
        &switched,
    );
    let mut dropped = RevokedSet::default();
    if let (Some(held), Some(installed)) = (&existing, installed)
        && version > installed
    {
        dropped = omitted_keys(
            held,
            &document,
            &entries,
            &revoked,
            &replaced,
            revocation::history_is_validated(&identity.did),
        );
    }
    // Tested before anything is installed or destroyed.
    let missing = missing_keys(
        &identity.did,
        &held_now,
        Some(&document),
        &entries,
        &revoked,
        &replaced,
        &dropped,
    );
    let carried = entries.len();
    let missing = match settle_missing(ctx, missing).await {
        Ok(Lacking::None) => Vec::new(),
        Ok(Lacking::Keys(keys)) => keys,
        Ok(Lacking::Destroyed(kids)) => {
            drop(rotation);
            return after_confirmation(ctx, release, now, kids).await;
        }
        Err(reason) => return Ok(PullOutcome::Failed { reason }),
    };
    // A key the service cannot sign without is kept like a missing one. It is
    // not one the operator can confirm as withdrawn.
    let incomplete = if !missing.is_empty() {
        Some(incomplete_reason(version, carried, &missing, false))
    } else if !needed.is_empty() {
        Some(needed_reason(version, &needed))
    } else {
        None
    };
    let publics = |active: bool| -> Vec<String> {
        entries
            .iter()
            .filter(|e| matches!(e.state, ReleasedKeyState::Active) == active)
            .map(|e| e.public.clone())
            .collect()
    };
    let (active, mut held_back) = (publics(true), publics(false));
    held_back.extend(missing.iter().filter_map(|m| m.public_multibase.clone()));
    if incomplete.is_some() {
        // It destroys nothing and changes no key's state: only the `active`
        // keys it brings are installed, beside those held.
        entries.retain(|e| matches!(e.state, ReleasedKeyState::Active));
        dropped = RevokedSet::default();
        replaced = RevokedSet::default();
    }

    // Which of the keys the document lists are used from here on, and what the
    // release is planned against: where it gives one key of a kind, the service
    // uses that one, and a listed key it holds back or lacks goes behind it.
    let behind = key_order::behind(&identity.did, &document, &active, &held_back);
    let behind_before = match key_order::load(ctx.store, &identity.did).await {
        Ok(keys) => keys,
        Err(reason) => return Ok(PullOutcome::Failed { reason }),
    };
    key_order::apply(&identity.did, &mut document, &behind);
    let newly_suspended = dropped.suspended().iter().any(|k| !revoked.contains(k));
    let mut notes = Vec::new();

    let mut refused_now = revoked.clone();
    refused_now.union(&dropped);
    let still_staged = existing
        .as_ref()
        .map(|held| {
            staged_still_held(
                identity,
                held,
                &document,
                &entries,
                &staged_before,
                &refused_now,
            )
        })
        .unwrap_or_default();
    let mut staged: Vec<String> = still_staged.iter().map(|(_, p)| p.clone()).collect();

    let mut install = Vec::new();
    let mut retiring = Vec::new();
    for entry in entries {
        match entry.state {
            ReleasedKeyState::Active => install.push(entry.key),
            ReleasedKeyState::Staged if document_lists(&document, &entry.key.kid) => {
                // The document lists it, so loading it would let it sign
                // before the VTA says to switch: not loaded until then.
                info!(
                    kid = %entry.key.kid,
                    "a staged key the DID document already lists is not loaded until the VTA \
                     releases it active"
                );
            }
            ReleasedKeyState::Staged => {
                staged.push(entry.public);
                install.push(entry.key);
            }
            ReleasedKeyState::Retiring { hold_until } => {
                let hold_until = hold_until
                    .duration_since(std::time::UNIX_EPOCH)
                    .map_or(0, |d| d.as_secs());
                if hold_until <= now {
                    continue;
                }
                if entry.key.is_key_agreement() {
                    retiring.push(Retiring {
                        key: entry.key,
                        hold_until,
                    });
                } else {
                    debug!(
                        kid = %entry.key.kid,
                        "a retiring signing key is not kept: a retiring key never signs"
                    );
                }
            }
            // A state a later SDK adds: no rule to honour it by.
            _ => {
                return refused(format!(
                    "{} is in a state this service does not know how to hold",
                    entry.key.kid
                ));
            }
        }
    }
    // The install notes its own keys; the retiring ones are filed beside it.
    super::key_import::note_uncleared(
        &revoked,
        retiring
            .iter()
            .filter_map(|r| r.key.to_secret().ok())
            .filter_map(|s| s.get_public_keymultibase().ok()),
        &mut notes,
    );
    let entry_of = |k: &OperatingKey| SecretEntry {
        key_id: k.kid.clone(),
        key_type: k.key_type.clone(),
        private_key_multibase: k.private.clone(),
    };
    let mut bundle = InstallBundle(DidSecretsBundle {
        did: identity.did.clone(),
        secrets: install.iter().map(entry_of).collect(),
    });
    let new_keys = !install.is_empty()
        && !existing
            .as_ref()
            .is_some_and(|held| super::key_import::holds_every_key(held, &bundle.0));

    // The secrets to store, planned and checked whole; nothing written yet.
    let planned: Option<ServerSecrets> = if new_keys {
        // The pair the document lists is not in the release: the plan would
        // keep the held one, which this release withdraws.
        let withdrawn_pair = existing.as_ref().is_some_and(|held| {
            super::key_import::staged_raise_pair(&identity.did, Some(&document), Some(held))
                .is_some_and(|(signing, ka)| {
                    dropped.contains_private(&signing) || dropped.contains_private(&ka)
                })
        });
        if withdrawn_pair {
            return refused(format!(
                "bundleVersion {version} brings new keys but not the signing or key-agreement key \
                 the DID document lists, which this service runs on. Nothing is installed and no \
                 key is withdrawn. If that key must go, publish a DID document without it, or \
                 rotate it through the VTA"
            ));
        }
        bundle
            .0
            .secrets
            .extend(still_staged.iter().map(|(k, _)| entry_of(k)));
        // The plan needs the pair the document lists. A key of it that the
        // release lacks is the one held.
        if let Some(pair) = super::identity::kids_from_document(&identity.did, &document) {
            let lacking = held_now.iter().filter(|k| {
                let kid = &k.key.kid;
                (*kid == pair.signing_kid || *kid == pair.ka_kid)
                    && missing.iter().chain(&needed).any(|m| m.kid == *kid)
            });
            bundle.0.secrets.extend(lacking.map(|k| entry_of(&k.key)));
        }
        let target = InstallTarget {
            document: Some(&document),
            server_did: ctx.server_did,
            now,
            retain_secs: ctx.retain_secs,
        };
        match super::key_import::plan_install(
            ctx.store,
            &bundle.0,
            target,
            existing.as_ref(),
            &ImportFlags::default(),
            &dropped,
        )
        .await
        {
            Ok(mut plan) => {
                // An incomplete release replaces nothing, whatever the plan says.
                if incomplete.is_none() {
                    notes.append(&mut plan.notes);
                }
                hold_retiring(&mut plan.secrets, &retiring, &mut notes);
                revocation::purge(&mut plan.secrets, &replaced);
                if let (Some(held), true) = (&existing, incomplete.is_some()) {
                    keep_held(&mut plan.secrets, held, &held_now, &revoked);
                    notes.push(
                        "The active keys of an incomplete release are installed beside the held \
                         ones."
                            .into(),
                    );
                }
                Some(plan.secrets)
            }
            Err(reason) => match incomplete {
                Some(lacks) => {
                    return Err(Incomplete {
                        reason: format!("{lacks}. Its active keys are not installed: {reason}"),
                        installed: None,
                    });
                }
                None => return Ok(PullOutcome::Failed { reason }),
            },
        }
    } else if incomplete.is_some() {
        None
    } else if let Some(held) = &existing {
        // Nothing new to install, but keys may have to go (item 7) or be held
        // as retiring: the held secrets, changed, in one write.
        let mut secrets = held.clone();
        // A pair the document has moved on from leaves the pair slots, or it
        // would stay there after its hold.
        let pair =
            super::key_import::staged_raise_pair(&identity.did, Some(&document), Some(&secrets));
        let held_retiring = hold_retiring(&mut secrets, &retiring, &mut notes);
        let settled = pair.is_some_and(|(signing, ka)| {
            super::key_import::settle_pair(
                &mut secrets,
                signing,
                ka,
                &RevokedSet::from_keys(revocation::published_in(&document)),
                false,
            )
        });
        let purged = revocation::purge(&mut secrets, &dropped);
        revocation::alert(&purged);
        // Last: the pair slots have the key that took its place.
        let gone = revocation::purge(&mut secrets, &replaced).changed();
        (purged.changed() || held_retiring || settled || gone).then_some(secrets)
    } else {
        None
    };

    // Every check has passed. Which keys are staged, then the withdrawn keys,
    // both durable before the secret store is written: a crash after this
    // leaves the boot purge to finish what this install began.
    let same = |a: &[String], b: &[String]| a.len() == b.len() && a.iter().all(|k| b.contains(k));
    if !same(&staged, &staged_before)
        && let Err(e) = record_staged_keys(ctx.store, &identity.did, &staged).await
    {
        return Ok(PullOutcome::Failed {
            reason: format!(
                "which keys are staged could not be recorded ({e}); nothing is installed"
            ),
        });
    }
    let reordered = behind != behind_before;
    if reordered {
        if let Err(e) = key_order::record(ctx.store, &identity.did, &behind).await {
            return Ok(PullOutcome::Failed {
                reason: format!(
                    "which listed keys are used from now on could not be recorded ({e}); nothing \
                     is installed"
                ),
            });
        }
        for key in &behind {
            notes.push(format!(
                "{} is not used any more, or not yet: the VTA gives another key of its kind for use.",
                key.kid
            ));
        }
    }
    if !dropped.is_empty() {
        let written = async {
            let ks = ctx.store.keyspace(KS_IDENTITY).map_err(|e| e.to_string())?;
            revocation::remember(&ks, &dropped)
                .await
                .map_err(|e| e.to_string())?;
            ctx.store.persist().await.map_err(|e| e.to_string())
        };
        if let Err(e) = written.await {
            return Ok(PullOutcome::Failed {
                reason: format!(
                    "the keys bundleVersion {version} no longer carries could not be remembered \
                     as withdrawn ({e}); nothing is installed"
                ),
            });
        }
        let withdrawn = dropped.keys().len();
        if withdrawn > 0 {
            warn!(
                did = %identity.did,
                security_alert = true,
                withdrawn,
                from = installed,
                to = version,
                "keys the VTA's newer bundle no longer carries are withdrawn: refused at every \
                 use and destroyed (2.0 producer item 7)"
            );
            notes.push(format!(
                "{withdrawn} held key(s) bundleVersion {version} does not carry are withdrawn \
                 and destroyed."
            ));
        }
        if !dropped.suspended().is_empty() {
            notes.push(format!(
                "{} held key(s) bundleVersion {version} does not carry are suspended, not \
                 destroyed: only a DID document this service cannot verify says they are in use.",
                dropped.suspended().len()
            ));
        }
    }

    let wrote = planned.is_some();
    if let Some(secrets) = planned
        && let Err(e) = ctx.secret_store.set(&secrets).await
    {
        // The withdrawn keys are remembered, so they stop being used now, not
        // at the next reload. The next attempt tries the write again.
        if !dropped.is_empty()
            && let Err(e) = super::identity::enforce_revocations(
                identity,
                ctx.store,
                ctx.secret_store,
                &dropped,
            )
            .await
        {
            warn!("the withdrawn keys left memory but not the secret store yet: {e}");
        }
        return Ok(PullOutcome::Failed {
            reason: format!("the secret store could not be written: {e}"),
        });
    }
    if let Some(reason) = incomplete {
        // Not recorded as loaded: the next release is compared with the last
        // complete one.
        return Err(Incomplete {
            reason,
            installed: (wrote || reordered).then_some(notes),
        });
    }
    if let Err(e) = record_bundle_version(ctx.store, &identity.did, version).await {
        // Not fatal: the next fetch of the same bundle installs nothing new
        // and records it then. Until it does, a lower version is not refused.
        warn!(
            "could not record bundleVersion {version} as installed ({e}); it is recorded at the \
             next fetch"
        );
    }
    if wrote || newly_suspended || reordered {
        Ok(PullOutcome::Installed { notes })
    } else {
        Ok(PullOutcome::NothingNew)
    }
}

/// Look at `release` again after the keys `kids`, which it lacks and the
/// operator confirmed as withdrawn, were destroyed. The caller reloads in any
/// case: they left memory.
async fn after_confirmation(
    ctx: &PullContext<'_>,
    release: &ContextSecretsRelease,
    now: u64,
    kids: Vec<String>,
) -> Result<PullOutcome, Incomplete> {
    let note = format!(
        "{} destroyed: the operator confirmed that the VTA withdrew it.",
        kids.join(", ")
    );
    match Box::pin(install_release(ctx, release, now)).await {
        Ok(PullOutcome::Installed { mut notes }) => {
            notes.push(note);
            Ok(PullOutcome::Installed { notes })
        }
        Ok(PullOutcome::NothingNew) => Ok(PullOutcome::Installed { notes: vec![note] }),
        Err(mut incomplete) => {
            incomplete.installed.get_or_insert_default().push(note);
            Err(incomplete)
        }
        other => other,
    }
}

/// A release that comes while the DID document cannot be acted on (`why`).
/// Nothing is installed, since no key can be checked against it. One that lacks
/// a key the service runs on is incomplete, and the operator is told which.
async fn without_document(
    ctx: &PullContext<'_>,
    release: &ContextSecretsRelease,
    why: &str,
) -> Result<PullOutcome, Incomplete> {
    let identity = ctx.identity;
    let failed = |reason: String| {
        Ok(PullOutcome::Failed {
            reason: format!("{why}; nothing is installed{reason}"),
        })
    };
    match stored_bundle_version(ctx.store, &identity.did).await {
        Ok(Some(held)) if release.bundle_version() < held => {
            return failed(format!(
                ", and the release is older than the {held} installed"
            ));
        }
        Ok(_) => {}
        Err(e) => return failed(format!(" ({e})")),
    }
    let (Ok(entries), Ok(Some(held)), Ok(staged)) = (
        released_entries(release),
        ctx.secret_store.get().await,
        staged_keys(ctx.store, &identity.did).await,
    ) else {
        return failed(String::new());
    };
    let ks = match ctx.store.keyspace(KS_IDENTITY) {
        Ok(ks) => ks,
        Err(e) => return failed(format!(" ({e})")),
    };
    let revoked = match revocation::remembered(&ks).await {
        Ok(revoked) => revoked,
        Err(e) => return failed(format!(" ({e})")),
    };
    let missing = missing_keys(
        &identity.did,
        &keys_held(identity, &held, None, &staged),
        None,
        &entries,
        &revoked,
        &RevokedSet::default(),
        &RevokedSet::default(),
    );
    match settle_missing(ctx, missing).await {
        Ok(Lacking::None) => failed(String::new()),
        Ok(Lacking::Destroyed(kids)) => Ok(PullOutcome::Installed {
            notes: vec![format!(
                "{} destroyed: the operator confirmed that the VTA withdrew it.",
                kids.join(", ")
            )],
        }),
        Ok(Lacking::Keys(keys)) => Err(Incomplete {
            reason: format!(
                "{why}. {}",
                incomplete_reason(release.bundle_version(), entries.len(), &keys, true)
            ),
            installed: None,
        }),
        Err(e) => failed(format!(" ({e})")),
    }
}

#[cfg(test)]
#[path = "key_pull_tests.rs"]
mod tests;
