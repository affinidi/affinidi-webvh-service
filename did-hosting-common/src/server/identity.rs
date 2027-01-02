//! The service's own DID identity, and the generations of key material it
//! still honours.
//!
//! # Why generations
//!
//! When the service's own DID is updated — keys rotated, a service added or
//! removed — peers do not find out at once. A peer that resolved our DID five
//! minutes ago keeps encrypting to the *old* key-agreement key until its cache
//! expires. Cut over instantly and those messages become undecryptable.
//!
//! So an identity is not a single set of keys but a short list of
//! *generations*: the current one, plus any that have been retired but whose
//! grace period has not yet elapsed. Every live generation's key-agreement
//! secret stays loaded, so a message encrypted to any of them still decrypts.
//!
//! This works because **inbound decryption is kid-driven, not
//! document-driven**: the unpack path reads the `kid` off each JWE recipient
//! header and looks it up in the secrets resolver, never consulting our own DID
//! document (`affinidi-messaging-sdk`, `messages/unpack.rs`). Holding an old
//! secret is sufficient; keeping the old verification method *published* is not
//! required. Outbound needs no equivalent handling — it does not sign at all,
//! and its key-agreement key is chosen from our freshly-resolved document, so
//! it moves to the new key on its own.
//!
//! # Why this is persisted
//!
//! `config.toml` only ever describes the *current* identity. After a rotation
//! it holds the new keys and the new mediator; the retiring generation's kids,
//! mediator and expiry exist nowhere else. A restart mid-window would otherwise
//! come back unable to decrypt traffic still addressed to the old key. Hence
//! [`KS_IDENTITY`]: metadata lives in the store, and the private key material
//! stays in the secret store behind the keyring/KMS boundary.
//!
//! Phase 1 establishes the model and persists generation 0. Retirement, the
//! rotation trigger and the expiry sweep land on top of it.

use std::sync::{Arc, RwLock};

use affinidi_did_resolver_cache_sdk::{DIDCacheClient, config::DIDCacheConfigBuilder};
use affinidi_tdk::secrets_resolver::secrets::Secret;
use affinidi_tdk::secrets_resolver::{SecretsResolver, ThreadedSecretsResolver};
use didwebvh_rs::log_entry::LogEntryMethods;
use serde::{Deserialize, Serialize};
use tracing::{debug, error, info, warn};

use super::auth::session::now_epoch;
use super::error::AppError;
use super::revocation::{RevokedSet, held_keys};
use super::secret_store::{RetiredKeys, SecretStore, ServerSecrets};
use super::store::{KS_IDENTITY, KeyspaceHandle, Store};

/// How long a resolved DID document is trusted from the cache, in seconds.
///
/// This service's resolver verifies every sender-bound proof, so the TTL bounds
/// how long a key a peer has *removed* from its document keeps being accepted.
/// A peer that *added* a key (rotation) is not held to it: a proof that fails
/// against a cached document is retried once against a fresh resolution (see
/// `TransportBoundVerifier`). Kept short and explicit rather than inherited
/// from the SDK default.
pub const DID_CACHE_TTL_SECS: u32 = 120;

/// Store key holding the current generation's id.
const KEY_CURRENT: &str = "identity:current";

/// Prefix for the per-generation records.
const GEN_PREFIX: &str = "identity:gen:";

/// The mediators moved away from and still collected from
/// ([`super::own_mediator::MediatorDrain`]), as a list.
const KEY_DRAINS: &str = "identity:mediator-drains";

/// A [`DocumentSuspension`], while one holds.
const KEY_SUSPENDED_BY: &str = "identity:suspended-by-document";

/// Zero-padded so the raw prefix iteration comes back in id order.
fn gen_key(id: u64) -> String {
    format!("{GEN_PREFIX}{id:020}")
}

/// The messaging transports a service serves, or a DID document lists.
///
/// Not what a listener carries: every listener carries both, and a message on
/// one that is off is refused ([`super::own_messaging`]).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProtocolSet {
    pub didcomm: bool,
    pub tsp: bool,
}

impl ProtocolSet {
    pub fn union(self, other: Self) -> Self {
        Self {
            didcomm: self.didcomm || other.didcomm,
            tsp: self.tsp || other.tsp,
        }
    }

    pub fn has(self, transport: super::own_messaging::Transport) -> bool {
        match transport {
            super::own_messaging::Transport::Didcomm => self.didcomm,
            super::own_messaging::Transport::Tsp => self.tsp,
        }
    }
}

/// One version of the service's own DID identity.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct IdentityGeneration {
    pub id: u64,
    pub did: String,

    /// Resolved from the document's first `authentication` entry.
    ///
    /// Inert for DIDComm — the outbound path does not sign (`sign_by` is
    /// accepted and ignored upstream). Tracked because the webvh log-entry
    /// signing path does use it, and because a rotation that changes it is
    /// still a rotation.
    pub signing_kid: String,

    /// Resolved from the document's first `keyAgreement` entry.
    ///
    /// The load-bearing one: this is the kid inbound JWEs are addressed to,
    /// and the reason a retired generation has to stay loaded.
    pub ka_kid: String,

    /// The `publicKeyMultibase` the document advertised for `ka_kid`.
    ///
    /// Tracked because **a kid alone does not identify a key.** A rotation that
    /// installs new key material under the *same* verification-method fragment
    /// (`#key-1` → `#key-1`) changes nothing about the kid, so a diff on kids
    /// alone reports "unchanged" while the service quietly keeps using the old
    /// private key against a document that now advertises a different public one.
    /// Every peer with a fresh document then fails to reach it, and the log says
    /// everything is fine.
    ///
    /// `Option` for backwards compatibility: generations persisted before this
    /// field existed deserialise with `None`, which reads as "unknown" and does
    /// not spuriously trip the diff.
    #[serde(default)]
    pub ka_public_multibase: Option<String>,

    /// The public key (multikey) the document listed under `signing_kid` when
    /// this generation was recorded: what the stored signing key is held to
    /// when the document cannot be read. `None` for a generation recorded
    /// before this field existed, or from a document that did not give one.
    #[serde(default)]
    pub signing_public_multibase: Option<String>,

    /// Whether the document separated its keys by role (key assurance level
    /// 2 or 3) when this generation was recorded. Such a generation never
    /// signs unchecked: with no document and no recorded key, it refuses.
    #[serde(default)]
    pub key_roles: bool,

    /// The highest did:webvh version number of this DID's document seen so
    /// far: a document with a lower one is stale (a lagging edge or cache) and
    /// is never acted on — above all, never to resume a suspended key.
    #[serde(default)]
    pub doc_version: Option<u64>,

    /// The operator's deliberate acceptance of an older local log
    /// (`identity-accept-older-log`), kept as a durable record so the next
    /// boot reports it even if the command's own alert went nowhere.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub older_log_accepted: Option<OlderLogAcceptance>,

    /// Every key-agreement method the document lists (`keyAgreement`), by
    /// absolute kid, with its `publicKeyMultibase`: the X25519 key, and at a
    /// hybrid posture its ML-KEM-1024 (DIDComm `env=pq-hybrid`) and
    /// `MLKEM768-X25519` (TSP `encryptionKey`) siblings. Sorted by kid.
    ///
    /// Tracked because `ka_kid` and `ka_public_multibase` name only the
    /// X25519 key: a rotation that changes only the post-quantum keys would
    /// otherwise read as "unchanged", and the service would go on holding
    /// keys its document no longer lists while lacking the ones it now does.
    /// A change here is a [`ReloadOutcome::KeySetChanged`]. Empty for a
    /// generation recorded before this field existed.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub key_agreement_set: Vec<MethodRef>,

    /// The post-quantum (ML-DSA) operational keys the document lists under
    /// `authentication`, by absolute kid: the ML-DSA-65 sibling of the
    /// Ed25519 operational key at a hybrid posture. Loaded beside the signing
    /// key so TSP can sign hybrid; an ML-DSA key not listed here is never
    /// loaded. Sorted by kid; empty when none (or recorded before this field
    /// existed).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub pq_signing_set: Vec<MethodRef>,

    /// The mediator this generation's listener connects to. Taken from
    /// config, not the document — the document advertises where *peers*
    /// should deliver, which must agree, but the two are set separately.
    pub mediator_did: Option<String>,

    pub protocols: ProtocolSet,
    pub created_at: u64,

    /// Set when the generation stops being current. `None` on the current one.
    #[serde(default)]
    pub retired_at: Option<u64>,

    /// When the grace period elapses and the key material is dropped. `None`
    /// on the current generation — it never expires while it is current.
    #[serde(default)]
    pub expires_at: Option<u64>,
}

/// A verification method of the service's own DID document, as a generation
/// records it: its absolute kid and the `publicKeyMultibase` the document gave
/// it (`None` when it gave none).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct MethodRef {
    pub kid: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub public_multibase: Option<String>,
}

/// A key the service's own DID document makes peers rely on, which the
/// service must therefore hold: what the coverage check holds the live keys
/// to ([`ServiceIdentity::check_coverage`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RequiredKey {
    /// The absolute kid.
    pub kid: String,
    /// The public key the document gives for it. A held secret under the kid
    /// with another public key does not cover it: a sender seals to this key.
    pub public_multibase: Option<String>,
    /// Why the document makes peers rely on it.
    pub why: &'static str,
}

impl IdentityGeneration {
    /// Whether this generation's key material must still be honoured.
    pub fn is_live(&self, now: u64) -> bool {
        self.expires_at.is_none_or(|expires| expires > now)
    }

    /// Whether the identity-defining facts differ — i.e. whether observing
    /// `other` means a rotation has happened.
    ///
    /// Deliberately ignores `id` and the timestamps: those are bookkeeping,
    /// not identity. Two generations that agree on all of these are the same
    /// identity and must not trigger a rotation, which is what makes the
    /// publish hook safe to fire on every publish.
    pub fn differs_from(&self, other: &Self) -> bool {
        self.did != other.did
            || self.signing_kid != other.signing_kid
            || self.ka_kid != other.ka_kid
            || self.mediator_did != other.mediator_did
            || self.protocols != other.protocols
            || self.key_roles != other.key_roles
            || self.signing_public_differs_from(other)
            || self.key_material_differs_from(other)
            || self.key_set_differs_from(other)
    }

    /// Whether the key-agreement set or the post-quantum signing set changed:
    /// a key added, removed, or re-keyed under its kid. Compared whole, so a
    /// rotation of only the ML-KEM or `MLKEM768-X25519` key, with the X25519
    /// key unchanged, is a change ([`ReloadOutcome::KeySetChanged`]).
    pub fn key_set_differs_from(&self, other: &Self) -> bool {
        self.key_agreement_set != other.key_agreement_set
            || self.pq_signing_set != other.pq_signing_set
    }

    /// Whether the signing key recorded for the generation changed, or is now
    /// known where it was not (so a reload records it).
    pub fn signing_public_differs_from(&self, other: &Self) -> bool {
        match (
            &self.signing_public_multibase,
            &other.signing_public_multibase,
        ) {
            (Some(a), Some(b)) => a != b,
            (None, Some(_)) => true,
            _ => false,
        }
    }

    /// Whether the *key material* behind `ka_kid` changed, as opposed to the kid.
    ///
    /// `None` on either side means "unknown" — a generation persisted before the
    /// public key was recorded, or a document that does not expose
    /// `publicKeyMultibase`. Unknown must not read as "changed", or every such
    /// deployment would rotate on its first reload.
    pub fn key_material_differs_from(&self, other: &Self) -> bool {
        match (&self.ka_public_multibase, &other.ka_public_multibase) {
            (Some(a), Some(b)) => a != b,
            _ => false,
        }
    }

    /// A rotation that reuses the verification-method fragment.
    ///
    /// **No grace window is possible in this case, in principle.** The secrets
    /// resolver is a map keyed by kid, and inbound JWEs name their recipient by
    /// kid — so two keys cannot both answer to `#key-1`. Whichever one we hold,
    /// half the peers fail: keep the old and anyone with a fresh document is
    /// locked out; take the new and anyone with a stale one is.
    ///
    /// The service takes the new key (the document is authoritative, and the
    /// stale half will heal as caches expire) and says loudly what it could not
    /// do. Rotating onto a *fresh* fragment is what makes the overlap work, and
    /// is what our own tooling emits.
    pub fn is_same_kid_rotation(&self, other: &Self) -> bool {
        self.ka_kid == other.ka_kid && self.key_material_differs_from(other)
    }
}

/// The live generations and the key material they answer to.
///
/// Split out from [`ServiceIdentity`] because this is the part a rotation
/// replaces; the resolvers around it survive untouched.
///
/// # Key material is wiped when it leaves
///
/// The private keys here are held only as types that zeroize on drop:
/// `Secret` (the TDK's, `#[derive(Zeroize, ZeroizeOnDrop)]` over its
/// multibase or JWK material and its raw key bytes; ML-DSA and ML-KEM keys
/// included) in [`Self::secrets`], and [`OperatingKey`](super::secret_store::OperatingKey)
/// (`ZeroizeOnDrop`) in [`Self::current_extra`]. Every other field holds
/// kids, generation records (public keys only) and timestamps. So a key that
/// leaves the live set — an expired generation (`drop_generation_secrets`),
/// an expired held-over key ([`drop_expired_held_over`]), a revoked one
/// ([`drop_revoked_live`]), a whole set replaced by a reload — is wiped as it
/// is dropped, as is every clone [`ServiceIdentity::secrets`] hands out when
/// its holder drops it. The `const _` assertion below fails the build if
/// either type stops zeroizing on drop.
///
/// The one copy outside this crate's control is the secrets resolver's
/// (`ThreadedSecretsResolver`, a map of `Secret`s inside the TDK's task):
/// every key leaving the live set is removed from it in the same step
/// (`remove_secret`), and the `Secret` it drops is wiped the same way.
struct LiveSet {
    /// Current generation first, then any live retired ones.
    generations: Vec<IdentityGeneration>,

    /// Key material for every live generation, kid-tagged.
    ///
    /// The record of what the identity's secrets resolver holds: every
    /// change here is mirrored there, and the service's own listeners share
    /// that resolver (`didcomm_profile::listener_tdk_config`) rather than
    /// carry a copy in their profile, so a key dropped here is gone from the
    /// running connection too, and no reconnect re-seeds it.
    secrets: Vec<Secret>,

    /// The kids of the key-agreement keys each live generation answers to
    /// beyond its `ka_kid` (its ML-KEM keys, say), by generation id: what
    /// leaves the resolver when that generation expires, unless a surviving
    /// generation still answers to it.
    extra_kids: std::collections::HashMap<u64, Vec<String>>,

    /// The current generation's extra key-agreement keys, as held: what a
    /// rotation carries into `RetiredKeys::operating_keys`, since a CLI that
    /// wrote the new keys has already overwritten them in the secret store.
    current_extra: Vec<super::secret_store::OperatingKey>,

    /// Decrypt-only keys held over from an import ([`held_over_secrets`]):
    /// key-agreement keys an offline import replaced, with the Unix second
    /// they stop being honoured. Their secrets are in [`Self::secrets`];
    /// none is ever handed out to sign ([`ServiceIdentity::secret`]), and
    /// none is in any DID document.
    held_over: Vec<(String, u64)>,

    /// The kids of the current generation's post-quantum (ML-DSA)
    /// operational keys loaded beside its signing key
    /// ([`pq_signing_keys`]). Signing keys: withheld with the signing key
    /// while signing is suspended, never carried into a retired generation.
    signing_extra: Vec<String>,
}

// Pins `LiveSet`'s guarantee that its private keys are wiped on drop: a
// TDK upgrade, or a change to `OperatingKey`, that dropped `ZeroizeOnDrop`
// stops this compiling.
const _: () = {
    const fn zeroizes_on_drop<T: zeroize::ZeroizeOnDrop>() {}
    zeroizes_on_drop::<Secret>();
    zeroizes_on_drop::<super::secret_store::OperatingKey>();
};

impl LiveSet {
    /// A live set with no extra key-agreement keys.
    fn plain(generations: Vec<IdentityGeneration>, secrets: Vec<Secret>) -> Self {
        Self {
            generations,
            secrets,
            extra_kids: Default::default(),
            current_extra: Vec::new(),
            held_over: Vec::new(),
            signing_extra: Vec::new(),
        }
    }

    /// Append to `into` the held-over secrets of this live set whose kid
    /// `into` does not already answer to: what a rebuild of the live set
    /// carries forward, so the resolver and the live set keep agreeing.
    fn carry_held_over(&self, into: &mut Vec<Secret>) -> Vec<(String, u64)> {
        let mut kept = Vec::new();
        for (kid, expires_at) in &self.held_over {
            if into.iter().any(|s| &s.id == kid) {
                continue;
            }
            if let Some(secret) = self.secrets.iter().find(|s| &s.id == kid) {
                into.push(secret.clone());
                kept.push((kid.clone(), *expires_at));
            }
        }
        kept
    }

    fn is_held_over(&self, kid: &str) -> bool {
        self.held_over.iter().any(|(k, _)| k == kid)
    }
}

/// The service's own identity: every live generation, and the resolvers seeded
/// from them.
///
/// Not `Debug` — it holds private key material.
///
/// # Why the interior mutability is here, and not in `AppState`
///
/// A rotation has to change which generations are live. It does **not** have to
/// change the resolvers: `DIDCacheClient` is internally `Arc`'d and identical
/// across generations, and `ThreadedSecretsResolver` exposes `insert` and
/// `remove_secret` on `&self`, so the same instance can gain the new
/// generation's secrets and later drop an expired one's. Putting a lock around
/// just the live set therefore lets every `AppState` keep holding a plain
/// `Option<Arc<ServiceIdentity>>` — no `ArcSwap`, no lock in four state structs,
/// and no risk of a handler observing a half-swapped identity.
pub struct ServiceIdentity {
    pub did: String,
    pub did_resolver: DIDCacheClient,
    pub secrets_resolver: Arc<ThreadedSecretsResolver>,
    /// Keeps the did:scid floors of the identities this service authorises in
    /// the store, for [`Self::did_resolver`] (VTI-KEY-162). `None` when the
    /// store could not be opened for it, which leaves the in-memory floor only.
    pub scid_floors: Option<Arc<super::scid_floors::ScidFloorKeeper>>,

    /// Guarded because a rotation replaces it wholesale. Reads are short and
    /// never held across an await.
    live: RwLock<LiveSet>,

    /// Serialises rotations against each other.
    ///
    /// The secret store has no compare-and-swap and `set()` overwrites the
    /// whole blob, so two concurrent rotations would clobber one another's
    /// retired key material. Also what makes the publish hook safe to fire on
    /// every publish: a burst coalesces behind this, and the second caller
    /// re-reads the DID document, finds nothing changed, and no-ops.
    rotation: tokio::sync::Mutex<()>,

    /// Why this service has stopped signing, when it has: its current DID
    /// document no longer lists the key it would sign with (a raise to key
    /// assurance level 2 refused for want of the operational key, say). A
    /// key the document no longer lists is retired, and a retired key is
    /// refused at every use; [`crate::server::trust_tasks::identity_signing_secret`]
    /// answers this instead of a secret. Set and cleared by
    /// [`reload_service_identity`].
    signing_suspended: std::sync::Mutex<Option<Suspension>>,

    /// Bumped on every change of suspension state, either way: what tells a
    /// caller its messaging listener — whose profile copied the secrets when
    /// it was built — must be rebuilt ([`Self::claim_listener_rebuild`]).
    signing_state: std::sync::atomic::AtomicU64,

    /// The [`Self::signing_state`] the messaging listener was last built at
    /// (`didcomm_profile::rebuild_own_listener` notes it on success). Compared
    /// against, not a mark taken before a reload, so a failed rebuild is
    /// retried by the next reload.
    listener_built: std::sync::atomic::AtomicU64,

    /// Set at load when no secret is loaded for the current generation's
    /// key-agreement kid (deleted as revoked, never imported, or a document
    /// that gave no key to match). Counts until a reload loads the key (a
    /// runtime key pull brought it) or a restart onto a store that holds it.
    /// Health reports degraded meanwhile; no DIDComm or TSP message addressed
    /// to the service can be decrypted.
    ka_missing: std::sync::atomic::AtomicBool,

    /// Set while the current generation's key-agreement key is held but
    /// suspended as uncleared ([`RevokedSet::is_uncleared`]): missing in the
    /// same sense, but recomputed by every reload, so the entry that clears
    /// the key ends it.
    ka_uncleared: std::sync::atomic::AtomicBool,

    /// What the DID document advertises that the service holds no key for
    /// ([`Self::check_coverage`]): one line per missing key, naming it and
    /// why peers rely on it. Health reports degraded while any is listed.
    /// Recomputed at load and on every reload that reads the document, so a
    /// reload that loads the key clears it.
    coverage_gaps: std::sync::Mutex<Vec<String>>,

    /// What the DID document last read advertises ([`required_keys`]): what
    /// [`Self::recheck_coverage`] holds the live keys to after a change that
    /// reads no document (an expiry sweep, an early retirement).
    advertised: std::sync::Mutex<Vec<RequiredKey>>,

    /// The messaging connections whose TSP decryption keys this identity
    /// names ([`Self::apply_tsp_decryption_kids`]), by profile alias: one per
    /// listener (the main one, a drain per retiring mediator). A reconnect or
    /// rebuild arrives under the same alias on a new ATM and replaces the
    /// entry, so a dead ATM is released, and no live listener is ever evicted
    /// to make room. A drain's entry goes when it stops
    /// ([`Self::forget_connection`]); an entry whose profile is gone goes on the
    /// next push.
    messaging: std::sync::Mutex<std::collections::BTreeMap<String, MessagingTarget>>,

    /// The version of each TSP decryption kid list computed: taken under the
    /// live set's read lock, so a later version never reflects an older live
    /// set. A connection takes a list only if it is newer than the last one
    /// it took, so an older list never lands over a newer one.
    kids_version: std::sync::atomic::AtomicU64,

    /// Set when the VTA answered a key fetch with a proof-verified refusal
    /// saying this service's keys are withdrawn
    /// ([`crate::server::key_pull`]): its keys are destroyed, signing is
    /// suspended for good, and the messaging listener is stopped and never
    /// rebuilt (`didcomm_profile::rebuild_own_listener`). Sticky: only a
    /// restart onto a newly imported identity clears it.
    withdrawn: std::sync::atomic::AtomicBool,

    /// The runtime pull of this identity's keys from its VTA, when the
    /// service runs one ([`Self::attach_key_pull`]): every reload tells it
    /// what the document lists that is not held.
    key_pull: std::sync::OnceLock<Arc<super::key_pull::KeyPull>>,

    /// Which transports the config allows, and where the DID document
    /// disagrees with it.
    own_messaging: super::own_messaging::OwnMessaging,

    /// The cryptographic posture the DID document gives this service, which
    /// its proof verifier reads for every proof ([`Self::own_posture`]).
    own_posture: super::own_posture::OwnPosture,

    /// The identities known to accept a proof set ([`Self::proof_set_peers`]).
    /// Unset for an identity with no store behind it.
    proof_set_peers: std::sync::OnceLock<super::proof_set_peers::ProofSetPeers>,
}

/// A listener connection [`ServiceIdentity::apply_tsp_decryption_kids`]
/// pushes to.
#[derive(Clone)]
struct MessagingTarget {
    atm: affinidi_messaging_sdk::ATM,
    profile: affinidi_messaging_sdk::profiles::ATMProfile,
    /// The version of the last list this connection took; held across the
    /// push, so two pushes to one connection cannot interleave.
    pushed: Arc<tokio::sync::Mutex<u64>>,
}

impl MessagingTarget {
    fn is(&self, profile: &affinidi_messaging_sdk::profiles::ATMProfile) -> bool {
        Arc::ptr_eq(&self.profile.inner, &profile.inner)
    }
}

/// A claim on the listener rebuild a change of suspension state calls for
/// ([`ServiceIdentity::claim_listener_rebuild`]). Give it back with
/// [`ServiceIdentity::release_listener_claim`] if the rebuild fails.
#[derive(Debug)]
#[must_use]
pub struct ListenerClaim {
    previous: u64,
    claimed: u64,
}

/// Why, and on which document, signing was suspended.
#[derive(Debug, Clone)]
struct Suspension {
    reason: String,
    /// The did:webvh version number of the document that suspended, when known.
    version: Option<u64>,
    cause: SuspensionCause,
    /// Why a DID document suspended signing, when one did, whatever `cause`
    /// is held: it outlasts a revocation that is lifted. Not told from
    /// `version`, which a document resolved over the network has not.
    document: Option<String>,
}

/// What suspended signing, and so what may lift it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SuspensionCause {
    /// The DID document does not list the signing key: a document that does,
    /// at least as new, resumes it.
    Document,
    /// Only that a key of `generation`, current then, is revoked and deleted.
    /// No document resumes it while that generation is current; moving on to
    /// one whose keys are all held ends it
    /// ([`ServiceIdentity::lift_outgoing_revocation`]).
    Revoked { generation: u64 },
    /// A halt, a revocation read from a document that cannot be verified, or
    /// a withdrawal: only a restart ends it.
    UntilRestart,
}

impl SuspensionCause {
    /// Whether no document resumes it.
    fn sticky(self) -> bool {
        self != Self::Document
    }
}

/// What [`ServiceIdentity::post_quantum_signing_key`] found.
#[derive(Clone)]
pub enum PostQuantumSigningKey {
    /// The DID document lists no ML-DSA key.
    NotListed,
    /// The ML-DSA-65 key to sign with.
    Held(Box<Secret>),
    /// The DID document lists these ML-DSA keys, and none is an ML-DSA-65 key
    /// this service holds.
    Missing(Vec<String>),
}

impl ServiceIdentity {
    /// This service's own cryptographic posture, shared: what it requires of
    /// a proof follows its DID document as it changes.
    pub fn own_posture(&self) -> &super::own_posture::OwnPosture {
        &self.own_posture
    }

    /// The identities known to accept a proof set, when this identity has a
    /// store to keep them in.
    pub fn proof_set_peers(&self) -> Option<&super::proof_set_peers::ProofSetPeers> {
        self.proof_set_peers.get()
    }

    /// Keep [`Self::proof_set_peers`] in `store`, from now on. The first store
    /// given stays.
    pub fn keep_proof_set_peers(&self, store: &Store) -> Result<(), AppError> {
        let peers = super::proof_set_peers::ProofSetPeers::open(store)?;
        let _ = self.proof_set_peers.set(peers);
        Ok(())
    }

    /// The post-quantum operational key this service signs with beside its
    /// Ed25519 key.
    ///
    /// Only an ML-DSA-65 key, the one a hybrid posture requires. A document
    /// that lists ML-DSA keys of which none can be used is told apart from one
    /// that lists none: its readers expect a post-quantum proof.
    pub fn post_quantum_signing_key(&self) -> PostQuantumSigningKey {
        use affinidi_tdk::secrets_resolver::secrets::KeyType;
        let (held, listed) = {
            let live = self.live.read().expect("identity lock");
            let listed: Vec<String> = live
                .generations
                .first()
                .map(|g| g.pq_signing_set.iter().map(|m| m.kid.clone()).collect())
                .unwrap_or_default();
            (live.signing_extra.clone(), listed)
        };
        let key = held
            .iter()
            .filter_map(|kid| self.secret(kid))
            .find(|s| s.get_key_type() == KeyType::MlDsa65);
        match key {
            Some(key) => PostQuantumSigningKey::Held(Box::new(key)),
            None if listed.is_empty() => PostQuantumSigningKey::NotListed,
            None => PostQuantumSigningKey::Missing(listed),
        }
    }

    /// An identity whose DID document declares a hybrid cryptographic posture
    /// and lists an Ed25519 and an ML-DSA-65 operational key, both held, with
    /// that document, which the caller puts in the DID caches that are to hold
    /// it. For tests of what hybrid parties send and accept; nothing is resolved.
    #[cfg(any(test, feature = "test-support"))]
    pub async fn hybrid_for_tests(
        did: &str,
        seed: u8,
    ) -> Result<(Arc<Self>, affinidi_did_common::Document), AppError> {
        let mut ed25519 = Secret::generate_ed25519(None, Some(&[seed; 32]));
        ed25519.id = format!("{did}#key-1");
        let mut ml_dsa = Secret::generate_ml_dsa_65(None, Some(&[seed; 32]));
        ml_dsa.id = format!("{did}#key-2");
        let mut methods = Vec::new();
        for key in [&ed25519, &ml_dsa] {
            methods.push(serde_json::json!({
                "id": key.id,
                "type": "Multikey",
                "controller": did,
                "publicKeyMultibase": key
                    .get_public_keymultibase()
                    .map_err(|e| AppError::Internal(e.to_string()))?,
            }));
        }
        let document = serde_json::json!({
            "id": did,
            "verificationMethod": methods,
            "authentication": [ed25519.id, ml_dsa.id],
            "keyRoles": { "operational": [ed25519.id, ml_dsa.id] },
            "cryptoPosture": "hybrid",
        });
        let identity = Self::from_signing_secret(did, ed25519).await?;
        if let Some(posture) = super::own_posture::effective_posture(&document) {
            identity.own_posture.note(posture, None);
        }
        {
            let mut live = identity.live.write().expect("identity lock");
            live.generations[0].pq_signing_set = pq_signing_set(did, &document);
            live.signing_extra.push(ml_dsa.id.clone());
            live.secrets.push(ml_dsa);
        }
        let document: affinidi_did_common::Document = serde_json::from_value(document)?;
        Ok((identity, document))
    }

    /// Lose the ML-DSA key of [`Self::hybrid_for_tests`], which the document
    /// still lists.
    #[cfg(any(test, feature = "test-support"))]
    pub fn lose_post_quantum_key_for_tests(&self) {
        let mut live = self.live.write().expect("identity lock");
        let lost = std::mem::take(&mut live.signing_extra);
        live.secrets.retain(|s| !lost.contains(&s.id));
    }

    /// A mark of the suspension state: a counter bumped on every suspend
    /// and resume.
    pub fn signing_state_mark(&self) -> u64 {
        self.signing_state.load(std::sync::atomic::Ordering::SeqCst)
    }

    /// Record that the messaging listener was built at `mark` (taken before
    /// its secrets were read). Never moves backwards.
    pub fn note_listener_built(&self, mark: u64) {
        self.listener_built
            .fetch_max(mark, std::sync::atomic::Ordering::SeqCst);
    }

    /// Claim the listener rebuild a change of suspension state calls for:
    /// `Some` when signing was suspended or resumed since the listener was
    /// last built, and `outcome` (`None` for an error) is not one the caller
    /// rebuilds for anyway (that rebuild notes the mark itself). The
    /// listener shares the resolver the signing keys are withheld from, so
    /// the change already reached the connection; the rebuild forces a fresh
    /// mediator login, so after a revocation no session authenticated with
    /// the withdrawn key stays open.
    ///
    /// Compare-and-set: of two concurrent reloads only one gets the claim, so
    /// the listener is rebuilt once. A rebuild that fails gives the claim back
    /// ([`Self::release_listener_claim`]), and the next reload retries it.
    pub fn claim_listener_rebuild(&self, outcome: Option<&ReloadOutcome>) -> Option<ListenerClaim> {
        use std::sync::atomic::Ordering::SeqCst;
        if matches!(
            outcome,
            Some(
                ReloadOutcome::MetadataUpdated { .. }
                    | ReloadOutcome::Established { .. }
                    | ReloadOutcome::Rotated {
                        listener_changed: true,
                        ..
                    }
                    | ReloadOutcome::RotatedWithoutOverlap { .. }
                    | ReloadOutcome::KeySetChanged {
                        metadata_changed: true,
                        ..
                    }
            )
        ) {
            return None;
        }
        let claimed = self.signing_state_mark();
        let previous = self.listener_built.load(SeqCst);
        if previous >= claimed {
            return None;
        }
        self.listener_built
            .compare_exchange(previous, claimed, SeqCst, SeqCst)
            .ok()
            .map(|_| ListenerClaim { previous, claimed })
    }

    /// Give back a claim whose rebuild failed, unless a later build has
    /// moved the mark on since.
    pub fn release_listener_claim(&self, claim: ListenerClaim) {
        use std::sync::atomic::Ordering::SeqCst;
        let _ = self
            .listener_built
            .compare_exchange(claim.claimed, claim.previous, SeqCst, SeqCst);
    }

    /// Why signing is suspended, if it is.
    pub fn signing_suspension(&self) -> Option<String> {
        self.signing_suspended
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .as_ref()
            .map(|s| s.reason.clone())
    }

    /// Stop signing, for `reason`, read from a document at `version` (its
    /// did:webvh version number, when known): loudly, once per change of
    /// reason. The signing key also leaves the secrets resolver and every
    /// messaging profile built from [`Self::secrets`], so no TSP or DIDComm
    /// envelope is signed with it either.
    pub async fn suspend_signing(&self, reason: String, version: Option<u64>) {
        self.suspend(reason, version, SuspensionCause::Document)
            .await;
    }

    /// Stop signing because the DID log revokes this service's current
    /// `keys` (`"signing"`, `"key agreement"`), which are deleted from the
    /// secret store. Peers are refused `unavailable` and health reports
    /// degraded until the service moves on to a generation whose keys it all
    /// holds (`lift_outgoing_revocation`), or a new identity is
    /// imported and the service restarted: no document alone resumes it.
    pub async fn suspend_for_revocation(&self, keys: &[&str]) {
        self.suspend_revoked(keys, false).await;
    }

    /// [`Self::suspend_for_revocation`]; `halted`, another current key is
    /// refused by a halt, which takes a step of its own to end.
    async fn suspend_revoked(&self, keys: &[&str], halted: bool) {
        let clear = if halted {
            ", run `identity-clear-withdrawal` (the service has also halted)"
        } else {
            ""
        };
        let reason = format!(
            "the DID log revokes this service's current {} key; it is deleted. Import a new \
             identity (`import-secrets` with a bundle for keys the DID log lists){clear}, then \
             restart",
            keys.join(" and ")
        );
        let cause = SuspensionCause::Revoked {
            generation: self.current().id,
        };
        self.suspend(reason, None, cause).await;
    }

    /// Stop signing because a halt ([`super::key_pull`]) refused this
    /// service's current `keys` for good: kept in the secret store, never
    /// used. Suspended as for a revoked key: no document resumes it.
    pub async fn suspend_for_halt(&self, keys: &[&str]) {
        let reason = format!(
            "this service's current {} key was refused for good when the service halted (its \
             VTA context refused its keys); it is kept but never used. Import a fresh key set \
             the DID's document lists, run `identity-clear-withdrawal`, then restart",
            keys.join(" and ")
        );
        self.suspend(reason, None, SuspensionCause::UntilRestart)
            .await;
    }

    /// Stop signing because a DID document this service cannot verify marks
    /// its current `keys` revoked: kept in the secret store, never used until
    /// an operator lifts the suspension ([`super::revocation::lift_suspension`]).
    /// Suspended as for a revoked key: no document resumes it.
    pub async fn suspend_for_unverified(&self, keys: &[&str]) {
        let reason = format!(
            "a DID document this service cannot verify marks its current {} key revoked; it is \
             suspended: kept, never used. If that is false, correct the document, run \
             `identity-lift-suspension` with the service stopped, then restart. If it is true, \
             import a new key set, then restart",
            keys.join(" and ")
        );
        self.suspend(reason, None, SuspensionCause::UntilRestart)
            .await;
    }

    /// Hold the rotation lock: for a write of the secret store beside the
    /// live identity (the runtime key pull's install and withdrawal), which
    /// must not interleave with a reload's own write — the secret store has
    /// no compare-and-swap, and `set` replaces the whole blob.
    pub async fn rotation_guard(&self) -> tokio::sync::MutexGuard<'_, ()> {
        self.rotation.lock().await
    }

    /// Stop operating as this DID, for the rest of this process: signing is
    /// suspended as for a revoked current key (no document resumes it), and
    /// the messaging listener is stopped and never rebuilt
    /// ([`Self::withdrawn`]). The runtime key pull calls it when the VTA has
    /// said, by a refusal whose proof verifies against its DID, that the keys
    /// may not be used, and then drops every live key (`drop_all_live`);
    /// the held keys are destroyed only when the context was seen to hold
    /// the DID ([`super::key_pull`]).
    pub async fn withdraw(&self, reason: String) {
        self.withdrawn
            .store(true, std::sync::atomic::Ordering::SeqCst);
        self.suspend(reason, None, SuspensionCause::UntilRestart)
            .await;
    }

    /// Run `pull` for this identity: every reload from now on tells it which
    /// keys the DID document lists that are not held
    /// ([`super::key_pull::KeyPull::note_reload`]). Once; a second pull is
    /// ignored.
    pub fn attach_key_pull(&self, pull: Arc<super::key_pull::KeyPull>) {
        let _ = self.key_pull.set(pull);
    }

    /// The runtime key pull attached to this identity, if any.
    pub fn key_pull(&self) -> Option<&Arc<super::key_pull::KeyPull>> {
        self.key_pull.get()
    }

    /// Whether the service has stopped operating as its DID
    /// ([`Self::withdraw`]).
    pub fn withdrawn(&self) -> bool {
        self.withdrawn.load(std::sync::atomic::Ordering::SeqCst)
    }

    /// Whether a health probe may report this service healthy. Not while
    /// signing is suspended, whatever suspended it (a revoked key, or a DID
    /// document that lists another signing key), nor while the
    /// current key-agreement key is missing ([`Self::key_agreement_missing`]),
    /// nor while the DID document advertises a key the service does not hold
    /// ([`Self::coverage_gaps`]),
    /// nor when a `server_did` is configured (`did_configured`) but no
    /// identity loaded — after a revoked current key was deleted, a restart
    /// loads none, and that service must not read as healthy.
    pub fn healthy(identity: Option<&Self>, did_configured: bool) -> bool {
        match identity {
            Some(i) => {
                i.signing_suspension().is_none()
                    && !i.key_agreement_missing()
                    && i.coverage_gaps().is_empty()
            }
            None => !did_configured,
        }
    }

    /// What a readiness probe is told ([`super::probes::Operating`]): the
    /// condition of [`Self::healthy`], with the case in which the service can
    /// sign nothing at all kept apart from the others.
    pub fn operating(identity: Option<&Self>, did_configured: bool) -> super::probes::Operating {
        use super::probes::Operating;
        if Self::healthy(identity, did_configured) {
            Operating::Normally
        } else if identity.is_some_and(|i| !i.withdrawn() && i.signing_suspension().is_none()) {
            Operating::Degraded
        } else {
            Operating::CannotSign
        }
    }

    /// [`Self::operating`] as a readiness probe's check
    /// ([`super::probes::ReadinessProbe::with_identity`]).
    pub fn operating_check(
        identity: Option<Arc<Self>>,
        did_configured: bool,
    ) -> super::probes::IdentityCheck {
        Arc::new(move || Self::operating(identity.as_deref(), did_configured))
    }

    /// What is out of order with this identity, in words for an
    /// administrator: why signing is suspended, and each key the DID document
    /// lists that is not held. Empty when nothing is. Key ids only.
    pub fn out_of_order(&self) -> Vec<String> {
        let mut out: Vec<String> = self.signing_suspension().into_iter().collect();
        if self.key_agreement_missing() {
            out.push(format!(
                "no key is held for the current key-agreement key {}",
                self.current().ka_kid
            ));
        }
        out.extend(self.coverage_gaps());
        out
    }

    /// Whether no secret was loaded for the current key-agreement kid at
    /// load, and none has been since: nothing addressed to this service can
    /// be decrypted. Also when the key loaded under that kid is not the one
    /// the DID document gives for it, as after a restart onto a document
    /// changed before its keys arrived.
    pub fn key_agreement_missing(&self) -> bool {
        let current = self.current();
        let held = self.secret(&current.ka_kid);
        (self.ka_missing.load(std::sync::atomic::Ordering::SeqCst) && held.is_none())
            || self.ka_uncleared.load(std::sync::atomic::Ordering::SeqCst)
            || held.is_some_and(|ka| {
                !secret_matches_document(&ka, current.ka_public_multibase.as_deref())
            })
    }

    /// The newest version of its DID document this service has seen: the one it
    /// follows, or a later one that stopped it signing. An older document is
    /// not believed.
    pub(crate) fn seen_version(&self) -> Option<u64> {
        version_mark(
            &self.did,
            Some(&self.current()),
            self.document_suspension().as_ref(),
        )
    }

    /// The document whose suspension holds, alone or beside another cause, when
    /// its version is known.
    fn document_suspension(&self) -> Option<DocumentSuspension> {
        let held = self
            .signing_suspended
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        let held = held.as_ref()?;
        Some(DocumentSuspension {
            did: self.did.clone(),
            version: held.version?,
            reason: held.document.clone()?,
        })
    }

    /// Whether signing is suspended in a way no document resumes: a current
    /// key is revoked, refused for good by a halt, or suspended.
    pub fn suspended_for_revocation(&self) -> bool {
        self.signing_suspended
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .as_ref()
            .is_some_and(|s| s.cause.sticky())
    }

    async fn suspend(&self, reason: String, version: Option<u64>, cause: SuspensionCause) {
        {
            let mut held = self
                .signing_suspended
                .lock()
                .unwrap_or_else(|p| p.into_inner());
            // A suspension no document resumes is never replaced by a lesser
            // one, which is kept beside it: it holds once that one is lifted.
            if let Some(prev) = held.as_mut().filter(|s| s.cause.sticky())
                && !cause.sticky()
            {
                prev.version = prev.version.max(version);
                prev.document = Some(reason);
                return;
            }
            // One only a restart ends stays that.
            let cause = match held.as_ref().map(|s| s.cause) {
                Some(SuspensionCause::UntilRestart) => SuspensionCause::UntilRestart,
                _ => cause,
            };
            if held.as_ref().map(|s| s.reason.as_str()) != Some(reason.as_str()) {
                error!(
                    did = %self.did,
                    security_alert = true,
                    reason = %reason,
                    "SIGNING SUSPENDED: this service signs nothing, and every Trust Task is \
                     refused `unavailable`, until the reason is fixed"
                );
            }
            let first = held.is_none();
            // Never forget a newer document's suspension for an older one's.
            let version = match held.as_ref() {
                Some(prev) => prev.version.max(version),
                None => version,
            };
            let document = match cause {
                SuspensionCause::Document => Some(reason.clone()),
                _ => held.take().and_then(|prev| prev.document),
            };
            if first {
                self.signing_state
                    .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            }
            *held = Some(Suspension {
                reason,
                version,
                cause,
                document,
            });
        }
        for kid in self.signing_kids() {
            self.secrets_resolver.remove_secret(&kid).await;
        }
    }

    /// Sign again once the service has moved on from the generation whose
    /// revoked key suspended signing: the current one holds its signing and
    /// key-agreement keys and every other key the document advertises. A held
    /// key is never a revoked one (a reload drops those first). Lifts only
    /// that suspension: one a halt, an unverified document or a withdrawal
    /// made stays, as does one a document made before or since, which this puts
    /// back for [`Self::resume_signing`] to judge.
    async fn lift_outgoing_revocation(&self) {
        let current = self.current();
        let held = [&current.signing_kid, &current.ka_kid]
            .into_iter()
            .all(|kid| self.secret(kid).is_some());
        if !held || self.withdrawn() || !self.coverage_gaps().is_empty() {
            return;
        }
        {
            let mut suspended = self
                .signing_suspended
                .lock()
                .unwrap_or_else(|p| p.into_inner());
            let Some(suspension) = suspended.as_mut() else {
                return;
            };
            match suspension.cause {
                SuspensionCause::Revoked { generation } if generation != current.id => {}
                _ => return,
            }
            if let Some(reason) = suspension.document.clone() {
                suspension.reason = reason;
                suspension.cause = SuspensionCause::Document;
                return;
            }
            *suspended = None;
            self.signing_state
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        }
        self.resolve_signing_keys().await;
        info!(
            did = %self.did,
            generation = current.id,
            "signing resumed: the revoked key belonged to the generation just replaced, and \
             every key of the current one is held"
        );
    }

    /// Put the current generation's signing keys back in the resolver the
    /// messaging listener shares.
    async fn resolve_signing_keys(&self) {
        let signing: Vec<Secret> = self
            .signing_kids()
            .iter()
            .filter_map(|kid| self.secret(kid))
            .collect();
        resolve_unless_withdrawn(self, &signing).await;
    }

    /// The kids of every key the current generation signs with: its signing
    /// key and its post-quantum operational keys.
    pub(super) fn signing_kids(&self) -> Vec<String> {
        let live = self.live.read().expect("identity lock");
        std::iter::once(live.generations[0].signing_kid.clone())
            .chain(live.signing_extra.iter().cloned())
            .collect()
    }

    /// Sign again, on a document at `version` that lists the signing key —
    /// but only a document at least as new as the one that suspended signing.
    /// A document of unknown version (resolved over the network, which cannot
    /// show a truncated log) never resumes; a restart re-checks at boot.
    /// Returns whether signing is on afterwards.
    pub async fn resume_signing(&self, version: Option<u64>) -> bool {
        {
            let mut held = self
                .signing_suspended
                .lock()
                .unwrap_or_else(|p| p.into_inner());
            let Some(suspension) = held.as_ref() else {
                return true;
            };
            if suspension.cause.sticky() {
                warn!(
                    did = %self.did,
                    security_alert = true,
                    "signing stays suspended: a current key is revoked, or was refused for good \
                     by a halt; import a new identity and restart"
                );
                return false;
            }
            let newer = match (version, suspension.version) {
                (Some(v), Some(at)) => v >= at,
                (Some(_), None) => true,
                (None, _) => false,
            };
            if !newer {
                warn!(
                    did = %self.did,
                    document_version = ?version,
                    suspended_at = ?suspension.version,
                    "signing stays suspended: the document that lists the signing key is not \
                     known to be at least as new as the one that suspended it"
                );
                return false;
            }
            *held = None;
            self.signing_state
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        }
        self.resolve_signing_keys().await;
        info!(did = %self.did, "signing resumed: the DID document lists the signing key");
        true
    }

    /// The generation currently advertised by the DID document.
    pub fn current(&self) -> IdentityGeneration {
        // `load_identity` never constructs an empty generation list.
        self.live.read().expect("identity lock").generations[0].clone()
    }

    /// Every live generation, current first.
    pub fn generations(&self) -> Vec<IdentityGeneration> {
        self.live.read().expect("identity lock").generations.clone()
    }

    /// Key material for every live generation — the listener profile's secrets.
    /// None once the identity is withdrawn ([`Self::withdrawn`]): a reload
    /// that already held the rotation lock when the service stopped cannot
    /// put a key back into the resolver through it.
    pub fn secrets(&self) -> Vec<Secret> {
        if self.withdrawn() {
            return Vec::new();
        }
        let secrets = self.live.read().expect("identity lock").secrets.clone();
        if self.signing_suspension().is_none() {
            return secrets;
        }
        // Suspended: the signing keys are retired, so no profile carries them.
        let signing = self.signing_kids();
        secrets
            .into_iter()
            .filter(|s| !signing.contains(&s.id))
            .collect()
    }

    /// The live secret with key id `kid`, if any — one copy rather than
    /// every live key, for a caller that signs with a single key.
    pub fn secret(&self, kid: &str) -> Option<Secret> {
        let live = self.live.read().expect("identity lock");
        // A held-over key only decrypts: never handed out to sign.
        if live.is_held_over(kid) {
            return None;
        }
        live.secrets.iter().find(|s| s.id == kid).cloned()
    }

    /// The transports served: those of every live generation, as one the
    /// document stopped listing is served until the last generation that had
    /// it expires, less those the config turned off.
    pub fn protocols(&self) -> ProtocolSet {
        let policy = self.own_messaging.policy();
        let live = self
            .live
            .read()
            .expect("identity lock")
            .generations
            .iter()
            .fold(ProtocolSet::default(), |acc, g| acc.union(g.protocols));
        ProtocolSet {
            didcomm: live.didcomm && policy.didcomm != Some(false),
            tsp: live.tsp && policy.tsp != Some(false),
        }
    }

    /// Which transports the config allows, where the DID document disagrees,
    /// and what was refused for it.
    pub fn own_messaging(&self) -> &super::own_messaging::OwnMessaging {
        &self.own_messaging
    }

    /// What a health answer warns about, as codes with no detail: the DID
    /// document says something the config overrules. Not a reason to report
    /// the service degraded, which would take a working node out of service
    /// over a setting its operator chose.
    pub fn health_warnings(identity: Option<&Self>) -> Vec<&'static str> {
        identity
            .map(|i| i.own_messaging.disagreements())
            .unwrap_or_default()
            .iter()
            .map(super::own_messaging::Disagreement::code)
            .collect()
    }

    /// The mediator the live listener connects to.
    pub fn mediator_did(&self) -> Option<String> {
        self.current().mediator_did
    }

    /// What the DID document advertises that the service holds no key for:
    /// one line per missing key ([`Self::check_coverage`]). Empty when every
    /// advertised key is held.
    pub fn coverage_gaps(&self) -> Vec<String> {
        self.coverage_gaps
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clone()
    }

    /// Hold the live keys to what the DID document makes peers rely on
    /// (`required`, [`required_keys`]): every required kid must have a live
    /// secret, whose public key is the one the document gives for it (a
    /// secret under the kid with another key decrypts nothing sealed to it).
    /// A gap is never silent: health reports degraded
    /// ([`Self::healthy`]) and a security alert names each missing key and
    /// the fix, once per change. Recomputed whole, so a later call that finds
    /// the key loaded clears it.
    pub fn check_coverage(&self, required: &[RequiredKey]) {
        *self.advertised.lock().unwrap_or_else(|p| p.into_inner()) = required.to_vec();
        self.recheck_coverage();
    }

    /// [`Self::check_coverage`] against what the document last read
    /// advertises: after a change of the live keys that reads no document
    /// (an expiry sweep, an early retirement).
    pub fn recheck_coverage(&self) {
        let required = self
            .advertised
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clone();
        let gaps: Vec<String> = {
            let live = self.live.read().expect("identity lock");
            required
                .iter()
                .filter(|r| !live.secrets.iter().any(|s| covers(s, r)))
                .map(|r| format!("{} ({})", r.kid, r.why))
                .collect()
        };
        let mut held = self.coverage_gaps.lock().unwrap_or_else(|p| p.into_inner());
        if *held == gaps {
            return;
        }
        if gaps.is_empty() {
            info!(
                did = %self.did,
                "every key the DID document advertises is held again; coverage restored"
            );
        } else {
            error!(
                did = %self.did,
                security_alert = true,
                missing = ?gaps,
                "the DID document advertises key(s) this service does not hold: peers that rely \
                 on them cannot reach it, and health reports degraded. Import the identity's keys \
                 by role (`import-secrets` with the VTA's bundle for the current DID document), \
                 then publish the DID or restart; or publish a document that does not advertise \
                 them"
            );
        }
        *held = gaps;
    }

    /// The key ids TSP receive must be told to decrypt with beyond the keys
    /// the current DID document lists under `keyAgreement`: every held
    /// X25519 and `MLKEM768-X25519` key the document does not list — a
    /// retired generation's key and a held-over key in their grace period,
    /// and a staged key held ahead of the document that will publish it.
    /// Sorted, deduplicated.
    ///
    /// Read only from the live set, which holds no key that failed the
    /// revocation gate (`secrets_for`, `held_over_secrets`,
    /// `drop_revoked_live`): a revoked key is never named. Only kids of
    /// this service's own DID (`<did>#fragment`), as the SDK requires.
    pub fn tsp_decryption_kids(&self) -> Vec<String> {
        self.versioned_tsp_decryption_kids().1
    }

    /// [`Self::tsp_decryption_kids`] and its version, taken under the same
    /// read lock: a list with a higher version reflects a live set at least
    /// as new.
    fn versioned_tsp_decryption_kids(&self) -> (u64, Vec<String>) {
        use affinidi_tdk::secrets_resolver::secrets::KeyType;
        let live = self.live.read().expect("identity lock");
        let version = self
            .kids_version
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst)
            + 1;
        let listed: Vec<&str> = live.generations[0]
            .key_agreement_set
            .iter()
            .map(|m| m.kid.as_str())
            .chain(
                // A generation recorded before the set existed lists at
                // least its own key-agreement key.
                live.generations[0]
                    .key_agreement_set
                    .is_empty()
                    .then_some(live.generations[0].ka_kid.as_str()),
            )
            .collect();
        let own = format!("{}#", self.did);
        let mut kids: Vec<String> = live
            .secrets
            .iter()
            .filter(|s| matches!(s.get_key_type(), KeyType::X25519 | KeyType::MlKem768X25519))
            .filter(|s| s.id.starts_with(&own) && s.id.len() > own.len())
            .filter(|s| !listed.contains(&s.id.as_str()))
            .map(|s| s.id.clone())
            .collect();
        kids.sort();
        kids.dedup();
        (version, kids)
    }

    /// Register a listener connection, an ATM and the profile of this
    /// identity's DID on it, and name this identity's TSP decryption keys on
    /// it ([`Self::tsp_decryption_kids`]). Every later reload, rotation,
    /// expiry and revocation pushes the recomputed list to it
    /// ([`Self::apply_tsp_decryption_kids`]).
    ///
    /// The one entry point for a connection: the service's on-connect hook
    /// (`didcomm_profile::on_listener_connect`) calls it for every new
    /// listener ATM, after its websocket is open and before it receives
    /// anything. Cheap when the connection is already registered. Keyed by
    /// the profile's alias: the same alias on a new ATM (a restart, a
    /// rebuild) replaces the old entry and releases its ATM, but only while
    /// the incoming connection's transport is alive (a websocket connection
    /// state whose sender still runs), so a connection that has since closed
    /// cannot put its dead ATM back over the live one.
    ///
    /// Whether the connection is now registered with the current list named
    /// on it; false for a profile of another DID, a dead transport refused,
    /// or a connection that takes no list.
    pub async fn attach_messaging(
        &self,
        atm: &affinidi_messaging_sdk::ATM,
        profile: &affinidi_messaging_sdk::profiles::ATMProfile,
    ) -> bool {
        // `register_connection`'s precondition: only this identity's own
        // connections are ever registered.
        if profile.inner.did != self.did {
            return false;
        }
        if let Some(target) = self.registered(profile) {
            return self.settled(&target).await;
        }
        let alive = transport_alive(profile).await;
        self.register_connection(atm, profile, alive).await
    }

    /// The entry registered under `profile`'s alias, if it is `profile`'s
    /// connection. Possibly still tentative: see [`Self::settled`].
    fn registered(
        &self,
        profile: &affinidi_messaging_sdk::profiles::ATMProfile,
    ) -> Option<MessagingTarget> {
        self.messaging
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .get(&profile.inner.alias)
            .filter(|t| t.is(profile))
            .cloned()
    }

    /// Whether `target` is registered with a list named on it: waits for
    /// any push in flight on it, the registering one included, so an entry
    /// whose first push is still running, or failed and was rolled back,
    /// never reads as registered. A registration holds the connection's
    /// `pushed` lock from before it publishes the entry until its push has
    /// succeeded or its rollback is done, and `pushed` is 0 until a push has
    /// succeeded. Still the entry under its alias, checked under that lock:
    /// a rolled-back target another push reached afterwards is not.
    async fn settled(&self, target: &MessagingTarget) -> bool {
        let pushed = target.pushed.lock().await;
        *pushed > 0
            && self
                .messaging
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .get(&target.profile.inner.alias)
                .is_some_and(|t| Arc::ptr_eq(&t.pushed, &target.pushed))
    }

    /// [`Self::attach_messaging`], with whether the incoming connection's
    /// transport is alive already known. A first registration under an alias
    /// needs no proof of life; replacing another connection does. If the
    /// incoming connection takes no list (its profile is gone), the entry it
    /// displaced is put back. Whether the connection is now registered with
    /// the list named.
    ///
    /// # Precondition
    ///
    /// `profile` is a profile of this identity's own DID. Its only caller,
    /// [`Self::attach_messaging`], refuses any other before calling this (as
    /// does `didcomm_profile::on_listener_connect` before that); the entry
    /// names this identity's own held keys on the connection, so it must be
    /// one of this identity's own listeners.
    async fn register_connection(
        &self,
        atm: &affinidi_messaging_sdk::ATM,
        profile: &affinidi_messaging_sdk::profiles::ATMProfile,
        alive: bool,
    ) -> bool {
        self.register_connection_with(
            atm,
            profile,
            alive,
            async |target: &MessagingTarget, pushed: &mut u64| {
                self.push_locked(target, pushed).await
            },
        )
        .await
    }

    /// [`Self::register_connection`], with the first push given: the seam a
    /// test uses to hold a registration's push open.
    ///
    /// A caller reports true only once a push for the registration has
    /// succeeded. The registering caller takes the new connection's `pushed`
    /// lock before it publishes the entry, and keeps it through the push
    /// and, when the push fails, through the rollback. A concurrent caller
    /// for the same connection finds the entry and waits on that lock
    /// ([`Self::settled`]): true once the push has landed, false once it has
    /// failed and the entry is gone.
    async fn register_connection_with(
        &self,
        atm: &affinidi_messaging_sdk::ATM,
        profile: &affinidi_messaging_sdk::profiles::ATMProfile,
        alive: bool,
        push: impl AsyncFnOnce(&MessagingTarget, &mut u64) -> bool,
    ) -> bool {
        debug_assert_eq!(
            profile.inner.did, self.did,
            "register_connection takes only this identity's own connections"
        );
        let target = MessagingTarget {
            atm: atm.clone(),
            profile: profile.clone(),
            pushed: Arc::new(tokio::sync::Mutex::new(0)),
        };
        // Uncontended: nothing else can reach this connection's lock yet.
        let mut pushed = target.pushed.clone().lock_owned().await;
        let displaced = {
            let mut targets = self.messaging.lock().unwrap_or_else(|p| p.into_inner());
            match targets.get(&profile.inner.alias) {
                Some(t) if t.is(profile) => Err(t.clone()),
                Some(_) if !alive => {
                    debug!(
                        did = %self.did,
                        alias = %profile.inner.alias,
                        "a connection whose transport is not alive does not replace the \
                         registered one"
                    );
                    return false;
                }
                _ => Ok(targets.insert(profile.inner.alias.clone(), target.clone())),
            }
        };
        let displaced = match displaced {
            Ok(displaced) => displaced,
            // Registered by another caller: registered once its push lands.
            Err(registered) => {
                drop(pushed);
                return self.settled(&registered).await;
            }
        };
        if push(&target, &mut *pushed).await {
            return true;
        }
        // Rolled back while still holding the connection's lock, so a caller
        // waiting on it finds the entry gone, never a tentative one.
        {
            let mut targets = self.messaging.lock().unwrap_or_else(|p| p.into_inner());
            if targets
                .get(&profile.inner.alias)
                .is_some_and(|t| t.is(profile))
            {
                match displaced {
                    Some(previous) => {
                        targets.insert(profile.inner.alias.clone(), previous);
                    }
                    None => {
                        targets.remove(&profile.inner.alias);
                    }
                }
            }
        }
        drop(pushed);
        false
    }

    /// Name the recomputed TSP decryption keys ([`Self::tsp_decryption_kids`])
    /// on every listener connection registered, an empty list when none is
    /// held. Called after every reload, rotation, expiry sweep and revocation
    /// enforcement, so a key that left the live set (expired, retired early,
    /// revoked) stops being named at once. A connection whose profile is gone
    /// is forgotten.
    pub async fn apply_tsp_decryption_kids(&self) {
        let targets: Vec<MessagingTarget> = self
            .messaging
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .values()
            .cloned()
            .collect();
        for target in &targets {
            if !self.push_tsp_decryption_kids(target).await {
                self.forget_target(target);
            }
        }
    }

    /// Forget the listener connection registered under `alias`: its service
    /// has stopped, and its ATM is released.
    pub fn forget_connection(&self, alias: &str) {
        self.messaging
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .remove(alias);
    }

    /// The aliases of the registered listener connections.
    pub fn messaging_aliases(&self) -> Vec<String> {
        self.messaging
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .keys()
            .cloned()
            .collect()
    }

    /// Name the current list on `target`: computed while holding the
    /// connection's own lock, and set only if newer than the last list it
    /// took, so a push that computed earlier never lands over one that
    /// computed later. Whether the connection still takes lists (false: its
    /// profile is gone).
    async fn push_tsp_decryption_kids(&self, target: &MessagingTarget) -> bool {
        let mut pushed = target.pushed.lock().await;
        self.push_locked(target, &mut pushed).await
    }

    /// [`Self::push_tsp_decryption_kids`], with the connection's `pushed`
    /// lock already held by the caller (`pushed` is its value).
    async fn push_locked(&self, target: &MessagingTarget, pushed: &mut u64) -> bool {
        let (version, kids) = self.versioned_tsp_decryption_kids();
        if version <= *pushed {
            return true;
        }
        let named = kids.len();
        match target
            .atm
            .profile_set_tsp_decryption_kids(&target.profile, kids)
            .await
        {
            Ok(()) => {
                *pushed = version;
                debug!(did = %self.did, named, "TSP decryption keys named");
                true
            }
            Err(e) => {
                debug!(
                    did = %self.did,
                    "a listener connection no longer takes TSP decryption keys ({e}); forgotten"
                );
                false
            }
        }
    }

    /// Forget `target`, unless its alias has been registered again since on
    /// another connection.
    fn forget_target(&self, target: &MessagingTarget) {
        let mut targets = self.messaging.lock().unwrap_or_else(|p| p.into_inner());
        if targets
            .get(&target.profile.inner.alias)
            .is_some_and(|t| t.is(&target.profile))
        {
            targets.remove(&target.profile.inner.alias);
        }
    }

    /// Make the secrets resolver hold exactly the keys [`Self::secrets`]
    /// gives (the live set, less the signing keys while suspended): remove
    /// every kid in `previously` (what the live set held before a change)
    /// that is no longer there, and insert the rest. The listener shares this
    /// resolver, so the running connection decrypts and signs with the new
    /// set at once, on the same websocket.
    async fn resync_resolver(&self, previously: &[String]) {
        let now = self.secrets();
        for kid in previously {
            if !now.iter().any(|s| &s.id == kid) {
                self.secrets_resolver.remove_secret(kid).await;
            }
        }
        for secret in now {
            self.secrets_resolver.insert(secret).await;
        }
    }

    /// The kids the live set holds now.
    fn live_kids(&self) -> Vec<String> {
        self.live
            .read()
            .expect("identity lock")
            .secrets
            .iter()
            .map(|s| s.id.clone())
            .collect()
    }

    /// [`Self::from_signing_secret`] with a freshly generated Ed25519 key named
    /// `{did}#key-1`. For tests that need a service able to sign as `did`
    /// without anything resolving the key.
    pub async fn generated_for(did: &str) -> Result<Arc<Self>, AppError> {
        let mut secret = Secret::generate_ed25519(None, None);
        secret.id = format!("{did}#key-1");
        Self::from_signing_secret(did, secret).await
    }

    /// An identity with one generation whose signing key is `secret` (its `id`
    /// is the signing kid). For tests and tools that need a service able to
    /// sign — e.g. a `did:key` service DID — without a published DID log.
    /// Carries no key-agreement key, so it cannot back a DIDComm listener.
    pub async fn from_signing_secret(did: &str, secret: Secret) -> Result<Arc<Self>, AppError> {
        let did_resolver = DIDCacheClient::new(
            DIDCacheConfigBuilder::default()
                .with_cache_ttl(DID_CACHE_TTL_SECS)
                .build(),
        )
        .await
        .map_err(|e| AppError::Internal(format!("DID cache: {e}")))?;
        let (secrets_resolver, _handle) = ThreadedSecretsResolver::new(None).await;
        let generation = IdentityGeneration {
            id: 0,
            did: did.to_string(),
            signing_kid: secret.id.clone(),
            ka_kid: String::new(),
            ka_public_multibase: None,
            signing_public_multibase: None,
            key_roles: false,
            doc_version: None,
            older_log_accepted: None,
            key_agreement_set: Vec::new(),
            pq_signing_set: Vec::new(),
            mediator_did: None,
            protocols: ProtocolSet::default(),
            created_at: now_epoch(),
            retired_at: None,
            expires_at: None,
        };
        Ok(Arc::new(Self {
            did: did.to_string(),
            did_resolver,
            secrets_resolver: Arc::new(secrets_resolver),
            scid_floors: None,
            live: RwLock::new(LiveSet::plain(vec![generation], vec![secret])),
            rotation: tokio::sync::Mutex::new(()),
            signing_suspended: std::sync::Mutex::new(None),
            signing_state: std::sync::atomic::AtomicU64::new(0),
            listener_built: std::sync::atomic::AtomicU64::new(0),
            ka_missing: std::sync::atomic::AtomicBool::new(false),
            ka_uncleared: std::sync::atomic::AtomicBool::new(false),
            coverage_gaps: std::sync::Mutex::new(Vec::new()),
            advertised: std::sync::Mutex::new(Vec::new()),
            messaging: std::sync::Mutex::new(Default::default()),
            kids_version: std::sync::atomic::AtomicU64::new(0),
            withdrawn: std::sync::atomic::AtomicBool::new(false),
            key_pull: std::sync::OnceLock::new(),
            own_messaging: Default::default(),
            own_posture: super::own_posture::OwnPosture::classical(),
            proof_set_peers: Default::default(),
        }))
    }

    /// [`Self::from_signing_secret`] plus a key-agreement secret and a
    /// mediator, for integration tests that drive a **real** DIDComm listener
    /// (e.g. against `affinidi-messaging-test-mediator`) rather than resolving
    /// a published DID document.
    ///
    /// `from_signing_secret`'s "carries no key-agreement key" limitation is
    /// exactly what this lifts: `signing_secret.id` and `ka_secret.id` become
    /// the generation's `signing_kid`/`ka_kid` as-is, so callers minting a
    /// `did:peer` (whose secrets already carry the right `#key-N` ids) can
    /// pass them straight through. Both secrets are inserted into the
    /// identity's own `secrets_resolver` — [`load_identity`] does the same for
    /// every live generation's secrets — so a real `DIDCommService` listener
    /// build from this identity can actually unpack inbound messages.
    ///
    /// No document is resolved or trusted here: `ka_public_multibase` is
    /// `None`, `protocols` and `mediator_did` are exactly what the caller
    /// passes, and nothing is persisted. Gated behind `test-support` (like
    /// other test-only crate surface, e.g.
    /// `TransportBoundVerifier::record_deactivation_verdict`) so a downstream
    /// integration test can reach it too.
    #[cfg(any(test, feature = "test-support"))]
    pub async fn for_didcomm_test(
        did: &str,
        signing_secret: Secret,
        ka_secret: Secret,
        mediator_did: &str,
        protocols: ProtocolSet,
    ) -> Result<Arc<Self>, AppError> {
        let did_resolver = DIDCacheClient::new(
            DIDCacheConfigBuilder::default()
                .with_cache_ttl(DID_CACHE_TTL_SECS)
                .build(),
        )
        .await
        .map_err(|e| AppError::Internal(format!("DID cache: {e}")))?;
        let (secrets_resolver, _handle) = ThreadedSecretsResolver::new(None).await;
        secrets_resolver.insert(signing_secret.clone()).await;
        secrets_resolver.insert(ka_secret.clone()).await;
        let generation = IdentityGeneration {
            id: 0,
            did: did.to_string(),
            signing_kid: signing_secret.id.clone(),
            ka_kid: ka_secret.id.clone(),
            ka_public_multibase: None,
            signing_public_multibase: None,
            key_roles: false,
            doc_version: None,
            older_log_accepted: None,
            key_agreement_set: Vec::new(),
            pq_signing_set: Vec::new(),
            mediator_did: Some(mediator_did.to_string()),
            protocols,
            created_at: now_epoch(),
            retired_at: None,
            expires_at: None,
        };
        Ok(Arc::new(Self {
            did: did.to_string(),
            did_resolver,
            secrets_resolver: Arc::new(secrets_resolver),
            scid_floors: None,
            live: RwLock::new(LiveSet::plain(
                vec![generation],
                vec![signing_secret, ka_secret],
            )),
            rotation: tokio::sync::Mutex::new(()),
            signing_suspended: std::sync::Mutex::new(None),
            signing_state: std::sync::atomic::AtomicU64::new(0),
            listener_built: std::sync::atomic::AtomicU64::new(0),
            ka_missing: std::sync::atomic::AtomicBool::new(false),
            ka_uncleared: std::sync::atomic::AtomicBool::new(false),
            coverage_gaps: std::sync::Mutex::new(Vec::new()),
            advertised: std::sync::Mutex::new(Vec::new()),
            messaging: std::sync::Mutex::new(Default::default()),
            kids_version: std::sync::atomic::AtomicU64::new(0),
            withdrawn: std::sync::atomic::AtomicBool::new(false),
            key_pull: std::sync::OnceLock::new(),
            own_messaging: Default::default(),
            own_posture: super::own_posture::OwnPosture::classical(),
            proof_set_peers: Default::default(),
        }))
    }
}

/// Extract the mnemonic (the slot the DID is *stored* under) from a `did:webvh`
/// DID string.
///
/// - `did:webvh:{SCID}:{host}:{path:components}` → `path/components`
/// - `did:webvh:{SCID}:{host}` → `.well-known`
///
/// The second case is the root DID, and it is not an edge case — it is the
/// canonical shape for a service that owns its domain. `.well-known` is where
/// its document is *stored* (and served from), but it is not part of the
/// identifier: did:webvh maps the pathless form to `/.well-known/did.jsonl`
/// implicitly. This is the inverse of [`crate::did::build_did_document`].
///
/// Used to answer "is the DID that was just published *our own*?" — the question
/// that gates the rotation trigger. Returning `None` for a root DID would make
/// that gate reject every publish, and rotation would silently never fire on the
/// most common deployment shape there is.
pub fn mnemonic_from_did(did: &str) -> Option<String> {
    let rest = did.strip_prefix("did:webvh:")?;
    // Skip the SCID. What's left is `{host}` or `{host}:{path…}` — the host
    // carries any port `%3A`-encoded, so it never contains a bare colon itself.
    let after_scid = rest.split_once(':')?.1;
    if after_scid.is_empty() {
        return None;
    }

    match after_scid.split_once(':') {
        Some((_host, path)) if !path.is_empty() => Some(path.replace(':', "/")),
        // Pathless (or a trailing colon): the root DID, stored at `.well-known`.
        _ => Some(".well-known".to_string()),
    }
}

/// Whether `log`, found at `did`'s path ([`mnemonic_from_did`]), is another
/// DID's log: its current entry names a different DID. The path holds only
/// the path segments, so two root DIDs (or two DIDs with one path) on
/// different hosts, or with different SCIDs, share it; a log is `did`'s only
/// when the DID it names is `did`, SCID and host included.
///
/// A log whose DID cannot be read is not reported as another's: it is held
/// as `did`'s and unreadable, which refuses, and is never a reason to
/// resolve instead.
pub fn is_another_dids_log(log: &str, did: &str) -> bool {
    let did = did.split('#').next().unwrap_or(did);
    crate::did_ops::extract_did_id(log).is_some_and(|named| named != did)
}

// ---------------------------------------------------------------------------
// Resolving our own document
// ---------------------------------------------------------------------------

/// What the DID document currently says about the service's own identity.
///
/// The public keys are carried alongside the kids because they are what makes
/// the half-rotation guard real: `Secret::from_multibase(key, Some(kid))` merely
/// *tags* a private key with a kid, it does not check that the key is the one
/// the document advertises under it. Without comparing derived public keys, a
/// rotation would happily install a generation whose "secret" cannot decrypt
/// anything addressed to it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedIdentityDoc {
    pub signing_kid: String,
    pub ka_kid: String,
    /// `publicKeyMultibase` advertised for `ka_kid`, if the document exposes it.
    pub ka_public_multibase: Option<String>,
    /// `publicKeyMultibase` advertised for `signing_kid`, if the document
    /// exposes it: what the stored signing key is checked against
    /// ([`signing_secret_matches`]), so a key-role identity never signs with
    /// a key its document does not list for that role.
    pub signing_public_multibase: Option<String>,
    /// Whether the document separates its keys by role (key assurance level
    /// 2 or 3: [`separates_keys_by_role`]).
    pub separates_keys_by_role: bool,
    /// The did:webvh version number of the log entry the document came from,
    /// when known (the locally hosted log); `None` for a document resolved
    /// over the network, whose log cannot be seen.
    pub version: Option<u64>,
    /// The keys of every verification method the document marks `revoked`
    /// (CID 1.0; the VTA marks a key revoked for compromise, CONVENTIONS
    /// §9.1) — over every entry of the log when it was read from a local
    /// log. Refused at every use, decryption included: never loaded, held
    /// over or given a grace period. Revoked, or only suspended when the
    /// DID's history is not validated ([`RevokedSet::in_document`]).
    pub revoked: RevokedSet,
    /// [`IdentityGeneration::key_agreement_set`], as this document gives it.
    pub key_agreement_set: Vec<MethodRef>,
    /// [`IdentityGeneration::pq_signing_set`], as this document gives it.
    pub pq_signing_set: Vec<MethodRef>,
    /// What the document says about reaching the service over messaging.
    pub messaging: super::own_messaging::ListedMessaging,
    /// The keys this document makes peers rely on beyond the X25519 key
    /// (which `ka_kid` names): what [`ServiceIdentity::check_coverage`]
    /// requires the service to hold ([`required_keys`]).
    pub required: Vec<RequiredKey>,
    /// The document's effective cryptographic posture; `None` when it does
    /// not parse as a DID document.
    pub posture: Option<affinidi_did_common::posture::CryptoPosture>,
}

/// Extract the identity's kids from a locally-stored `did.jsonl`, without the
/// network.
///
/// The server hosts its own DID, so its store is authoritative — and at cold
/// boot the public URL (often behind a load balancer that hasn't yet marked
/// this instance healthy) 502s, before the HTTP listener is even up. Reading
/// the validated current document from the local log avoids that round-trip.
/// Returns `None` when the
/// log doesn't parse or has no auth/keyAgreement, so the caller falls back to
/// the network path.
pub fn resolve_identity_doc_from_log(did: &str, log_content: &str) -> Option<ResolvedIdentityDoc> {
    resolve_from_log(did, log_content, &[])
}

/// [`resolve_identity_doc_from_log`], with the keys in `behind` put behind the
/// others the document lists ([`super::key_order`]).
fn resolve_from_log(
    did: &str,
    log_content: &str,
    behind: &[MethodRef],
) -> Option<ResolvedIdentityDoc> {
    let state = super::identity_rotate::load_validated_state(log_content).ok()?;
    let last = state.log_entries().last()?;
    let mut current = last.log_entry.get_state().clone();
    super::key_order::apply(did, &mut current, behind);
    let mut resolved = kids_from_document(did, &current)?;
    resolved.version = version_number(last.log_entry.get_version_id());
    // A key once revoked stays revoked, though a later entry drops its method.
    // The log validated, whatever DID it is read for.
    resolved
        .revoked
        .union(&RevokedSet::in_validated_log(&state));
    debug!(
        did = did,
        signing = %resolved.signing_kid,
        key_agreement = %resolved.ka_kid,
        "resolved own DID document from the local log (no network)"
    );
    Some(resolved)
}

/// The version number of a did:webvh `versionId` (`<n>-<hash>`).
pub fn version_number(version_id: &str) -> Option<u64> {
    version_id.split_once('-')?.0.parse().ok()
}

/// Pure kid extraction from a DID document JSON — the shape `build_did_document`
/// emits (`authentication`/`keyAgreement` are arrays of bare kid strings, and
/// `publicKeyMultibase` is a flat property on the verification method). Split
/// out so the mapping is unit-tested without a validated log, as
/// for any other document. Returns `None` when the document has
/// neither relationship, so the caller falls back to the network path.
pub fn kids_from_document(did: &str, current: &serde_json::Value) -> Option<ResolvedIdentityDoc> {
    match kids_from_document_checked(did, current) {
        Ok(resolved) => resolved,
        Err(reason) => {
            warn!(did = did, "own DID document: {reason}");
            None
        }
    }
}

/// [`kids_from_document`], with the reason a document that names keys is
/// refused (`vta_sdk::node_keys::NodeKeyIds::from_document`'s own refusal —
/// a key-role document with no operational key, or one only an attestation
/// key fills), for a caller that reports it. `Ok(None)`: the document lists
/// neither relationship.
pub fn kids_from_document_checked(
    did: &str,
    current: &serde_json::Value,
) -> Result<Option<ResolvedIdentityDoc>, String> {
    use vta_sdk::node_keys::{NodeKeyError, NodeKeyIds};
    if current.get("authentication").is_none() && current.get("keyAgreement").is_none() {
        return Ok(None);
    }
    // By relationship and role (VTI-KEY-150): at key assurance level 2 or 3
    // the key that signs this service's Trust Tasks is its `operational` key
    // (VTI-KEY-081), whichever `authentication` entry is listed first; and its
    // key agreement key is its `messaging` key. A level-1 document gives its
    // first `authentication` and `keyAgreement` entries, as before.
    //
    // TODO(VTI): `NodeKeyIds::from_document`'s fallbacks for a key-role
    // document (to `authentication[0]` / `keyAgreement[0]` when a role is
    // absent) are being tightened in vta-sdk; this follows whatever it
    // returns rather than re-implementing the rule here. The signing key
    // itself is held to the document regardless ([`signing_secret_matches`]).
    let (signing_kid, ka_kid) = match NodeKeyIds::from_document(did, current) {
        Ok(ids) => (
            ed25519_operational_kid(did, current).unwrap_or(ids.authentication),
            x25519_messaging_kid(did, current).or(ids.key_agreement),
        ),
        // A document that lists only key agreement still names that key.
        Err(NodeKeyError::NoSigningKey(_)) => (format!("{did}#key-0"), None),
        // Key roles with no operational key: nothing here may sign operational
        // material, and an attestation key never does (VTI-KEY-081). Refused
        // rather than guessed, so the caller keeps its stored generation.
        Err(e) => return Err(e.to_string()),
    };
    let ka_kid = ka_kid.unwrap_or_else(|| format!("{did}#key-1"));
    let method_of = |kid: &str| method_of(did, current, kid);
    // The key-agreement key counts only if the document lists it for
    // `keyAgreement`: a messaging key the document does not publish for key
    // agreement gives nothing to check against.
    let ka_public_multibase = if relationship_lists(did, current, "keyAgreement", &ka_kid) {
        method_public_multibase(did, current, &ka_kid)
    } else {
        None
    };
    // The signing key counts only if the document lists it for
    // `authentication`: a guessed `#key-0` that is merely a verification
    // method gives nothing to check against, and so refuses.
    let authenticates = relationship_lists(did, current, "authentication", &signing_kid);
    let signing_public_multibase = if authenticates {
        method_of(&signing_kid).and_then(ed25519_multikey_of)
    } else {
        None
    };
    Ok(Some(ResolvedIdentityDoc {
        ka_public_multibase,
        signing_public_multibase,
        separates_keys_by_role: separates_keys_by_role(current),
        version: None,
        revoked: RevokedSet::in_document(Some(did), Some(current)),
        key_agreement_set: key_agreement_set(did, current),
        pq_signing_set: pq_signing_set(did, current),
        required: required_keys(did, current),
        posture: super::own_posture::effective_posture(current),
        messaging: super::own_messaging::ListedMessaging::from_document(current),
        signing_kid,
        ka_kid,
    }))
}

/// The `accept` profile a DIDComm service publishes to receive the hybrid
/// ML-KEM envelope.
const PQ_HYBRID_ACCEPT: &str = "didcomm/v2;env=pq-hybrid";

/// The ids `document` lists under `relationship`, absolute, in document
/// order (a reference or an embedded method's `id`).
fn relationship_ids(did: &str, document: &serde_json::Value, relationship: &str) -> Vec<String> {
    document
        .get(relationship)
        .and_then(|v| v.as_array())
        .into_iter()
        .flatten()
        .filter_map(|e| {
            e.as_str()
                .or_else(|| e.get("id").and_then(|i| i.as_str()))
                .map(|id| absolute_kid(did, id))
        })
        .collect()
}

/// The method `kid` of `document`, listed under `verificationMethod` or
/// embedded in `relationship`.
fn listed_method<'a>(
    did: &str,
    document: &'a serde_json::Value,
    relationship: &str,
    kid: &str,
) -> Option<&'a serde_json::Value> {
    method_of(did, document, kid).or_else(|| {
        document
            .get(relationship)
            .and_then(|v| v.as_array())?
            .iter()
            .filter(|e| e.is_object())
            .find(|e| {
                e.get("id")
                    .and_then(|i| i.as_str())
                    .is_some_and(|id| absolute_kid(did, id) == kid)
            })
    })
}

/// [`MethodRef`]s of the methods `document` lists under `relationship` that
/// `keep` admits (by the method's key type, when its `publicKeyMultibase`
/// names one), sorted by kid.
fn method_refs(
    did: &str,
    document: &serde_json::Value,
    relationship: &str,
    keep: impl Fn(Option<vta_sdk::keys::KeyType>) -> bool,
) -> Vec<MethodRef> {
    let mut out = method_refs_in_order(did, document, relationship, keep);
    out.sort();
    out.dedup();
    out
}

/// [`method_refs`] of every kind, in document order.
pub(crate) fn listed_in_order(
    did: &str,
    document: &serde_json::Value,
    relationship: &str,
) -> Vec<MethodRef> {
    method_refs_in_order(did, document, relationship, |_| true)
}

fn method_refs_in_order(
    did: &str,
    document: &serde_json::Value,
    relationship: &str,
    keep: impl Fn(Option<vta_sdk::keys::KeyType>) -> bool,
) -> Vec<MethodRef> {
    relationship_ids(did, document, relationship)
        .into_iter()
        .filter_map(|kid| {
            let public = listed_method(did, document, relationship, &kid)
                .and_then(|m| m.get("publicKeyMultibase"))
                .and_then(|v| v.as_str())
                .map(str::to_string);
            let key_type = public
                .as_deref()
                .and_then(vta_sdk::keys::KeyType::from_public_multibase);
            keep(key_type).then_some(MethodRef {
                kid,
                public_multibase: public,
            })
        })
        .collect()
}

/// Every method `document` lists under `keyAgreement`
/// ([`IdentityGeneration::key_agreement_set`]).
pub(crate) fn key_agreement_set(did: &str, document: &serde_json::Value) -> Vec<MethodRef> {
    method_refs(did, document, "keyAgreement", |_| true)
}

/// The ML-DSA methods `document` lists under `authentication` — at key
/// assurance level 2 or 3 only those it binds to `operational`, never an
/// attestation key ([`IdentityGeneration::pq_signing_set`]).
pub(crate) fn pq_signing_set(did: &str, document: &serde_json::Value) -> Vec<MethodRef> {
    use vta_sdk::keys::KeyType;
    operational_set(did, document, |t| {
        matches!(
            t,
            Some(KeyType::MlDsa44 | KeyType::MlDsa65 | KeyType::MlDsa87)
        )
    })
}

/// [`pq_signing_set`] for the Ed25519 methods.
pub(crate) fn ed25519_signing_set(did: &str, document: &serde_json::Value) -> Vec<MethodRef> {
    operational_set(did, document, |t| {
        matches!(t, Some(vta_sdk::keys::KeyType::Ed25519))
    })
}

/// Every method the document lists to sign operational messages with, whatever
/// its algorithm.
pub(crate) fn signing_set(did: &str, document: &serde_json::Value) -> Vec<MethodRef> {
    operational_set(did, document, |_| true)
}

/// The methods of a kind `document` lists under `authentication`, only those
/// bound to `operational` where it has key roles.
fn operational_set(
    did: &str,
    document: &serde_json::Value,
    kind: impl Fn(Option<vta_sdk::keys::KeyType>) -> bool,
) -> Vec<MethodRef> {
    let roles = document.get("keyRoles").is_some_and(|r| r.is_object());
    let operational = role_members(did, document, "operational");
    method_refs_in_order(did, document, "authentication", kind)
        .into_iter()
        .filter(|m| !roles || operational.contains(&m.kid))
        .collect()
}

/// Whether the method `kid` (under `relationship`) is marked `revoked`.
fn method_revoked(did: &str, document: &serde_json::Value, relationship: &str, kid: &str) -> bool {
    listed_method(did, document, relationship, kid)
        .and_then(|m| m.get("revoked"))
        .is_some_and(|r| !r.is_null())
}

/// Whether `profile`'s transport is alive: it has a websocket connection
/// state, and the task that sends it still runs (the watch's sender is not
/// gone). What a connection must show to replace another registered under the
/// same alias ([`ServiceIdentity::attach_messaging`]).
async fn transport_alive(profile: &affinidi_messaging_sdk::profiles::ATMProfile) -> bool {
    profile
        .connection_state()
        .await
        .is_some_and(|state| state.has_changed().is_ok())
}

/// Whether the live `secret` covers `required`: the same kid, and, when the
/// document gives the public key, the same key (compared as
/// [`super::revocation::same_multikey`] compares them, as `pq_signing_keys` does).
fn covers(secret: &Secret, required: &RequiredKey) -> bool {
    secret.id == required.kid
        && required.public_multibase.as_deref().is_none_or(|listed| {
            secret
                .get_public_keymultibase()
                .is_ok_and(|held| super::revocation::same_multikey(&held, listed))
        })
}

/// The keys `document` makes peers rely on beyond the X25519 key, which the
/// service must hold to serve what it advertises:
///
/// - every ML-KEM-1024 `keyAgreement` key, when a `DIDCommMessaging` service
///   accepts `didcomm/v2;env=pq-hybrid` (a sender then seals to it);
/// - for every `TSPTransport` service, the key it names as its
///   `encryptionKey`, or, when it names none, the first `MLKEM768-X25519`
///   `keyAgreement` key (the one a sender picks, ahead of any X25519 key);
/// - when the document has a `TSPTransport` service, every ML-DSA-65
///   operational key it lists under `authentication`.
///
/// Only what the messaging SDK uses is required. TSP is the one transport
/// that signs with a post-quantum key, and it signs hybrid with ML-DSA-65
/// only (affinidi-messaging-sdk 0.60, `own_tsp_keys`); an ML-DSA-44 or -87
/// operational key is loaded if listed but signs nothing the service sends,
/// so its absence leaves no peer unable to reach or verify the service.
///
/// A method the document marks revoked is never required: it is refused at
/// every use. Deduplicated by kid, first reason kept.
pub fn required_keys(did: &str, document: &serde_json::Value) -> Vec<RequiredKey> {
    use vta_sdk::keys::KeyType;
    let mut out: Vec<RequiredKey> = Vec::new();
    let mut require = |kid: String, relationship: &str, why: &'static str| {
        if !method_revoked(did, document, "keyAgreement", &kid)
            && !method_revoked(did, document, "authentication", &kid)
            && !out.iter().any(|r| r.kid == kid)
        {
            let public_multibase = listed_method(did, document, relationship, &kid)
                .and_then(|m| m.get("publicKeyMultibase"))
                .and_then(|v| v.as_str())
                .map(str::to_string);
            out.push(RequiredKey {
                kid,
                public_multibase,
                why,
            });
        }
    };
    let services: Vec<&serde_json::Value> = document
        .get("service")
        .and_then(|v| v.as_array())
        .into_iter()
        .flatten()
        .collect();
    let has_type = |service: &serde_json::Value, wanted: &str| match service.get("type") {
        Some(serde_json::Value::String(t)) => t == wanted,
        Some(serde_json::Value::Array(ts)) => ts.iter().any(|t| t.as_str() == Some(wanted)),
        _ => false,
    };
    let key_agreement: Vec<(String, Option<KeyType>)> =
        relationship_ids(did, document, "keyAgreement")
            .into_iter()
            .map(|kid| {
                let key_type = listed_method(did, document, "keyAgreement", &kid)
                    .and_then(|m| m.get("publicKeyMultibase"))
                    .and_then(|v| v.as_str())
                    .and_then(KeyType::from_public_multibase);
                (kid, key_type)
            })
            .collect();

    let accepts_pq_hybrid = services
        .iter()
        .filter(|s| has_type(s, "DIDCommMessaging"))
        .any(|s| accepts(s.get("serviceEndpoint"), PQ_HYBRID_ACCEPT));
    if accepts_pq_hybrid {
        for (kid, key_type) in &key_agreement {
            if *key_type == Some(KeyType::MlKem1024) {
                require(
                    kid.clone(),
                    "keyAgreement",
                    "the DIDCommMessaging service accepts didcomm/v2;env=pq-hybrid, so senders \
                     seal to this ML-KEM-1024 key",
                );
            }
        }
    }

    let tsp_services: Vec<&&serde_json::Value> = services
        .iter()
        .filter(|s| has_type(s, "TSPTransport"))
        .collect();
    for tsp in &tsp_services {
        match tsp.get("encryptionKey").and_then(|v| v.as_str()) {
            Some(named) => require(
                absolute_kid(did, named),
                "keyAgreement",
                "a TSPTransport service names it as its encryptionKey, so TSP senders seal to it",
            ),
            None => {
                if let Some((kid, _)) = key_agreement
                    .iter()
                    .find(|(_, t)| *t == Some(KeyType::MlKem768X25519))
                {
                    require(
                        kid.clone(),
                        "keyAgreement",
                        "it is the first MLKEM768-X25519 keyAgreement key, which TSP senders \
                         seal to",
                    );
                }
            }
        }
    }

    if !tsp_services.is_empty() {
        // The first only: the one that signs. While a key is replaced the
        // document lists the other as well, for its readers.
        let signs = pq_signing_set(did, document).into_iter().find(|m| {
            m.public_multibase
                .as_deref()
                .and_then(KeyType::from_public_multibase)
                == Some(KeyType::MlDsa65)
        });
        if let Some(method) = signs {
            require(
                method.kid,
                "authentication",
                "it is the ML-DSA-65 operational key TSP signs with, hybrid with Ed25519",
            );
        }
    }
    out
}

/// Whether a `serviceEndpoint` (a string, an object or an array of either)
/// lists `profile` in an `accept`.
fn accepts(endpoint: Option<&serde_json::Value>, profile: &str) -> bool {
    match endpoint {
        Some(serde_json::Value::Array(items)) => items.iter().any(|i| accepts(Some(i), profile)),
        Some(serde_json::Value::Object(map)) => map
            .get("accept")
            .and_then(|a| a.as_array())
            .is_some_and(|a| a.iter().any(|p| p.as_str() == Some(profile))),
        _ => false,
    }
}

/// The public keys of every key the identity holds live (in its secrets
/// resolver), whatever the secret store says: what a withdrawal remembers as
/// revoked beside what the store holds.
pub(crate) fn live_public_keys(identity: &ServiceIdentity) -> RevokedSet {
    let live = identity.live.read().expect("identity lock");
    let mut set = RevokedSet::from_keys(
        live.secrets
            .iter()
            .filter_map(|s| s.get_public_keymultibase().ok()),
    );
    set.add(live.current_extra.iter().filter_map(|k| {
        k.to_secret()
            .ok()
            .and_then(|s| s.get_public_keymultibase().ok())
    }));
    set
}

/// Drop every key the identity holds live — from the live set and from the
/// secrets resolver the listener shares — whatever the secret store holds:
/// a withdrawal ([`super::key_pull`]) leaves nothing that decrypts or signs.
/// Every retired generation goes too; a mediator drain sees the withdrawal
/// and stops (`own_mediator`).
/// Returns how many keys were dropped.
pub(crate) async fn drop_all_live(identity: &ServiceIdentity) -> usize {
    let doomed: Vec<String> = {
        let mut live = identity.live.write().expect("identity lock");
        let doomed = live.secrets.iter().map(|s| s.id.clone()).collect();
        live.secrets.clear();
        live.held_over.clear();
        live.signing_extra.clear();
        live.current_extra.clear();
        // Only the current generation stays: the identity is never without
        // one.
        live.generations.truncate(1);
        doomed
    };
    for kid in &doomed {
        identity.secrets_resolver.remove_secret(kid).await;
    }
    identity
        .signing_state
        .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    doomed.len()
}

/// Drop every live key a document marks revoked — from the live set, the
/// held-over keys, the current generation's extras and the resolver, which
/// the listener shares, so the running connection stops using them at once.
/// Returns how many keys went.
pub(crate) async fn drop_revoked_live(identity: &ServiceIdentity, revoked: &RevokedSet) -> usize {
    if revoked.is_empty() {
        return 0;
    }
    let doomed: Vec<String> = {
        let mut live = identity.live.write().expect("identity lock");
        let doomed: Vec<String> = live
            .secrets
            .iter()
            .filter(|s| revoked.contains_secret(s))
            .map(|s| s.id.clone())
            .collect();
        live.secrets.retain(|s| !doomed.contains(&s.id));
        live.held_over.retain(|(k, _)| !doomed.contains(k));
        live.signing_extra.retain(|k| !doomed.contains(k));
        live.current_extra
            .retain(|k| !k.to_secret().is_ok_and(|s| revoked.contains_secret(&s)));
        doomed
    };
    for kid in &doomed {
        identity.secrets_resolver.remove_secret(kid).await;
    }
    if !doomed.is_empty() {
        warn!(
            did = %identity.did,
            security_alert = true,
            dropped = doomed.len(),
            "key(s) this service held are revoked or suspended; they no longer decrypt"
        );
        identity
            .signing_state
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    }
    doomed.len()
}

/// The first Ed25519 key a key-role document binds to `operational`, when it
/// binds more than one algorithm there (an Ed25519 key and its ML-DSA
/// sibling, at a hybrid posture): the key this service signs its Trust Tasks
/// with, since those proofs are `eddsa-jcs-2022`. `None` for a document
/// without key roles, or whose operational keys include no readable Ed25519
/// key (the caller then keeps `NodeKeyIds`' choice, and the signing check
/// refuses a key it cannot match).
fn ed25519_operational_kid(did: &str, document: &serde_json::Value) -> Option<String> {
    let operational = role_members(did, document, "operational");
    if operational.len() < 2 {
        return None;
    }
    operational.into_iter().find(|kid| {
        method_of(did, document, kid)
            .is_some_and(|vm| ed25519_multikey_of(vm).is_some_and(|mk| mk.starts_with("z6Mk")))
    })
}

/// The first X25519 key a key-role document binds to `messaging`, when it
/// binds more than one algorithm there (an X25519 key and its ML-KEM
/// sibling): the key DIDComm and TSP agree keys with. `None` otherwise.
fn x25519_messaging_kid(did: &str, document: &serde_json::Value) -> Option<String> {
    let messaging = role_members(did, document, "messaging");
    if messaging.len() < 2 {
        return None;
    }
    messaging.into_iter().find(|kid| {
        method_public_multibase(did, document, kid).is_some_and(|mk| mk.starts_with("z6LS"))
    })
}

/// Whether `document` lists `kid` under the verification relationship
/// `relationship` (by reference or embedded).
fn relationship_lists(
    did: &str,
    document: &serde_json::Value,
    relationship: &str,
    kid: &str,
) -> bool {
    document
        .get(relationship)
        .and_then(|a| a.as_array())
        .is_some_and(|a| {
            a.iter().any(|k| {
                k.as_str()
                    .or_else(|| k.get("id").and_then(|i| i.as_str()))
                    .is_some_and(|id| id == kid || absolute_kid(did, id) == kid)
            })
        })
}

/// The `publicKeyMultibase` `document` gives the verification method `kid`.
pub(crate) fn method_public_multibase(
    did: &str,
    document: &serde_json::Value,
    kid: &str,
) -> Option<String> {
    method_of(did, document, kid)
        .and_then(|vm| vm.get("publicKeyMultibase"))
        .and_then(|v| v.as_str())
        .map(str::to_string)
}

/// The absolute ids of the keys `document` binds to the key role `role`
/// (`keyRoles.<role>`), in document order. Empty without key roles.
pub(crate) fn role_members(did: &str, document: &serde_json::Value, role: &str) -> Vec<String> {
    document
        .get("keyRoles")
        .and_then(|r| r.get(role))
        .and_then(|v| v.as_array())
        .into_iter()
        .flatten()
        .filter_map(|e| {
            e.as_str()
                .or_else(|| e.get("id").and_then(|i| i.as_str()))
                .map(|id| absolute_kid(did, id))
        })
        .collect()
}

/// The verification method of `document` whose id is `kid` (absolute or
/// relative in the document).
fn method_of<'a>(
    did: &str,
    document: &'a serde_json::Value,
    kid: &str,
) -> Option<&'a serde_json::Value> {
    document
        .get("verificationMethod")
        .and_then(|v| v.as_array())
        .and_then(|vms| {
            vms.iter().find(|vm| {
                vm.get("id")
                    .and_then(|i| i.as_str())
                    .is_some_and(|id| id == kid || absolute_kid(did, id) == kid)
            })
        })
}

/// An Ed25519 verification method's public key as a `z6Mk…` multikey, read
/// from `publicKeyMultibase` or an Ed25519 OKP `publicKeyJwk`. `None` for any
/// other form, which no signing key is ever checked against as a pass.
pub fn ed25519_multikey_of(method: &serde_json::Value) -> Option<String> {
    if let Some(multibase) = method.get("publicKeyMultibase").and_then(|v| v.as_str()) {
        return Some(multibase.to_string());
    }
    let jwk = method.get("publicKeyJwk")?;
    if jwk.get("kty").and_then(|v| v.as_str()) != Some("OKP")
        || jwk.get("crv").and_then(|v| v.as_str()) != Some("Ed25519")
        || jwk.get("d").is_some()
    {
        return None;
    }
    use base64::Engine;
    let x = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(jwk.get("x")?.as_str()?)
        .ok()?;
    if x.len() != 32 {
        return None;
    }
    let mut prefixed = vec![0xed, 0x01];
    prefixed.extend_from_slice(&x);
    Some(multibase::encode(multibase::Base::Base58Btc, prefixed))
}

/// A verification-method id as an absolute DID URL: a relative `#fragment`
/// is joined to `did`.
pub(crate) fn absolute_kid(did: &str, id: &str) -> String {
    if id.starts_with('#') {
        format!("{did}{id}")
    } else {
        id.to_string()
    }
}

/// The signing and key-agreement private keys (multibase) a VTA secrets
/// bundle holds for this service's identity, picked **by role and `key_id`**,
/// never by position.
///
/// With the identity's DID document: the key it lists for authentication — a
/// key-role document's `operational` key (VTI-KEY-081,
/// `DidSecretsBundle::trust_task_signing_key_for`) — and the key it lists for
/// key agreement (`messaging`, else `keyAgreement[0]`), each matched to a
/// bundle entry by `key_id`. A bundle missing either is refused rather than
/// another key taken in its place.
///
/// Without the document (an offline import): the bundle's lead Ed25519 key,
/// which a VTA-built bundle puts first for exactly this
/// (`lead_with_trust_task_signing_key`), and its first X25519 key. Boot and
/// every identity reload then hold the stored signing key to the document
/// ([`signing_secret_matches`]), so a wrong pick is refused, never used.
pub fn identity_keys_from_bundle(
    bundle: &vta_sdk::did_secrets::DidSecretsBundle,
    document: Option<&serde_json::Value>,
) -> Result<(String, String), String> {
    use vta_sdk::keys::KeyType;
    let Some(document) = document else {
        let signing = bundle
            .trust_task_signing_key()
            .ok_or("the secrets bundle holds no Ed25519 signing key")?;
        let ka = bundle
            .secrets
            .iter()
            .find(|e| matches!(e.key_type, KeyType::X25519))
            .ok_or("the secrets bundle holds no X25519 key agreement key")?;
        return Ok((
            signing.private_key_multibase.clone(),
            ka.private_key_multibase.clone(),
        ));
    };
    let did = bundle.did.as_str();
    let resolved = kids_from_document(did, document).ok_or(
        "the identity's DID document names no operational (authentication) key to sign with",
    )?;
    let signing = bundle
        .secrets
        .iter()
        .find(|e| {
            matches!(e.key_type, KeyType::Ed25519)
                && (e.key_id == resolved.signing_kid
                    || absolute_kid(did, &e.key_id) == resolved.signing_kid)
        })
        .ok_or_else(|| {
            format!(
                "the secrets bundle does not hold {}, the key the DID document lists for signing",
                resolved.signing_kid
            )
        })?;
    let ka = bundle
        .secrets
        .iter()
        .find(|e| {
            matches!(e.key_type, KeyType::X25519)
                && (e.key_id == resolved.ka_kid || absolute_kid(did, &e.key_id) == resolved.ka_kid)
        })
        .ok_or_else(|| {
            format!(
                "the secrets bundle does not hold {}, the key the DID document lists for key \
                 agreement",
                resolved.ka_kid
            )
        })?;
    Ok((
        signing.private_key_multibase.clone(),
        ka.private_key_multibase.clone(),
    ))
}

/// Every operational and messaging key a VTA secrets bundle holds for this
/// service's identity, each under its absolute kid, for
/// [`ServerSecrets::operating_keys`].
///
/// The role is the one `document` (the identity's current DID document, when
/// known) binds the key to; a key it binds to `attestation` or `update` is
/// refused — those never leave the VTA (VTI-KEY-110 – 113), and a bundle
/// carrying one is not installed. A key the document does not bind (a level-1
/// document, or the keys of a raise the local document does not show yet)
/// takes the role its algorithm serves. Every key must decode as the key type
/// it declares, or the whole bundle is refused.
pub fn operating_keys_from_bundle(
    bundle: &vta_sdk::did_secrets::DidSecretsBundle,
    document: Option<&serde_json::Value>,
) -> Result<Vec<super::secret_store::OperatingKey>, String> {
    use super::secret_store::{OperatingKey, OperatingKeyRole};
    let did = bundle.did.as_str();
    let bound = |role: &str| {
        document
            .map(|d| role_members(did, d, role))
            .unwrap_or_default()
    };
    let (operational, messaging) = (bound("operational"), bound("messaging"));
    let vta_only: Vec<String> = ["attestation", "update"]
        .into_iter()
        .flat_map(&bound)
        .collect();
    let mut out: Vec<OperatingKey> = Vec::new();
    for entry in &bundle.secrets {
        let kid = absolute_kid(did, &entry.key_id);
        if vta_only.contains(&kid) {
            return Err(format!(
                "the secrets bundle carries {kid}, which the DID document binds to a role whose \
                 keys never leave the VTA (attestation, update); refusing to install it"
            ));
        }
        if out.iter().any(|k| k.kid == kid) {
            continue;
        }
        let role = if operational.contains(&kid) {
            OperatingKeyRole::Operational
        } else if messaging.contains(&kid) {
            OperatingKeyRole::Messaging
        } else {
            OperatingKeyRole::of_key_type(&entry.key_type)
        };
        let key = OperatingKey {
            kid,
            role,
            key_type: entry.key_type.clone(),
            private: entry.private_key_multibase.clone(),
        };
        key.to_secret()
            .map_err(|e| format!("a key in the secrets bundle cannot be decoded: {e}"))?;
        out.push(key);
    }
    Ok(out)
}

/// The keys of a key-role integration's provisioning bundle
/// ([`vta_sdk::sealed_transfer::template_bootstrap::RoleKeyMaterial`]), each
/// under its kid with the role the VTA tagged it with, for
/// [`ServerSecrets::operating_keys`]. Refuses a role other than `operational`
/// and `messaging` (VTI-VTA-033) and a key that does not decode.
pub fn operating_keys_from_role_keys(
    material: &vta_sdk::sealed_transfer::template_bootstrap::RoleKeyMaterial,
) -> Result<Vec<super::secret_store::OperatingKey>, String> {
    use super::secret_store::{OperatingKey, OperatingKeyRole};
    material.check_deliverable()?;
    material
        .keys
        .iter()
        .map(|k| {
            let role = match k.role.as_str() {
                "operational" => OperatingKeyRole::Operational,
                "messaging" => OperatingKeyRole::Messaging,
                other => {
                    return Err(format!(
                        "the bundle carries a `{other}` key ({}); refusing to install it",
                        k.key_id
                    ));
                }
            };
            let key = OperatingKey {
                kid: absolute_kid(&material.did, &k.key_id),
                role,
                key_type: k.key_type.clone(),
                private: k.private_zeroizing().to_string(),
            };
            key.to_secret()
                .map_err(|e| format!("a role key cannot be decoded: {e}"))?;
            Ok(key)
        })
        .collect()
}

/// Whether a DID document separates its keys by role: key assurance level 2
/// or 3 (VTI-KEY-194), declared by `keyAssurance` or shown by `keyRoles`.
///
/// Such a service signs its Trust Tasks with its `operational` key only
/// (VTI-KEY-081), and so serves no exchange whose steps it would sign for
/// `assertionMethod` (VTI-KEY-087). A `keyAssurance` member that cannot be
/// read is treated as level 2: refusing the attested exchange is the safe
/// reading of a document whose level is unknown.
pub fn separates_keys_by_role(document: &serde_json::Value) -> bool {
    use vta_sdk::key_assurance::{KeyAssuranceLevel, read_declaration};
    if document.get("keyRoles").is_some_and(|r| r.is_object()) {
        return true;
    }
    match read_declaration(document) {
        Ok(declared) => declared.level != KeyAssuranceLevel::SingleKey,
        Err(_) => true,
    }
}

/// The service's own current DID document: from its locally hosted log when
/// this store holds it (authoritative, and no network; a log at its path
/// naming another DID is not it), else read from the network.
/// `None` when neither answers.
pub async fn own_document(
    store: &Store,
    did: &str,
    did_resolver: &DIDCacheClient,
) -> Option<serde_json::Value> {
    own_document_versioned(store, did, did_resolver)
        .await
        .map(|(document, _)| document)
}

/// [`own_document`], with the version its verified history gives it: the
/// number of the log entry for a `did:webvh`, hosted here or not, and the
/// sequence number of the key event log for a `did:webs`
/// ([`super::proven_document`]). `None`: nothing proves how old it is. So for
/// a document served in place of a local log that cannot be read.
///
/// During a change of the service's keys, those not to be used are behind the
/// others it lists (`key_order`).
pub async fn own_document_versioned(
    store: &Store,
    did: &str,
    did_resolver: &DIDCacheClient,
) -> Option<(serde_json::Value, Option<u64>)> {
    let (mut document, version) = own_document_as_published(store, did, did_resolver).await?;
    super::key_order::apply(did, &mut document, &keys_behind(store, did).await);
    Some((document, version))
}

/// The listed keys not to be used ([`super::key_order`]). When that cannot be
/// read, the document's own order stands: a key it names first and the service
/// does not hold signs nothing.
async fn keys_behind(store: &Store, did: &str) -> Vec<MethodRef> {
    super::key_order::load(store, did)
        .await
        .unwrap_or_else(|e| {
            warn!(did, "{e}; the order of the DID document stands");
            Vec::new()
        })
}

/// [`own_document_versioned`] in the order it is published: what others read,
/// and the messaging client, which picks the key it sends with from it.
pub(crate) async fn own_document_as_published(
    store: &Store,
    did: &str,
    did_resolver: &DIDCacheClient,
) -> Option<(serde_json::Value, Option<u64>)> {
    match read_own_log(store, did).await {
        OwnLog::NotHosted => {
            // A record that cannot be read is taken as one: the reading that
            // trusts less.
            let mark = recorded_version(store, did).await.unwrap_or_else(|e| {
                warn!(did, "the DID document version seen cannot be read: {e}");
                Some(0)
            });
            network_document(did, did_resolver, mark).await
        }
        OwnLog::Hosted(log) => match log_document(&log) {
            Some(current) => Some(current),
            None => resolved_document(did, did_resolver)
                .await
                .map(|d| (d, None)),
        },
        OwnLog::Unreadable(_) => resolved_document(did, did_resolver)
            .await
            .map(|d| (d, None)),
    }
}

/// The newest version of `did`'s own document this service has seen, whether
/// it followed that document or refused it.
async fn recorded_version(store: &Store, did: &str) -> Result<Option<u64>, AppError> {
    let identity_ks = store.keyspace(KS_IDENTITY)?;
    let generations = load_generations_strict(&identity_ks, now_epoch()).await?;
    let suspended_by: Option<DocumentSuspension> = identity_ks
        .get(KEY_SUSPENDED_BY.as_bytes().to_vec())
        .await?;
    Ok(version_mark(
        did,
        generations.first(),
        suspended_by.as_ref(),
    ))
}

/// [`recorded_version`] from the records it is in.
fn version_mark(
    did: &str,
    current: Option<&IdentityGeneration>,
    suspended_by: Option<&DocumentSuspension>,
) -> Option<u64> {
    let followed = current.filter(|g| g.did == did).and_then(|g| g.doc_version);
    followed.max(suspended_by.filter(|s| s.did == did).map(|s| s.version))
}

/// The current document of a did:webvh `log`, and its number; `None` when the
/// log does not validate.
fn log_document(log: &str) -> Option<(serde_json::Value, Option<u64>)> {
    let state = super::identity_rotate::load_validated_state(log).ok()?;
    let last = state.log_entries().last()?;
    Some((
        last.log_entry.get_state().clone(),
        version_number(last.log_entry.get_version_id()),
    ))
}

/// The document of a DID this store does not host, with its version where the
/// DID method proves one. Where it should and the history cannot be read, what
/// the resolver answers, with no version — unless a version was seen before
/// (`mark`): whoever keeps the history back can serve an older document in its
/// place, so nothing is read.
async fn network_document(
    did: &str,
    did_resolver: &DIDCacheClient,
    mark: Option<u64>,
) -> Option<(serde_json::Value, Option<u64>)> {
    match super::proven_document::read(did).await {
        Ok(Some(proven)) => return Some((proven.document, Some(proven.version))),
        Ok(None) => {}
        Err(e) if mark.is_some() => {
            warn!(
                did,
                "the history of this service's DID could not be read ({e}): it keeps the keys \
                 and the mediator it has, as no other answer proves that it is not older than \
                 the version already seen"
            );
            return None;
        }
        Err(e) => debug!(did, "the DID's history could not be read: {e}"),
    }
    resolved_document(did, did_resolver)
        .await
        .map(|d| (d, None))
}

async fn resolved_document(did: &str, did_resolver: &DIDCacheClient) -> Option<serde_json::Value> {
    let doc = match did_resolver.resolve(did).await {
        Ok(response) => response.doc,
        Err(e) => {
            warn!(did, "failed to resolve DID document: {e}");
            return None;
        }
    };
    serde_json::to_value(&doc).ok()
}

/// The cache time (`ttl`, seconds) the current entry of `did`'s own log states;
/// `None` when it states none, or the store holds no readable log for it.
pub(crate) async fn own_log_ttl(store: &Store, did: &str) -> Option<u64> {
    let OwnLog::Hosted(log) = read_own_log(store, did).await else {
        return None;
    };
    let state = super::identity_rotate::load_validated_state(&log).ok()?;
    let ttl = state.log_entries().last()?.validated_parameters.ttl?;
    Some(ttl.into())
}

/// Whether this store's copy of `did`'s own log ends deactivated:
/// `Ok(false)` when the store hosts no log for it (a resolved document comes
/// through the resolver, which refuses a deactivated `did:webvh` outright),
/// and an error when it hosts one that cannot be read or does not validate —
/// never a fall back to the network.
pub async fn own_log_deactivated(store: &Store, did: &str) -> Result<bool, String> {
    let log = match read_own_log(store, did).await {
        OwnLog::NotHosted => return Ok(false),
        OwnLog::Unreadable(e) => return Err(e),
        OwnLog::Hosted(log) => log,
    };
    let state = super::identity_rotate::load_validated_state(&log)
        .map_err(|e| format!("the hosted log does not validate: {e}"))?;
    let last = state
        .log_entries()
        .last()
        .ok_or("the hosted log has no entries")?;
    Ok(last.validated_parameters.deactivated == Some(true))
}

/// Put `secrets` into the identity's resolver unless it is withdrawn. A
/// withdrawal landing between the check and the inserts is caught by the
/// check after them, which takes them out again: `withdraw` sets the flag
/// before [`unresolve_live`] runs, and these keys may not be in the live set
/// that it reads yet.
async fn resolve_unless_withdrawn(identity: &ServiceIdentity, secrets: &[Secret]) {
    resolve_unless_withdrawn_then(identity, secrets, async {}).await;
}

/// [`resolve_unless_withdrawn`], awaiting `between` after the inserts and
/// before the second check: where a test lands a withdrawal.
async fn resolve_unless_withdrawn_then(
    identity: &ServiceIdentity,
    secrets: &[Secret],
    between: impl std::future::Future<Output = ()>,
) {
    if identity.withdrawn() {
        return;
    }
    for secret in secrets {
        identity.secrets_resolver.insert(secret.clone()).await;
    }
    between.await;
    if identity.withdrawn() {
        for secret in secrets {
            identity.secrets_resolver.remove_secret(&secret.id).await;
        }
    }
}

/// Every live key out of the secrets resolver the listener shares, without
/// the rotation lock, so a stop takes effect before waiting on a reload; the
/// live set is cleared under the lock after ([`drop_all_live`]).
pub(crate) async fn unresolve_live(identity: &ServiceIdentity) -> usize {
    let kids: Vec<String> = identity
        .live
        .read()
        .expect("identity lock")
        .secrets
        .iter()
        .map(|s| s.id.clone())
        .collect();
    for kid in &kids {
        identity.secrets_resolver.remove_secret(kid).await;
    }
    kids.len()
}

/// Whether this store holds a log for `did` at all, readable or not.
async fn hosts_own_log(store: &Store, did: &str) -> bool {
    !matches!(read_own_log(store, did).await, OwnLog::NotHosted)
}

/// This store's copy of the service's own DID log.
#[derive(Debug)]
enum OwnLog {
    /// No log for this DID here (or not a DID this service could host, or
    /// the log at its path names another DID: [`is_another_dids_log`]).
    NotHosted,
    Hosted(String),
    /// Present but unreadable — a store error, or not UTF-8. Never handed to
    /// the network in its place.
    Unreadable(String),
}

async fn read_own_log(store: &Store, did: &str) -> OwnLog {
    let Some(mnemonic) = mnemonic_from_did(did) else {
        return OwnLog::NotHosted;
    };
    let dids_ks = match store.keyspace(super::store::KS_DIDS) {
        Ok(ks) => ks,
        Err(e) => return OwnLog::Unreadable(format!("the DID keyspace could not be opened: {e}")),
    };
    match dids_ks
        .get_raw(crate::did_ops::content_log_key(&mnemonic))
        .await
    {
        Ok(None) => OwnLog::NotHosted,
        Ok(Some(bytes)) => match String::from_utf8(bytes) {
            Ok(log) if is_another_dids_log(&log, did) => OwnLog::NotHosted,
            Ok(log) => OwnLog::Hosted(log),
            Err(_) => OwnLog::Unreadable("the DID log is not UTF-8".into()),
        },
        Err(e) => OwnLog::Unreadable(format!("the DID log could not be read: {e}")),
    }
}

/// The boot rules for the service's own hosted log, beside
/// [`reload_service_identity`]'s: a hosted log that cannot be read, or names
/// no key this service may sign with, never falls back to the network; and a
/// log older than the newest version recorded for this DID (a restore from
/// an older backup, a replaced data directory, or tampering) is not adopted —
/// it may list a key since retired. Both refuse to start.
/// `identity-accept-older-log` resets the mark deliberately.
fn screen_boot_log(
    did: &str,
    own_log: &OwnLog,
    stored: Option<&IdentityGeneration>,
    behind: &[MethodRef],
) -> Result<Option<ResolvedIdentityDoc>, String> {
    let log = match own_log {
        OwnLog::NotHosted => return Ok(None),
        OwnLog::Unreadable(why) => {
            return Err(format!(
                "this service hosts its own DID log but cannot read it ({why}); refusing to \
                 start rather than trust a network copy"
            ));
        }
        OwnLog::Hosted(log) => log,
    };
    let Some(doc) = resolve_from_log(did, log, behind) else {
        return Err(
            "this service hosts its own DID log but it does not validate, or names no \
                    key this service may sign with; refusing to start rather than trust a \
                    network copy"
                .into(),
        );
    };
    let mark = stored.filter(|g| g.did == did).and_then(|g| g.doc_version);
    if let (Some(v), Some(m)) = (doc.version, mark)
        && v < m
    {
        return Err(format!(
            "the local DID log is at version {v}, older than version {m} this service has \
             already seen (restored from an older backup?). It may list a key since retired, \
             so it is not adopted. If the older log is intended, run `identity-accept-older-log` \
             with the service stopped, then start it"
        ));
    }
    Ok(Some(doc))
}

/// The boot rule for a document read from the network, beside
/// [`screen_boot_log`]'s: one older than the newest version recorded for this
/// DID is not used, and the service starts on what it recorded. A web host or
/// a cache serving an old version is no reason to stop, nor to go back to the
/// keys and the mediator it names. What it marks revoked is revoked all the
/// same.
///
/// An error is why the document stops signing: it is current and names no key
/// this service may sign with.
fn screen_boot_document(
    did: &str,
    document: &serde_json::Value,
    version: Option<u64>,
    mark: Option<u64>,
) -> (Result<Option<ResolvedIdentityDoc>, String>, RevokedSet) {
    let stated = RevokedSet::in_document(Some(did), Some(document));
    if let (Some(v), Some(m)) = (version, mark)
        && v < m
    {
        error!(
            did = did,
            security_alert = true,
            "the DID document read is version {v}, older than version {m} this service has \
             already seen: it is not used, and the service starts on the keys and the mediator \
             it recorded. {}",
            publish_past(m)
        );
        return (Ok(None), stated);
    }
    let resolved = match kids_from_document(did, document) {
        Some(mut doc) => {
            doc.version = version;
            Ok(Some(doc))
        }
        None => Err(NO_SIGNING_KEY.to_string()),
    };
    (resolved, stated)
}

/// Why a document that names no key for this service stops it signing.
const NO_SIGNING_KEY: &str = "the DID document was read but names no key this service may sign \
                              with (key roles with no operational key)";

/// The way out for a service hosted elsewhere whose DID document went back:
/// nothing on the service resets the version, as nobody there can tell a
/// deliberate change from an old copy.
fn publish_past(mark: u64) -> String {
    format!("If the older document is the intended one, publish it again as a version past {mark}")
}

/// Record `version` of the DID document as seen, before anything can refuse the
/// start: the version before it, put back, is then refused. Whether it is
/// recorded; `stored` has it either way.
async fn raise_version_mark(
    store: &Store,
    identity_ks: &KeyspaceHandle,
    did: &str,
    stored: &mut [IdentityGeneration],
    version: Option<u64>,
) -> bool {
    let Some(current) = stored
        .first_mut()
        .filter(|g| g.did == did && version > g.doc_version)
    else {
        return true;
    };
    current.doc_version = version;
    match save_current_generation(store, identity_ks, current).await {
        Ok(()) => true,
        Err(e) => {
            error!(
                did = did,
                security_alert = true,
                "the version of the DID document read cannot be recorded ({e}): a restart would \
                 not refuse an older one put back"
            );
            false
        }
    }
}

/// Record that a document of a known `version` stopped this service signing, for
/// the next start.
async fn record_suspension(
    identity_ks: &KeyspaceHandle,
    did: &str,
    version: Option<u64>,
    reason: &str,
) {
    let Some(version) = version else { return };
    let held = DocumentSuspension {
        did: did.to_string(),
        version,
        reason: reason.to_string(),
    };
    if let Err(e) = identity_ks
        .insert(KEY_SUSPENDED_BY.as_bytes().to_vec(), &held)
        .await
    {
        error!(
            did = did,
            security_alert = true,
            "that a DID document retired the signing key cannot be recorded ({e}): an older \
             document put back could make the service sign with it"
        );
    }
}

/// `identity-accept-older-log`: deliberately accept a local log older than
/// the newest version recorded for the service's own DID, resetting the mark
/// to the log's version. Offline (the service stopped). Returns the previous
/// mark and the new one.
pub async fn accept_older_local_log(store: &Store, did: &str) -> Result<(u64, u64), String> {
    let log = match read_own_log(store, did).await {
        OwnLog::Hosted(log) => log,
        OwnLog::NotHosted => {
            return Err("this store does not host the service's own DID log".into());
        }
        OwnLog::Unreadable(why) => return Err(format!("the local DID log cannot be read: {why}")),
    };
    let version = resolve_identity_doc_from_log(did, &log)
        .and_then(|doc| doc.version)
        .ok_or("the local DID log does not validate, or names no key this service may sign with")?;
    let identity_ks = store.keyspace(KS_IDENTITY).map_err(|e| e.to_string())?;
    let generations = load_generations_strict(&identity_ks, now_epoch())
        .await
        .map_err(|e| e.to_string())?;
    let Some(mut current) = generations.into_iter().next().filter(|g| g.did == did) else {
        return Err("no identity generation is recorded for this DID; nothing to accept".into());
    };
    let previous = match current.doc_version {
        Some(m) if m > version => m,
        _ => {
            return Err(format!(
                "the local DID log (version {version}) is not older than the version recorded; \
                 nothing to accept"
            ));
        }
    };
    current.doc_version = Some(version);
    current.older_log_accepted = Some(OlderLogAcceptance {
        at: now_epoch(),
        from_version: previous,
        to_version: version,
        reported: false,
    });
    save_current_generation(store, &identity_ks, &current)
        .await
        .map_err(|e| e.to_string())?;
    // What the newer log made of the signing key goes with its version.
    identity_ks
        .remove(KEY_SUSPENDED_BY.as_bytes().to_vec())
        .await
        .map_err(|e| e.to_string())?;
    store.persist().await.map_err(|e| e.to_string())?;
    error!(
        did = did,
        previous_version = previous,
        accepted_version = version,
        security_alert = true,
        "an older local DID log was accepted by the operator: the version mark was reset"
    );
    Ok((previous, version))
}

/// Turn one specific, unfixable-in-place misconfiguration into an actionable
/// message instead of a cryptic resolver error.
///
/// Builds before this was fixed minted the root DID as
/// `did:webvh:<scid>:<host>:.well-known` — with the *storage slot* baked into
/// the identifier. No conforming resolver can round-trip that: it maps the
/// pathless form to `/.well-known/did.jsonl` implicitly, so on the way back it
/// strips the suffix and rejects the document because the `id` inside no longer
/// matches. The document serves fine (HTTP 200); the identifier is what fails.
///
/// It cannot be corrected in place — the SCID is derived from the document, so
/// changing the id means a new DID. Say that plainly rather than let the operator
/// chase a resolution error that looks like a network problem.
fn warn_if_well_known_in_identifier(did: &str) {
    if !did.ends_with(":.well-known") {
        return;
    }
    warn!(
        did = did,
        "this DID carries `.well-known` inside its identifier, which no conforming \
         did:webvh resolver can round-trip — `.well-known` is where the document is \
         *stored*, not part of the DID. A root DID should be `did:webvh:<scid>:<host>`. \
         This was minted by a build predating the fix and cannot be corrected in place \
         (the SCID is bound to the document): the DID must be recreated. Identity \
         rotation cannot function until then."
    );
}

/// Whether `secret` is the private half of the key the document advertises.
///
/// Returns `true` when the document does not expose a `publicKeyMultibase` for
/// the kid — we cannot disprove the pairing, and refusing to rotate on a
/// document we simply cannot introspect would be worse than proceeding. The
/// check exists to catch the *ordering* mistake (publish before writing the
/// key), which does produce a document we can read and a key that plainly does
/// not match.
fn secret_matches_document(secret: &Secret, advertised: Option<&str>) -> bool {
    let Some(advertised) = advertised else {
        return true;
    };
    match secret.get_public_keymultibase() {
        Ok(derived) => derived == advertised,
        Err(e) => {
            warn!("could not derive public key from secret: {e}");
            false
        }
    }
}

/// Whether `signing_key` (multibase) is the private half of the key the
/// document lists under `signing_kid`. `Err` says what is wrong, for a refusal.
///
/// Unlike `secret_matches_document` this is a hard gate: at key assurance
/// level 2 or 3 the signing kid is the `operational` key, and a secret store
/// still holding another key of the identity (its attestation key, say) would
/// otherwise sign Trust Tasks under the operational kid with the wrong key —
/// every proof failing at the peer, or worse, signing with a key whose role
/// forbids it (VTI-KEY-081). A document that does not expose the key cannot
/// be checked, and passes.
pub fn signing_secret_matches(
    signing_key: &str,
    signing_kid: &str,
    advertised: Option<&str>,
) -> Result<(), String> {
    let secret = Secret::from_multibase(signing_key, Some(signing_kid))
        .map_err(|e| format!("the stored signing key cannot be decoded: {e}"))?;
    let derived = secret
        .get_public_keymultibase()
        .map_err(|e| format!("could not derive the stored signing key's public key: {e}"))?;
    public_matches(&derived, signing_kid, advertised)
}

/// The boot check of the stored signing key against `current`: against the
/// key the document gave when it was read now (`from_document`), else against
/// the key recorded with the stored generation. A generation of a key-role
/// document with no recorded key refuses; only a level-1 generation recorded
/// before keys were recorded, or the first-boot guess with nothing to check
/// against, starts unchecked, and says so.
fn check_boot_signing_key(
    signing_key: &str,
    current: &IdentityGeneration,
    from_document: bool,
) -> Result<(), String> {
    if signing_key.is_empty() {
        return Err(format!(
            "the secret store holds no signing key for {} (a key the DID log revokes is deleted): \
             import a new identity (`import-secrets` with a bundle for keys the DID log lists)",
            current.signing_kid
        ));
    }
    if from_document || current.signing_public_multibase.is_some() {
        return signing_secret_matches(
            signing_key,
            &current.signing_kid,
            current.signing_public_multibase.as_deref(),
        );
    }
    if current.key_roles {
        return Err(format!(
            "the DID document could not be read and the stored identity generation separates \
             its keys by role but recorded no key for {}: the signing key cannot be checked, \
             and is not used",
            current.signing_kid
        ));
    }
    warn!(
        signing_kid = %current.signing_kid,
        "the DID document could not be read and no signing key is recorded for this \
         generation: starting without checking the signing key against the document"
    );
    Ok(())
}

/// Whether `derived` (a signing key's public multikey) is the key the
/// document lists under `signing_kid`. A document that lists no key there,
/// or lists it in a form that cannot be read as Ed25519, refuses: a signing
/// key is never passed unchecked.
fn public_matches(
    derived: &str,
    signing_kid: &str,
    advertised: Option<&str>,
) -> Result<(), String> {
    let Some(advertised) = advertised else {
        return Err(format!(
            "the DID document gives no readable Ed25519 key for {signing_kid} \
             (`publicKeyMultibase`, or an OKP `publicKeyJwk`), so this service's signing key \
             cannot be checked against it, and is not used"
        ));
    };
    if derived == advertised {
        Ok(())
    } else {
        Err(format!(
            "the DID document lists {signing_kid} as this service's signing key, but the secret \
             store holds a different private key. At key assurance level 2 or 3 that is the \
             `operational` key: import the identity's operational key as the signing key \
             (`import-secrets`, which picks it by role), then restart"
        ))
    }
}

/// A deliberate acceptance of an older local DID log
/// ([`IdentityGeneration::older_log_accepted`]).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OlderLogAcceptance {
    /// Unix seconds.
    pub at: u64,
    /// The version mark before the reset.
    pub from_version: u64,
    /// The local log's version, the mark after.
    pub to_version: u64,
    /// Set once a boot has raised the security alert for it.
    #[serde(default)]
    pub reported: bool,
}

// ---------------------------------------------------------------------------
// Store
// ---------------------------------------------------------------------------

/// Read every persisted generation, current first, dropping any whose grace
/// period has elapsed.
///
/// Expired records are left on disk for the sweep to reap — this is a read
/// path, and a boot that crashes between here and the sweep must not silently
/// lose the record.
pub async fn load_generations(
    identity_ks: &KeyspaceHandle,
    now: u64,
) -> Result<Vec<IdentityGeneration>, AppError> {
    read_generations(identity_ks, now, false).await
}

/// [`load_generations`] for boot: a record that cannot be decoded, or a
/// current-generation pointer naming no record, is an error rather than
/// skipped — boot must never act on (or persist over) a partial reading.
pub async fn load_generations_strict(
    identity_ks: &KeyspaceHandle,
    now: u64,
) -> Result<Vec<IdentityGeneration>, AppError> {
    read_generations(identity_ks, now, true).await
}

async fn read_generations(
    identity_ks: &KeyspaceHandle,
    now: u64,
    strict: bool,
) -> Result<Vec<IdentityGeneration>, AppError> {
    let current_id: Option<u64> = identity_ks.get(KEY_CURRENT.as_bytes().to_vec()).await?;

    let mut generations: Vec<IdentityGeneration> = Vec::new();
    let mut current_seen = false;
    for (key, value) in identity_ks.prefix_iter_raw(GEN_PREFIX.as_bytes()).await? {
        match serde_json::from_slice::<IdentityGeneration>(&value) {
            Ok(record) => {
                current_seen |= Some(record.id) == current_id;
                if record.is_live(now) {
                    generations.push(record);
                } else {
                    debug!(id = record.id, "identity generation expired — skipping");
                }
            }
            Err(e) if strict => {
                return Err(AppError::Internal(format!(
                    "identity generation record {} cannot be decoded: {e}",
                    String::from_utf8_lossy(&key)
                )));
            }
            Err(e) => warn!("skipping unreadable identity generation record: {e}"),
        }
    }
    if strict
        && let Some(id) = current_id
        && !current_seen
    {
        return Err(AppError::Internal(format!(
            "the current identity generation ({id}) has no record"
        )));
    }

    // Current first; the rest newest-first behind it.
    generations.sort_by_key(|g| std::cmp::Reverse(g.id));
    if let Some(id) = current_id
        && let Some(pos) = generations.iter().position(|g| g.id == id)
    {
        generations.swap(0, pos);
    }

    Ok(generations)
}

/// Persist a generation and mark it current.
pub async fn save_current_generation(
    store: &Store,
    identity_ks: &KeyspaceHandle,
    generation: &IdentityGeneration,
) -> Result<(), AppError> {
    let mut batch = store.batch();
    batch.insert(identity_ks, gen_key(generation.id), generation)?;
    batch.insert(identity_ks, KEY_CURRENT.as_bytes().to_vec(), &generation.id)?;
    batch.commit().await
}

// ---------------------------------------------------------------------------
// Loading
// ---------------------------------------------------------------------------

/// Build the `Secret`s for a generation.
///
/// The kids come from the generation record, which is the whole point: the
/// secrets resolver and the listener profile must agree on which kid each key
/// answers to, and the DID document is the only authority on that.
///
/// The *current* generation's key material lives in `ServerSecrets` proper; a
/// retired generation's lives in `ServerSecrets::retired`, matched by
/// `ka_kid`. A retired generation whose key material is absent yields nothing:
/// its window cannot be honoured, and the caller warns rather than silently
/// carrying a generation that cannot decrypt anything.
///
/// A key in `revoked` is never returned, whatever else the caller has done:
/// a revoked key is refused here, at the one place key material is loaded.
fn secrets_for(
    generation: &IdentityGeneration,
    secrets: &ServerSecrets,
    revoked: &RevokedSet,
) -> Vec<Secret> {
    let (signing_key, ka_key) = if generation.retired_at.is_some() {
        match retired_entry(generation, secrets) {
            Some(retired) => (
                retired.signing_key.as_str(),
                retired.key_agreement_key.as_str(),
            ),
            None => {
                warn!(
                    id = generation.id,
                    ka_kid = %generation.ka_kid,
                    "retired generation has no key material in the secret store — \
                     messages still addressed to it cannot be decrypted"
                );
                return Vec::new();
            }
        }
    } else {
        (
            secrets.signing_key_for(&generation.signing_kid),
            secrets.key_agreement_key_for(&generation.ka_kid),
        )
    };

    let mut out = Vec::new();
    // A retired generation is kept to *decrypt* what peers with a stale
    // document still send it; it never signs. Its signing key is not loaded,
    // so no lookup by kid can return it — not even when the new generation
    // reuses the signing kid.
    if generation.retired_at.is_none() {
        match Secret::from_multibase(signing_key, Some(&generation.signing_kid)) {
            Ok(secret) => out.push(secret),
            Err(e) => warn!("failed to decode signing_key: {e}"),
        }
    }
    match Secret::from_multibase(ka_key, Some(&generation.ka_kid)) {
        Ok(secret) => out.push(secret),
        Err(e) => warn!("failed to decode key_agreement_key: {e}"),
    }
    // Every other key-agreement key the generation holds (its ML-KEM keys,
    // the pre-raise X25519 key kept for the overlap): inbound decryption is
    // kid-driven, so each one held is one more a peer may encrypt to.
    for key in extra_ka_keys(generation, secrets, revoked) {
        if out.iter().any(|s| s.id == key.kid) {
            continue;
        }
        match key.to_secret() {
            Ok(secret) => out.push(secret),
            Err(e) => warn!("failed to decode a held key-agreement key: {e}"),
        }
    }
    // The current generation's post-quantum operational keys the document
    // lists (its ML-DSA-65, at a hybrid posture): TSP signs with them beside
    // the Ed25519 key. A retired generation signs nothing.
    for key in pq_signing_keys(generation, secrets, revoked) {
        if out.iter().any(|s| s.id == key.kid) {
            continue;
        }
        match key.to_secret() {
            Ok(secret) => out.push(secret),
            Err(e) => warn!("failed to decode a held post-quantum operational key: {e}"),
        }
    }

    out.retain(|secret| {
        let refused = revoked.contains_secret(secret);
        if refused && revoked.may_keep(secret) {
            warn!(kid = %secret.id, security_alert = true, "this key is suspended; not loaded");
        } else if refused {
            warn!(
                kid = %secret.id,
                security_alert = true,
                "the DID log marks this key revoked; not loaded"
            );
        }
        !refused
    });
    out
}

/// The secret-store entry holding a retired generation's key material.
fn retired_entry<'a>(
    generation: &IdentityGeneration,
    secrets: &'a ServerSecrets,
) -> Option<&'a RetiredKeys> {
    secrets
        .retired
        .iter()
        .find(|r| r.ka_kid == generation.ka_kid)
}

/// The key-agreement keys an offline import retired ([`RetiredKeys::expires_at`]
/// set, still in the future): the generation they belonged to was
/// reconciled in place at start, so no retired generation names them, yet
/// peers with a cached document still encrypt to them. Loaded beside the
/// current generation as decrypt-only keys until `expires_at`; only
/// key-agreement keys (X25519, ML-KEM) are, never a signing key.
fn held_over_secrets(
    secrets: &ServerSecrets,
    now: u64,
    revoked: &RevokedSet,
) -> Vec<(Secret, u64)> {
    let mut out = Vec::new();
    for retired in &secrets.retired {
        let Some(expires_at) = retired.expires_at.filter(|at| *at > now) else {
            continue;
        };
        if !retired.key_agreement_key.is_empty()
            && let Ok(secret) =
                Secret::from_multibase(&retired.key_agreement_key, Some(&retired.ka_kid))
            && secret
                .get_public_keymultibase()
                .is_ok_and(|pk| pk.starts_with("z6LS"))
        {
            out.push((secret, expires_at));
        }
        for key in retired
            .operating_keys
            .iter()
            .filter(|k| k.is_key_agreement())
        {
            if let Ok(secret) = key.to_secret() {
                out.push((secret, expires_at));
            }
        }
    }
    // A revoked key never decrypts, grace period or not.
    out.retain(|(secret, _)| !revoked.contains_secret(secret));
    out
}

/// Drop the held-over decrypt-only keys whose time has passed from the live
/// set and the resolver, unless a live generation answers to the kid.
/// Returns how many were dropped.
async fn drop_expired_held_over(identity: &ServiceIdentity, now: u64) -> usize {
    let doomed: Vec<String> = {
        let mut live = identity.live.write().expect("identity lock");
        let answered: std::collections::HashSet<String> = live
            .generations
            .iter()
            .flat_map(|g| {
                std::iter::once(g.ka_kid.clone())
                    .chain(std::iter::once(g.signing_kid.clone()))
                    .chain(live.extra_kids.get(&g.id).into_iter().flatten().cloned())
            })
            .collect();
        let doomed: Vec<String> = live
            .held_over
            .iter()
            .filter(|(_, at)| *at <= now)
            .map(|(k, _)| k.clone())
            .collect();
        live.held_over.retain(|(_, at)| *at > now);
        let gone: Vec<String> = doomed
            .into_iter()
            .filter(|k| !answered.contains(k))
            .collect();
        live.secrets.retain(|s| !gone.contains(&s.id));
        gone
    };
    for kid in &doomed {
        identity.secrets_resolver.remove_secret(kid).await;
    }
    doomed.len()
}

/// The key-agreement keys `generation` holds beyond its `ka_kid`: the
/// current generation's from [`ServerSecrets::operating_keys`], a retired
/// one's from its [`RetiredKeys::operating_keys`]. A key in `revoked`, or one
/// that cannot be decoded to check, is never returned.
fn extra_ka_keys<'a>(
    generation: &IdentityGeneration,
    secrets: &'a ServerSecrets,
    revoked: &RevokedSet,
) -> Vec<&'a super::secret_store::OperatingKey> {
    let held: &[super::secret_store::OperatingKey] = if generation.retired_at.is_some() {
        retired_entry(generation, secrets).map_or(&[], |r| r.operating_keys.as_slice())
    } else {
        &secrets.operating_keys
    };
    held.iter()
        .filter(|k| k.is_key_agreement() && k.kid != generation.ka_kid)
        .filter(|k| k.to_secret().is_ok_and(|s| !revoked.contains_secret(&s)))
        .collect()
}

/// The post-quantum (ML-DSA) operational keys the current `generation`
/// signs with beside its Ed25519 key: those [`ServerSecrets::operating_keys`]
/// holds under a kid the generation's document lists for `authentication`
/// ([`IdentityGeneration::pq_signing_set`]), with the public key it lists
/// when it gives one. Nothing for a retired generation (it never signs), for
/// a key in `revoked`, or for one that cannot be decoded to check. In document
/// order: the first is the one that signs.
fn pq_signing_keys<'a>(
    generation: &IdentityGeneration,
    secrets: &'a ServerSecrets,
    revoked: &RevokedSet,
) -> Vec<&'a super::secret_store::OperatingKey> {
    use vta_sdk::keys::KeyType;
    if generation.retired_at.is_some() {
        return Vec::new();
    }
    generation
        .pq_signing_set
        .iter()
        .filter_map(|m| {
            secrets.operating_keys.iter().find(|k| {
                m.kid == k.kid
                    && matches!(
                        k.key_type,
                        KeyType::MlDsa44 | KeyType::MlDsa65 | KeyType::MlDsa87
                    )
                    && k.to_secret().is_ok_and(|s| {
                        !revoked.contains_secret(&s)
                            && m.public_multibase.as_deref().is_none_or(|listed| {
                                s.get_public_keymultibase()
                                    .is_ok_and(|p| super::revocation::same_multikey(&p, listed))
                            })
                    })
            })
        })
        .collect()
}

/// The kids of [`pq_signing_keys`] for `generation`.
fn pq_signing_kids_for(
    generation: &IdentityGeneration,
    secrets: &ServerSecrets,
    revoked: &RevokedSet,
) -> Vec<String> {
    pq_signing_keys(generation, secrets, revoked)
        .into_iter()
        .map(|k| k.kid.clone())
        .collect()
}

/// The kids of [`extra_ka_keys`] for `generation`.
fn extra_kids_for(
    generation: &IdentityGeneration,
    secrets: &ServerSecrets,
    revoked: &RevokedSet,
) -> Vec<String> {
    extra_ka_keys(generation, secrets, revoked)
        .into_iter()
        .map(|k| k.kid.clone())
        .collect()
}

/// Load the service's own identity: resolve its DID, reconcile against the
/// persisted generations, and seed the resolvers.
///
/// The secret kids are the *resolved* verification-method ids, never
/// hard-coded fragments: the document is the one source of truth for kids, so
/// the secrets resolver and the listener's profile always agree.
///
/// Returns `None` when the service has no DID configured, or when the DID
/// resolver cannot be constructed. Both leave DIDComm disabled, as before.
pub async fn load_identity(
    server_did: Option<&str>,
    mediator_did: Option<&str>,
    transports: impl Into<super::own_messaging::TransportPolicy>,
    secrets: &ServerSecrets,
    store: &Store,
) -> Option<Arc<ServiceIdentity>> {
    let policy = transports.into();
    let did = match server_did {
        Some(did) => did,
        None => {
            warn!("server_did not configured — DIDComm auth endpoints will not work");
            return None;
        }
    };

    let did_resolver = match DIDCacheClient::new(
        DIDCacheConfigBuilder::default()
            .with_cache_ttl(DID_CACHE_TTL_SECS)
            .build(),
    )
    .await
    {
        Ok(resolver) => resolver,
        Err(e) => {
            warn!("failed to create DID resolver: {e} — DIDComm auth endpoints will not work");
            return None;
        }
    };

    // Before anything resolves through it: the first resolution of an
    // authorised did:scid must already know the floor it reached last run.
    let scid_floors = match super::scid_floors::ScidFloorKeeper::install(&did_resolver, store).await
    {
        Ok(keeper) => Some(keeper),
        Err(e) => {
            warn!("failed to load did:scid floors: {e} — they will not survive a restart");
            None
        }
    };

    let identity_ks = match store.keyspace(KS_IDENTITY) {
        Ok(ks) => ks,
        Err(e) => {
            warn!("failed to open identity keyspace: {e} — DIDComm auth endpoints will not work");
            return None;
        }
    };

    let now = now_epoch();
    // Never act on, or persist over, generations that could not be read: an
    // empty reading would skip the older-log screen and overwrite the
    // recorded version mark.
    let mut stored = match load_generations_strict(&identity_ks, now).await {
        Ok(stored) => stored,
        Err(e) => {
            error!(
                did = did,
                security_alert = true,
                "the identity store's generations cannot be read ({e}); refusing to start \
                 rather than overwrite them. See docs/identity-rotation-runbook.md \
                 (failure signatures)"
            );
            return None;
        }
    };

    // Read our own DID's log from the local store so identity resolution can
    // prefer it over the network. The server hosts this DID; at cold boot the
    // public URL (behind a load balancer) may 502 before the instance is
    // healthy, and resolving over the wire is pointless when the authoritative
    // copy is right here.
    let own_log = read_own_log(store, did).await;
    let behind = keys_behind(store, did).await;
    let held = super::revocation::held_keys(secrets);
    let behind_held =
        |document: &serde_json::Value| super::key_order::behind_held(did, document, &behind, &held);
    let mut recorded = true;
    if let OwnLog::Hosted(log) = &own_log
        && let Some((_, version)) = log_document(log)
    {
        recorded = raise_version_mark(store, &identity_ks, did, &mut stored, version).await;
    }
    let in_log = match &own_log {
        OwnLog::Hosted(log) => log_document(log).map(|(document, _)| behind_held(&document)),
        _ => None,
    };
    let in_log = in_log.unwrap_or_default();
    let from_log = match screen_boot_log(did, &own_log, stored.first(), &in_log) {
        Ok(from_log) => from_log,
        Err(reason) => {
            error!(did = did, security_alert = true, "{reason}");
            return None;
        }
    };

    let suspended_by = match identity_ks
        .get::<DocumentSuspension>(KEY_SUSPENDED_BY.as_bytes().to_vec())
        .await
    {
        Ok(held) => held.filter(|s| s.did == did),
        Err(e) => {
            error!(
                did = did,
                security_alert = true,
                "whether a DID document retired the signing key cannot be read ({e}); refusing \
                 to start rather than sign with it"
            );
            return None;
        }
    };

    // The hosted log when there is one, else the network document. `stops`: a
    // current document that names no key to sign with, and its version.
    let mut stops: Option<(String, Option<u64>)> = None;
    let mut unread = false;
    let (resolved, stated) = match from_log {
        Some(from_log) => {
            let stated = from_log.revoked.clone();
            (Some(from_log), stated)
        }
        None => {
            let mark = version_mark(did, stored.first(), suspended_by.as_ref());
            match network_document(did, &did_resolver, mark).await {
                Some((mut document, version)) => {
                    let last = behind_held(&document);
                    super::key_order::apply(did, &mut document, &last);
                    recorded =
                        raise_version_mark(store, &identity_ks, did, &mut stored, version).await;
                    let (screened, stated) = screen_boot_document(did, &document, version, mark);
                    let resolved = screened.unwrap_or_else(|reason| {
                        stops = Some((reason, version));
                        None
                    });
                    (resolved, stated)
                }
                None => {
                    unread = mark.is_some();
                    (None, RevokedSet::default())
                }
            }
        }
    };
    // Everything known revoked, remembered: what the document (over every
    // entry of a hosted log) marks revoked, and every revocation seen before,
    // which holds when the document has since dropped the method or cannot
    // be read. Never loaded, from any generation, extra or held-over key.
    let document_read = resolved.is_some();
    let document_version = resolved.as_ref().and_then(|d| d.version);
    // What the document makes peers rely on, checked once the keys are loaded.
    let required = resolved.as_ref().map(|d| d.required.clone());
    let posture = resolved.as_ref().and_then(|d| d.posture);
    let revoked = match super::revocation::remembered(&identity_ks).await {
        Ok(mut revoked) => {
            if let Err(e) = super::revocation::remember(&identity_ks, &stated).await {
                // Still refused this run: the set below holds them.
                warn!(
                    did = did,
                    "could not remember the revoked keys the document states: {e}"
                );
            }
            revoked.union(&stated);
            revoked
        }
        Err(e) => {
            error!(
                did = did,
                security_alert = true,
                "the revoked keys this service has seen cannot be read ({e}); refusing to \
                 start rather than load a key that may be revoked"
            );
            return None;
        }
    };
    // While the history revokes a key that cannot be read, only the keys its
    // latest entry clears are used: each other held key is suspended, by name.
    revoked.alert_unreadable(Some(did));
    if let Err(e) =
        super::revocation::settle_uncleared(&identity_ks, &revoked, &held_keys(secrets)).await
    {
        error!(
            did = did,
            security_alert = true,
            "the keys the DID log does not clear cannot be recorded as suspended ({e}); refusing \
             to start rather than forget them"
        );
        return None;
    }

    // The transports to serve: the config's, and where it is silent the
    // document's (or, unread, what was served last).
    let messaging = resolved.as_ref().map(|d| d.messaging.clone());
    let protocols = policy.resolve(
        messaging.as_ref().map(|m| m.transports),
        stored.first().map(|g| g.protocols).unwrap_or_default(),
    );
    // The mediator: the last one used, so that a start changes it no
    // differently than a reload does: `own_mediator::follow` moves to the one
    // the config or the document names once it has proved that it connects.
    // None used yet for this DID: there is nothing to move from.
    let stored_mediator = stored
        .first()
        .filter(|g| g.did == did)
        .and_then(|g| g.mediator_did.clone());
    let (wanted_mediator, mediator_disagreements) = super::own_mediator::choose(
        policy,
        mediator_did,
        &messaging.clone().unwrap_or_default(),
        resolved.as_ref().is_some_and(|d| d.version.is_some()),
        stored_mediator.as_deref(),
    );
    let mediator = stored_mediator.or_else(|| wanted_mediator.clone());
    let mediator_did = mediator.as_deref();
    let current =
        resolve_current_generation(did, mediator_did, protocols, resolved, stored.first(), now)
            .await;

    // Persist only what we actually resolved. `resolve_current_generation`
    // returns `None` when the document is unreachable *and* we have nothing
    // stored to fall back on — a first boot, before the DID is published. In
    // that case fall back to the legacy fragments to get the listener up, but
    // do not write them: a guess persisted as a generation would cement the
    // wrong kids into the store, and the next successful resolve would look
    // like a rotation.
    let (current, from_document) = match current {
        Some((generation, from_document)) => (Some(generation), from_document),
        None => (None, false),
    };
    let (current, persist) = match current {
        Some(generation) => {
            let persist = !recorded || stored.first() != Some(&generation);
            (generation, persist)
        }
        None => {
            warn!(
                did = did,
                "DID document not resolvable and no stored generation — \
                 falling back to #key-0/#key-1 and not persisting"
            );
            warn_if_well_known_in_identifier(did);
            (
                IdentityGeneration {
                    id: 0,
                    did: did.to_string(),
                    signing_kid: format!("{did}#key-0"),
                    ka_kid: format!("{did}#key-1"),
                    // The kids here are a guess, so the key material behind them
                    // is unknown too. `None` reads as "unknown" and never trips
                    // the diff — the placeholder must not look like a rotation.
                    ka_public_multibase: None,
                    signing_public_multibase: None,
                    key_roles: false,
                    doc_version: None,
                    older_log_accepted: None,
                    key_agreement_set: Vec::new(),
                    pq_signing_set: Vec::new(),
                    mediator_did: mediator_did.map(str::to_string),
                    protocols,
                    created_at: now,
                    retired_at: None,
                    expires_at: None,
                },
                false,
            )
        }
    };

    // A signing key the history does not clear signs nothing, and there is no
    // other: refused, with the way back.
    if let Ok(signing) = Secret::from_multibase(secrets.signing_key_for(&current.signing_kid), None)
        && signing
            .get_public_keymultibase()
            .is_ok_and(|public| revoked.is_uncleared_only(&public))
    {
        error!(
            did = did,
            signing_kid = %current.signing_kid,
            security_alert = true,
            "the held signing key is suspended: the DID's own history revokes a key that cannot \
             be read, and its latest entry does not publish the held one; refusing to start. {}",
            super::revocation::RECOVERY
        );
        return None;
    }

    // The signing key must be the one the document lists under the signing
    // kid — at key assurance level 2 or 3 the `operational` key. A mismatch is
    // refused, not warned about: every Trust Task this service signs would
    // carry the wrong key under that kid (VTI-KEY-081).
    if let Err(reason) = check_boot_signing_key(
        secrets.signing_key_for(&current.signing_kid),
        &current,
        from_document,
    ) {
        error!(
            did = did,
            signing_kid = %current.signing_kid,
            security_alert = true,
            "{reason}"
        );
        // Refused for what a current document lists: the one before it, put
        // back, must not bring the key it retired to life.
        if from_document {
            record_suspension(&identity_ks, did, document_version, &reason).await;
        }
        return None;
    }

    // A deliberate older-log acceptance not yet reported: report it once, here,
    // where the service's logging is set up.
    let mut current = current;
    let mut persist = persist;
    if let Some(accepted) = current.older_log_accepted.as_mut()
        && !accepted.reported
    {
        error!(
            did = did,
            accepted_at = accepted.at,
            from_version = accepted.from_version,
            to_version = accepted.to_version,
            security_alert = true,
            "an operator accepted an older local DID log (`identity-accept-older-log`): the \
             version mark was reset; check the key the log lists is not one you retired"
        );
        accepted.reported = true;
        persist = true;
    }

    if persist && let Err(e) = save_current_generation(store, &identity_ks, &current).await {
        // Not fatal: the in-memory identity is correct and the service can
        // serve. It just means a restart re-derives it from the document.
        warn!("failed to persist identity generation: {e}");
    }

    // Validate that the secret store actually holds the private half of the
    // current generation's key-agreement kid. `reload_service_identity` guards
    // this for a *rotation* (it refuses to half-rotate), but boot performs no
    // rotation and so had no such check. If the document advertises a key this
    // process never received, say so LOUDLY now — otherwise the service quietly
    // runs on a retired key and collapses the moment that key's grace period
    // elapses, ~one grace period after boot, with a cryptic "no usable key
    // agreement key".
    match Secret::from_multibase(
        secrets.key_agreement_key_for(&current.ka_kid),
        Some(&current.ka_kid),
    ) {
        Ok(ka) if !secret_matches_document(&ka, current.ka_public_multibase.as_deref()) => {
            error!(
                did = did,
                ka_kid = %current.ka_kid,
                "the DID document advertises a key-agreement key whose private half is NOT in \
                 the secret store — this identity cannot decrypt or authenticate, and will fail \
                 once any grace period elapses. Write the matching key to the secret store \
                 (keys, then publish the DID), or re-resolve."
            );
        }
        Err(e) => warn!(
            did = did,
            ka_kid = %current.ka_kid,
            "could not decode the stored key-agreement key to validate it against the \
             document: {e}"
        ),
        _ => {}
    }

    // Every generation still inside its grace window, current first. A retired
    // generation's key material comes back from `ServerSecrets::retired` — this
    // is the restart path the whole feature exists for.
    let current_id = current.id;
    let mut generations = vec![current];
    generations.extend(
        stored
            .into_iter()
            .filter(|g| g.retired_at.is_some() && g.id != current_id),
    );

    let (secrets_resolver, _handle) = ThreadedSecretsResolver::new(None).await;
    let mut all_secrets: Vec<Secret> = Vec::new();
    let mut extra_kids = std::collections::HashMap::new();
    let revoked_list = &revoked;
    for generation in &generations {
        for secret in secrets_for(generation, secrets, revoked_list) {
            // The current generation's key under a kid wins over a retired
            // one's: the resolver is keyed by kid.
            if all_secrets.iter().any(|s| s.id == secret.id) {
                continue;
            }
            secrets_resolver.insert(secret.clone()).await;
            all_secrets.push(secret);
        }
        extra_kids.insert(
            generation.id,
            extra_kids_for(generation, secrets, revoked_list),
        );
    }
    let current_extra = extra_ka_keys(&generations[0], secrets, revoked_list)
        .into_iter()
        .cloned()
        .collect();
    let signing_extra = pq_signing_kids_for(&generations[0], secrets, revoked_list);
    let mut held_over = Vec::new();
    // Only against a document read: a held-over key is honoured for peers
    // holding a document that named it, and that document is what says
    // whether it has since been revoked.
    let held_over_keys = if document_read {
        held_over_secrets(secrets, now_epoch(), revoked_list)
    } else {
        Vec::new()
    };
    for (secret, expires_at) in held_over_keys {
        if all_secrets.iter().any(|s| s.id == secret.id) {
            continue;
        }
        held_over.push((secret.id.clone(), expires_at));
        secrets_resolver.insert(secret.clone()).await;
        all_secrets.push(secret);
    }

    info!(
        did = did,
        generation = generations[0].id,
        signing_kid = %generations[0].signing_kid,
        ka_kid = %generations[0].ka_kid,
        live_generations = generations.len(),
        "service identity loaded"
    );

    // No secret under the current key-agreement kid: deleted as revoked,
    // never imported, or a document that gave no key to match. The service
    // stays up, degraded, until a restart onto a store that holds it.
    let ka_missing = !all_secrets.iter().any(|s| s.id == generations[0].ka_kid);
    let ka_uncleared = ka_missing
        && Secret::from_multibase(secrets.key_agreement_key_for(&generations[0].ka_kid), None)
            .and_then(|s| s.get_public_keymultibase())
            .is_ok_and(|public| revoked.is_uncleared_only(&public));
    if ka_uncleared {
        error!(
            did = did,
            ka_kid = %generations[0].ka_kid,
            security_alert = true,
            "NO KEY-AGREEMENT KEY LOADED: the held one is suspended, so nothing addressed to \
             this service over DIDComm or TSP can be decrypted, and health reports degraded. {}",
            super::revocation::RECOVERY
        );
    } else if ka_missing {
        error!(
            did = did,
            ka_kid = %generations[0].ka_kid,
            security_alert = true,
            "NO KEY-AGREEMENT KEY LOADED for the current DID document: nothing addressed to this \
             service over DIDComm or TSP can be decrypted, and health reports degraded. Import \
             the key the DID log lists (`import-secrets`), or a new identity if it was revoked, \
             then restart"
        );
    }

    let identity = Arc::new(ServiceIdentity {
        did: did.to_string(),
        did_resolver,
        secrets_resolver: Arc::new(secrets_resolver),
        scid_floors,
        live: RwLock::new(LiveSet {
            generations,
            secrets: all_secrets,
            extra_kids,
            current_extra,
            held_over,
            signing_extra,
        }),
        rotation: tokio::sync::Mutex::new(()),
        signing_suspended: std::sync::Mutex::new(None),
        signing_state: std::sync::atomic::AtomicU64::new(0),
        listener_built: std::sync::atomic::AtomicU64::new(0),
        ka_missing: std::sync::atomic::AtomicBool::new(ka_missing && !ka_uncleared),
        ka_uncleared: std::sync::atomic::AtomicBool::new(ka_uncleared),
        coverage_gaps: std::sync::Mutex::new(Vec::new()),
        advertised: std::sync::Mutex::new(Vec::new()),
        messaging: std::sync::Mutex::new(Default::default()),
        kids_version: std::sync::atomic::AtomicU64::new(0),
        withdrawn: std::sync::atomic::AtomicBool::new(false),
        key_pull: std::sync::OnceLock::new(),
        own_messaging: super::own_messaging::OwnMessaging::new(policy),
        own_posture: Default::default(),
        proof_set_peers: Default::default(),
    });
    if let Err(e) = identity.keep_proof_set_peers(store) {
        warn!(did = did, error = %e, "which peers accept proof sets cannot be kept");
    }
    // A key the document advertises but this service does not hold: degraded,
    // loudly, rather than advertising what cannot be served. Only against a
    // document read; a stored generation says nothing about the services.
    if let Some(required) = required {
        identity.check_coverage(&required);
    }
    if let Some(posture) = posture {
        identity.own_posture.note(posture, document_version);
    }
    if let Some(held) = suspended_by.filter(|s| document_version.is_none_or(|v| v < s.version)) {
        identity
            .suspend_signing(held.reason, Some(held.version))
            .await;
    }
    if let Some((reason, version)) = stops {
        record_suspension(&identity_ks, did, version, &reason).await;
        identity.suspend_signing(reason, version).await;
    }
    identity.own_messaging.note_document_unread(unread);
    identity.own_messaging.set_wanted_mediator(wanted_mediator);
    if let Some(messaging) = messaging {
        let mut found = super::own_messaging::disagreements(policy, &messaging);
        found.extend(mediator_disagreements);
        identity.own_messaging.note_disagreements(did, found);
    }
    Some(identity)
}

/// Determine the current generation from the DID document, falling back to the
/// stored one when the document is unreachable.
///
/// Preferring the store over a guess is the point: once we have successfully
/// resolved the document, its kids are durable truth. A later boot during a
/// resolver outage should reuse them, not fall back to `#key-0`/`#key-1` and
/// silently start failing to decrypt.
async fn resolve_current_generation(
    did: &str,
    mediator_did: Option<&str>,
    protocols: ProtocolSet,
    resolved: Option<ResolvedIdentityDoc>,
    stored: Option<&IdentityGeneration>,
    now: u64,
) -> Option<(IdentityGeneration, bool)> {
    // `resolved`: the locally-hosted log's document (authoritative, and
    // available before the HTTP listener / load balancer is, already
    // screened by `screen_boot_log`), or for a DID this store does not host
    // the network resolve's; `None` when neither could be read.
    let Some(doc) = resolved else {
        if let Some(stored) = stored {
            warn!(
                did = did,
                generation = stored.id,
                "DID document not resolvable — keeping the stored generation's key IDs"
            );
        }
        // A mark seen for another DID says nothing about this one.
        return stored.cloned().map(|mut g| {
            if g.did != did {
                g.doc_version = None;
            }
            (g, false)
        });
    };
    // Carry the existing id forward. Boot reconciles the *current* generation in
    // place; assigning a fresh id and retiring the old one is a rotation, and
    // that only ever happens through `reload_service_identity`, which knows how
    // to preserve the outgoing key material. If boot finds a changed document it
    // means the rotation was missed while the process was down — there is no old
    // key to preserve at that point anyway, since nothing in memory holds it.
    let id = stored.map_or(0, |g| g.id);
    let created_at = stored.map_or(now, |g| g.created_at);

    Some((
        IdentityGeneration {
            id,
            did: did.to_string(),
            signing_kid: doc.signing_kid,
            ka_kid: doc.ka_kid,
            ka_public_multibase: doc.ka_public_multibase,
            signing_public_multibase: doc.signing_public_multibase.clone(),
            key_roles: doc.separates_keys_by_role,
            doc_version: carried_doc_version(did, stored, doc.version),
            older_log_accepted: stored
                .filter(|g| g.did == did)
                .and_then(|g| g.older_log_accepted.clone()),
            key_agreement_set: doc.key_agreement_set,
            pq_signing_set: doc.pq_signing_set,
            mediator_did: mediator_did.map(str::to_string),
            protocols,
            created_at,
            retired_at: None,
            expires_at: None,
        },
        true,
    ))
}

/// The did:webvh version high-water mark a new generation carries: the
/// greater of the mark `previous` holds and `version` (the local log's, when
/// the document came from it) — but only `previous`'s mark when it was seen for
/// this same `did`, so a DID change starts the mark again.
///
/// A local log older than the mark never gets here: boot refuses it
/// ([`screen_boot_log`]) and a reload ignores it (`screen_document`).
pub(crate) fn carried_doc_version(
    did: &str,
    previous: Option<&IdentityGeneration>,
    version: Option<u64>,
) -> Option<u64> {
    previous
        .filter(|g| g.did == did)
        .and_then(|g| g.doc_version)
        .max(version)
}

// ---------------------------------------------------------------------------
// Rotation
// ---------------------------------------------------------------------------

/// What a reload did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReloadOutcome {
    /// The document matches the current generation. The common case — the
    /// publish hook fires on every publish of our own DID, and almost all of
    /// them change something other than the identity.
    Unchanged,
    /// Generation 0 was recorded for the first time.
    ///
    /// **Not a rotation.** A service that hosts its own DID cannot resolve it at
    /// boot — it is the thing that serves it — so `load_identity` starts on
    /// guessed `#key-0`/`#key-1` kids and deliberately persists nothing. The
    /// first successful resolve, once the HTTP listener is up, replaces that
    /// guess with the document's real kids and writes generation 0.
    ///
    /// Treating this as a rotation would be actively wrong: it would retire a
    /// generation that never existed, and — for any DID whose document does not
    /// happen to use `#key-0`/`#key-1` — would fire on the first boot of a
    /// service that has never rotated anything.
    Established { generation: u64 },
    /// New key material arrived under the **same** verification-method id, so the
    /// new key was adopted with **no grace period**.
    ///
    /// Not a shortcoming of this code — it is not expressible. A kid identifies
    /// exactly one key: the secrets resolver is keyed by kid and inbound JWEs
    /// name their recipient by kid, so two keys cannot both answer to `#key-1`.
    /// Messages already encrypted to the previous key cannot be decrypted, and
    /// peers holding a stale document cannot reach the service until their cache
    /// expires.
    ///
    /// Rotate onto a *fresh* fragment to get an overlap. This variant exists so
    /// that a rotation which cannot overlap is **loud** rather than silently
    /// reported as "unchanged" — which is what a kid-only diff used to do, while
    /// the service quietly kept using the old private key.
    RotatedWithoutOverlap { generation: u64, ka_kid: String },
    /// The document could not be resolved. The current generation stands.
    Unresolvable,
    /// The document changed, but we hold no private key matching the new
    /// key-agreement kid. **Nothing was rotated.**
    ///
    /// Almost always the ordering mistake: the DID was published before the new
    /// key was written to the secret store. Rotating anyway would install a
    /// generation that cannot decrypt its own inbound traffic — strictly worse
    /// than standing still and shouting.
    Refused { reason: String },
    /// A new generation is current; the previous one is retired and stays
    /// decryptable until `expires_at`.
    ///
    /// The keys already reached the running listener through the secrets
    /// resolver it shares. `listener_changed`: the new generation moved the
    /// mediator or the transports, so the caller rebuilds the listener (and
    /// drains the old mediator). When it is false the caller does not
    /// rebuild: the connection, and the TSP decryption keys named on it, stay.
    Rotated {
        new_generation: u64,
        retired_generation: u64,
        expires_at: u64,
        listener_changed: bool,
    },
    /// The document's **non-key** attributes changed — `protocols` and/or
    /// `mediator_did` — but the keys did not. **Not a rotation.** The current
    /// generation is updated in place: same id, same keys, no retirement and no
    /// grace window.
    ///
    /// This distinction is load-bearing. Retiring a generation here would start
    /// a grace window on a generation that shares the *current* `ka_kid` (the
    /// key didn't change), and its eventual expiry would delete the key
    /// material the service is still using — leaving it with no usable
    /// key-agreement key. A `protocols`/`mediator` change (e.g. enabling TSP)
    /// carries no new key and no old key to preserve, so there is nothing to
    /// rotate. The caller should still rebuild the listener, since the
    /// transports it carries may have changed.
    MetadataUpdated { generation: u64 },
    /// The document's key-agreement set or post-quantum signing set changed
    /// while its X25519 and signing keys did not — a rotation of only the
    /// ML-KEM-1024 or `MLKEM768-X25519` key, or of the ML-DSA operational
    /// key. **Not a generation rotation**: the X25519 kid, which a
    /// generation is keyed by, did not move. The current generation is
    /// updated in place and its keys reloaded from the secret store into the
    /// shared secrets resolver, so the running listener decrypts and signs
    /// with the new set on the same websocket, with no rebuild.
    ///
    /// A key-agreement key that leaves (the store no longer holds it) is
    /// held over to decrypt only, for the grace period, unless it is
    /// revoked: `held_over` counts them. `metadata_changed`: protocols or
    /// the mediator changed too, and the caller rebuilds the listener for
    /// that, as for [`Self::MetadataUpdated`].
    KeySetChanged {
        generation: u64,
        metadata_changed: bool,
        held_over: usize,
    },
}

/// A document that retired the signing key the service still holds, as recorded
/// for the next start: one that does not read a document at least as new does
/// not sign with that key either.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct DocumentSuspension {
    did: String,
    version: u64,
    reason: String,
}

/// Record the version of a document this service has read, also when the reload
/// refused what it says, and whether it suspended signing: an older document
/// put back is then refused, now and at the next start.
///
/// Nothing is recorded before the first generation is: until then the current
/// one is a guess, which must not be stored.
///
/// A store that cannot take it changes nothing the reload did: what it changed
/// is in effect, and its caller has to act on it. The next reload tries again.
async fn remember_document(identity: &ServiceIdentity, store: &Store, version: Option<u64>) {
    if let Err(e) = try_remember_document(identity, store, version).await {
        error!(
            did = %identity.did,
            security_alert = true,
            "the version of the DID document read cannot be recorded ({e}): until a reload \
             records it, a restart would not refuse an older one put back"
        );
    }
}

async fn try_remember_document(
    identity: &ServiceIdentity,
    store: &Store,
    version: Option<u64>,
) -> Result<(), AppError> {
    let identity_ks = store.keyspace(KS_IDENTITY)?;
    let stored: Option<u64> = identity_ks.get(KEY_CURRENT.as_bytes().to_vec()).await?;
    if stored.is_none() {
        return Ok(());
    }
    let current = identity.current();
    if version > current.doc_version {
        let seen = IdentityGeneration {
            doc_version: version,
            ..current
        };
        update_current_generation_in_place(identity, store, &identity_ks, &seen).await?;
    }
    let holds = identity.document_suspension();
    let key = KEY_SUSPENDED_BY.as_bytes().to_vec();
    let recorded: Option<DocumentSuspension> = identity_ks.get(key.clone()).await?;
    match holds {
        holds if holds == recorded => Ok(()),
        Some(holds) => identity_ks.insert(key, &holds).await,
        None => identity_ks.remove(key).await,
    }
}

/// The mediators recorded as draining. A store from before they were recorded
/// has them in its retired `generations` instead.
async fn recorded_drains(
    identity_ks: &KeyspaceHandle,
    generations: &[IdentityGeneration],
) -> Result<Vec<super::own_mediator::MediatorDrain>, AppError> {
    use super::own_mediator::MediatorDrain;
    if let Some(recorded) = identity_ks.get(KEY_DRAINS.as_bytes().to_vec()).await? {
        return Ok(recorded);
    }
    let retired = generations.iter().filter_map(|g| {
        Some(MediatorDrain {
            mediator_did: g.mediator_did.clone()?,
            since: g.retired_at?,
            until: g.expires_at?,
        })
    });
    Ok(retired.collect())
}

/// Read the mediators recorded as draining. A failure leaves what is known,
/// and is tried again at the next [`super::own_mediator::follow`]: nothing is
/// written over a record that could not be read.
pub(crate) async fn load_drains(identity: &ServiceIdentity, store: &Store) -> Result<(), AppError> {
    let _guard = identity.rotation.lock().await;
    let drains = recorded_drains(&store.keyspace(KS_IDENTITY)?, &identity.generations()).await?;
    identity.own_messaging.set_drains(drains);
    Ok(())
}

/// Make `mediator` the one the service uses, and record the one it leaves as
/// draining, in one write. The caller connects to it and starts the drain
/// ([`super::own_mediator::follow`]).
pub(crate) async fn adopt_mediator(
    identity: &ServiceIdentity,
    store: &Store,
    mediator: &str,
) -> Result<(), AppError> {
    use super::own_mediator::after_move;
    let _guard = identity.rotation.lock().await;
    if identity.withdrawn() {
        return Err(AppError::Config(
            "this service has stopped operating as its DID: its mediator does not change".into(),
        ));
    }
    let identity_ks = store.keyspace(KS_IDENTITY)?;
    let mut generation = identity.current();
    let old = generation.mediator_did.replace(mediator.to_string());
    let drains = after_move(
        recorded_drains(&identity_ks, &identity.generations()).await?,
        old.as_deref(),
        mediator,
        now_epoch(),
        super::hold::document_hold_secs(store, &identity.did, true).await,
    );
    let mut batch = store.batch();
    batch.insert(&identity_ks, KEY_DRAINS.as_bytes().to_vec(), &drains)?;
    // The boot-time placeholder (kids guessed, nothing resolved yet) is never
    // stored: the reload that establishes the identity stores the mediator.
    let current: Option<u64> = identity_ks.get(KEY_CURRENT.as_bytes().to_vec()).await?;
    if current.is_some() {
        batch.insert(&identity_ks, gen_key(generation.id), &generation)?;
    }
    batch.commit().await?;
    if let Some(first) = identity
        .live
        .write()
        .expect("identity lock")
        .generations
        .first_mut()
    {
        *first = generation;
    }
    identity.own_messaging.set_drains(drains);
    Ok(())
}

/// Forget a drain whose time is up.
pub(crate) async fn end_drain(
    identity: &ServiceIdentity,
    store: &Store,
    drain: &super::own_mediator::MediatorDrain,
) -> Result<(), AppError> {
    let _guard = identity.rotation.lock().await;
    let identity_ks = store.keyspace(KS_IDENTITY)?;
    let mut drains = recorded_drains(&identity_ks, &identity.generations()).await?;
    drains.retain(|d| d != drain);
    identity_ks
        .insert(KEY_DRAINS.as_bytes().to_vec(), &drains)
        .await?;
    identity.own_messaging.set_drains(drains);
    Ok(())
}

/// Re-read the service's own DID document and rotate the identity if it changed.
///
/// Safe to call on every publish of our own DID: it is idempotent, it coalesces
/// (concurrent callers serialise on the rotation lock, and the loser re-reads
/// the document and sees `Unchanged`), and it refuses rather than half-rotates.
///
/// On a rotation the outgoing generation's key material is written into
/// `ServerSecrets::retired` **in the same `set()`** that the store already
/// holds the new keys from — the secret store has no compare-and-swap, so this
/// is the only way the old private key is guaranteed to survive a crash.
///
/// Keys loaded or dropped reach the running listener through the secrets
/// resolver it shares; the caller rebuilds the listener only when what it
/// carries changed (transports, mediator, a rotation or first establish):
/// see [`ReloadOutcome`] and `didcomm_profile::rebuild_own_listener`.
///
/// Whatever the outcome, the TSP decryption keys are named afresh on every
/// listener connection afterwards ([`ServiceIdentity::apply_tsp_decryption_kids`]),
/// and a document followed holds the live keys to what it advertises
/// ([`ServiceIdentity::check_coverage`]).
pub async fn reload_service_identity(
    identity: &ServiceIdentity,
    store: &Store,
    secret_store: &dyn SecretStore,
    mediator_did: Option<&str>,
    transports: impl Into<super::own_messaging::TransportPolicy>,
    hold: impl Into<super::hold::KeyHold>,
) -> Result<ReloadOutcome, AppError> {
    // A service that has stopped operating as its DID (`key_pull`) loads no
    // key, whatever a document says: defence in depth behind the dropped live
    // set and the purged store.
    if identity.withdrawn() {
        return Ok(ReloadOutcome::Refused {
            reason: "this service has stopped operating as its DID (see the key pull's \
                     alert); nothing is reloaded"
                .into(),
        });
    }
    let outcome = reload_service_identity_locked(
        identity,
        store,
        secret_store,
        mediator_did,
        transports.into(),
        hold.into(),
    )
    .await;
    // Evicted again now the new keys are installed: a resolution between the
    // first eviction and now could have cached the document from before.
    identity.did_resolver.remove(&identity.did).await;
    identity.apply_tsp_decryption_kids().await;
    // What the document lists that is not held, for the runtime key pull to
    // fetch on its own tick: nothing here waits on the network.
    // A reload that failed (the document unreadable) says nothing about what
    // is missing: what is wanted stays as it was.
    if let (Some(pull), Ok(reloaded)) = (identity.key_pull(), outcome.as_ref()) {
        pull.note_reload(identity, Some(reloaded));
    }
    outcome
}

/// [`reload_service_identity`], under the rotation lock.
async fn reload_service_identity_locked(
    identity: &ServiceIdentity,
    store: &Store,
    secret_store: &dyn SecretStore,
    mediator_did: Option<&str>,
    policy: super::own_messaging::TransportPolicy,
    hold: super::hold::KeyHold,
) -> Result<ReloadOutcome, AppError> {
    // Serialise rotations. A burst of publishes coalesces here; whoever loses
    // the race re-resolves below and finds nothing left to do.
    let _guard = identity.rotation.lock().await;
    // Withdrawn while this reload waited for the lock: it loads nothing.
    if identity.withdrawn() {
        return Ok(ReloadOutcome::Refused {
            reason: "this service has stopped operating as its DID; nothing is reloaded".into(),
        });
    }

    // Our own document is the one entry in the cache we must never serve stale
    // — the whole point is to notice it changed. The 300s TTL is far too slow.
    identity.did_resolver.remove(&identity.did).await;

    // The local log first, as boot reads it: an edge or cache serving an
    // older version must not decide what this service signs with.
    let mut read = own_document_as_published(store, &identity.did, &identity.did_resolver).await;
    if let Some((document, _)) = &mut read {
        let mut behind = keys_behind(store, &identity.did).await;
        if !behind.is_empty()
            && let Ok(Some(secrets)) = secret_store.get().await
        {
            let held = super::revocation::held_keys(&secrets);
            behind = super::key_order::behind_held(&identity.did, document, &behind, &held);
        }
        super::key_order::apply(&identity.did, document, &behind);
    }
    identity.own_messaging.note_document_unread(read.is_none());
    let Some((document, version)) = read else {
        // Nothing read: still enforce what the hosted log and the remembered
        // set say is revoked.
        enforce_revocations(identity, store, secret_store, &RevokedSet::default()).await?;
        return Ok(ReloadOutcome::Unresolvable);
    };

    // This service hosts its own log but could not read a version from it:
    // what the network serves (an edge, a cache, an older copy) decides
    // nothing here, neither suspending signing nor resuming it. A service that
    // does not host its own DID has only the network to go on; there an
    // unversioned document may suspend (the fail-safe direction) but never
    // resumes (`resume_signing` needs a version).
    if version.is_none() && hosts_own_log(store, &identity.did).await {
        warn!(
            did = %identity.did,
            "the local DID log could not be read; a resolved document is not used in its place"
        );
        enforce_revocations(identity, store, secret_store, &RevokedSet::default()).await?;
        return Ok(ReloadOutcome::Unresolvable);
    }

    let doc = match screen_document(identity, &document, version).await {
        Ok(doc) => doc,
        Err(outcome) => {
            // Not followed, but what it marks revoked still is.
            let enforced = enforce_revocations(
                identity,
                store,
                secret_store,
                &RevokedSet::in_document(Some(&identity.did), Some(&document)),
            )
            .await;
            remember_document(identity, store, version).await;
            enforced?;
            return Ok(outcome);
        }
    };

    // The document was read and is followed: what it lists is served from now
    // on unless the config says otherwise, whatever becomes of its keys.
    identity.own_messaging.set_policy(policy);
    let in_use = identity.mediator_did();
    let (wanted, mediators) = super::own_mediator::choose(
        policy,
        mediator_did,
        &doc.messaging,
        doc.version.is_some(),
        in_use.as_deref(),
    );
    let mut found = super::own_messaging::disagreements(policy, &doc.messaging);
    found.extend(mediators);
    identity
        .own_messaging
        .note_disagreements(&identity.did, found);
    // Only recorded here: the caller moves to it (`own_mediator::follow`), so
    // the current mediator stays the one in use until the new one works.
    identity.own_messaging.set_wanted_mediator(wanted);
    let protocols = policy.resolve(Some(doc.messaging.transports), identity.current().protocols);

    let grace_secs = match hold {
        super::hold::KeyHold::Fixed(secs) => secs,
        super::hold::KeyHold::Document => {
            super::hold::document_hold_secs(store, &identity.did, in_use.is_some()).await
        }
    };

    let outcome = reload_against(
        identity,
        store,
        secret_store,
        in_use.as_deref(),
        protocols,
        grace_secs,
        &doc,
    )
    .await;
    let outcome = match outcome {
        Ok(outcome) => Ok(settle_signing(identity, &doc, outcome).await),
        // The document was read: an error changing the identity still
        // suspends a key it no longer lists — and never resumes one.
        Err(e) => {
            if let Err(reason) = live_signer_listed(identity, &identity.current(), &doc) {
                identity.suspend_signing(reason, doc.version).await;
            }
            Err(e)
        }
    };
    remember_document(identity, store, doc.version).await;
    outcome
}

/// What a reload makes of the document it read, before anything changes.
///
/// A document older than one already seen (did:webvh cannot show a truncated
/// log to a resolver) is ignored: it neither suspends nor resumes. A document
/// read but naming no key this service may sign with (key roles with no
/// operational key) suspends signing — it is not "unresolvable".
async fn screen_document(
    identity: &ServiceIdentity,
    document: &serde_json::Value,
    version: Option<u64>,
) -> Result<ResolvedIdentityDoc, ReloadOutcome> {
    let high = identity.seen_version();
    if let (Some(v), Some(h)) = (version, high)
        && v < h
    {
        let reason = format!(
            "the DID document read is version {v}, older than version {h} already seen; ignored. \
             {}",
            publish_past(h)
        );
        warn!(did = %identity.did, "{reason}");
        return Err(ReloadOutcome::Refused { reason });
    }
    let Some(mut doc) = kids_from_document(&identity.did, document) else {
        let reason = NO_SIGNING_KEY.to_string();
        identity.suspend_signing(reason.clone(), version).await;
        return Err(ReloadOutcome::Refused { reason });
    };
    doc.version = version;
    Ok(doc)
}

/// After every reload, whatever it changed or refused: does the document list
/// the key this service now signs with? If not, that key is retired and signs
/// nothing until it does (signing is suspended) — a raise to level 2 refused
/// for want of the operational key leaves the level-1 key unlisted, and it
/// must not go on signing (VTI-KEY-081). Signing resumes only on a document at
/// least as new as the one that suspended it. An `Unchanged` reload that
/// leaves signing suspended is reported `Refused`.
async fn settle_signing(
    identity: &ServiceIdentity,
    doc: &ResolvedIdentityDoc,
    outcome: ReloadOutcome,
) -> ReloadOutcome {
    let suspended_because = match live_signer_listed(identity, &identity.current(), doc) {
        Ok(()) => {
            identity.lift_outgoing_revocation().await;
            if identity.resume_signing(doc.version).await {
                return outcome;
            }
            "signing stays suspended: the document listing the key is not known to be at \
             least as new as the one that suspended it"
                .to_string()
        }
        Err(reason) => {
            identity.suspend_signing(reason.clone(), doc.version).await;
            reason
        }
    };
    match outcome {
        ReloadOutcome::Unchanged => ReloadOutcome::Refused {
            reason: suspended_because,
        },
        other => other,
    }
}

/// Whether `doc` lists `current`'s signing kid as its signing key, with the
/// key this service holds under it.
fn live_signer_listed(
    identity: &ServiceIdentity,
    current: &IdentityGeneration,
    doc: &ResolvedIdentityDoc,
) -> Result<(), String> {
    if doc.signing_kid != current.signing_kid {
        return Err(format!(
            "the DID document's signing key is now {}, not {} which this service holds; \
             write {} to the secret store (by role: `import-secrets`)",
            doc.signing_kid, current.signing_kid, doc.signing_kid
        ));
    }
    let secret = identity
        .secret(&current.signing_kid)
        .ok_or_else(|| format!("no signing secret loaded for {}", current.signing_kid))?;
    let derived = secret
        .get_public_keymultibase()
        .map_err(|e| format!("could not derive the signing key's public key: {e}"))?;
    public_matches(
        &derived,
        &current.signing_kid,
        doc.signing_public_multibase.as_deref(),
    )
}

/// [`reload_service_identity`] against an already-resolved `doc`, under the
/// rotation lock.
async fn reload_against(
    identity: &ServiceIdentity,
    store: &Store,
    secret_store: &dyn SecretStore,
    mediator_did: Option<&str>,
    protocols: ProtocolSet,
    grace_secs: u64,
    doc: &ResolvedIdentityDoc,
) -> Result<ReloadOutcome, AppError> {
    let outcome = reload_against_document(
        identity,
        store,
        secret_store,
        mediator_did,
        protocols,
        grace_secs,
        doc,
    )
    .await;
    // Whatever changed, was refused or failed: does the service hold every
    // key this document advertises?
    identity.check_coverage(&doc.required);
    if let Some(posture) = doc.posture {
        identity.own_posture.note(posture, doc.version);
    }
    outcome
}

/// [`reload_against`], before the coverage check.
async fn reload_against_document(
    identity: &ServiceIdentity,
    store: &Store,
    secret_store: &dyn SecretStore,
    mediator_did: Option<&str>,
    protocols: ProtocolSet,
    grace_secs: u64,
    doc: &ResolvedIdentityDoc,
) -> Result<ReloadOutcome, AppError> {
    let current = identity.current();
    // The outgoing key-agreement keys, read before revoked keys leave memory.
    let outgoing: Vec<String> = {
        let live = identity.live.read().expect("identity lock");
        live.secrets
            .iter()
            .filter(|s| s.id == current.ka_kid)
            .filter_map(|s| s.get_public_keymultibase().ok())
            .chain(live.current_extra.iter().filter_map(|k| {
                k.to_secret()
                    .ok()
                    .and_then(|s| s.get_public_keymultibase().ok())
            }))
            .collect()
    };

    // And their private halves: a rotation may already have replaced them in
    // the secret store, and a suspended key is kept, though it leaves memory.
    let outgoing_keys = OutgoingKeys {
        generation: retired_keys_for(identity, &current),
        extras: {
            let live = identity.live.read().expect("identity lock");
            live.current_extra.clone()
        },
    };

    // Whatever else this reload does: every revoked key leaves memory and the
    // secret store, so a restart cannot bring one back. Everything known
    // revoked: the document, every entry of the hosted log (a revocation a
    // later entry dropped, which a coalesced reload reading only that entry
    // would miss), and every revocation seen before.
    let revoked = enforce_revocations(identity, store, secret_store, &doc.revoked).await?;

    // A revoked key gets no grace period: if the outgoing generation's
    // key-agreement key (or one of its extras) is revoked, the generation is
    // retired at once. A suspended one is filed as usual, and refused: it is
    // kept as long as it would have been.
    let grace_secs = if outgoing
        .iter()
        .any(|p| revoked.contains(p) && !revoked.is_suspended_only(p))
    {
        warn!(
            did = %identity.did,
            security_alert = true,
            "a revoked key is among the outgoing key-agreement keys; no grace period"
        );
        0
    } else {
        grace_secs
    };

    // A document naming a revoked key as the one to sign or decrypt with is
    // not followed.
    for (what, public) in [
        ("key-agreement", doc.ka_public_multibase.as_deref()),
        ("signing", doc.signing_public_multibase.as_deref()),
    ] {
        if public.is_some_and(|p| revoked.contains(p)) {
            let reason =
                format!("the DID document names a revoked key as its {what} key; not followed");
            warn!(did = %identity.did, security_alert = true, "{reason}");
            return Ok(ReloadOutcome::Refused { reason });
        }
    }

    let outcome = reload_screened(
        identity,
        store,
        secret_store,
        mediator_did,
        protocols,
        grace_secs,
        doc,
        &revoked,
        outgoing_keys,
    )
    .await;
    // And no revoked key came in with the new generation (an extra, say).
    drop_revoked_live(identity, &revoked).await;
    // A key-agreement key the history does not clear is missing until an entry
    // clears it, which loads it again.
    let now_current = identity.current();
    let uncleared = identity.secret(&now_current.ka_kid).is_none()
        && now_current
            .ka_public_multibase
            .as_deref()
            .is_some_and(|public| revoked.is_uncleared_only(public));
    identity
        .ka_uncleared
        .store(uncleared, std::sync::atomic::Ordering::SeqCst);
    outcome
}

/// Enforce what is known revoked, at boot and on every reload outcome; the
/// caller holds the rotation lock. Returns the set enforced.
///
/// In the order that keeps a failure from leaving a key live:
///
/// 1. Drop from memory every key known revoked without failing — the
///    document's (`document_revoked`), every entry of the hosted log that can
///    be read, and the remembered set when it can be read. A revoked, halted
///    or suspended current key also suspends signing here.
/// 2. A hosted log that is present but unreadable, or does not validate, is
///    an error: what it revokes is unknown (fail closed), returned only after
///    step 1.
/// 3. Remember what the document and log state. A failure here is returned,
///    but only after step 1.
/// 4. A remembered set that cannot be read is an error (fail closed), again
///    only after step 1.
/// 5. Purge the secret store — the current keys included, when revoked — and
///    the generation records. A key only suspended stays in both.
///
/// When a validated history revokes a key in a form that cannot be read, every
/// key its latest entry does not clear leaves memory and is kept
/// ([`RevokedSet::is_uncleared`]); the reload that reads an entry clearing it
/// loads it again. An uncleared signing key is by definition one the document
/// does not list, so it is [`settle_signing`], after the reload has adopted
/// what the document does list, that suspends signing or not.
pub(crate) async fn enforce_revocations(
    identity: &ServiceIdentity,
    store: &Store,
    secret_store: &dyn SecretStore,
    document_revoked: &RevokedSet,
) -> Result<RevokedSet, AppError> {
    let mut stated = document_revoked.clone();
    let own_log = read_own_log(store, &identity.did).await;
    let in_log = match &own_log {
        OwnLog::Hosted(log) => RevokedSet::in_log(log),
        OwnLog::NotHosted => Ok(RevokedSet::default()),
        OwnLog::Unreadable(e) => Err(AppError::Internal(format!(
            "the hosted DID log cannot be read, so the keys it revokes are unknown: {e}"
        ))),
    };
    if let Ok(in_log) = &in_log
        && !matches!(own_log, OwnLog::NotHosted)
    {
        stated.add_own_log(in_log);
    }
    stated.alert_unreadable(Some(&identity.did));
    let identity_ks = store.keyspace(KS_IDENTITY);
    let remembered = match &identity_ks {
        Ok(ks) => super::revocation::remembered(ks).await,
        Err(e) => Err(AppError::Internal(format!("the identity keyspace: {e}"))),
    };
    let mut known = stated.clone();
    if let Ok(remembered) = &remembered {
        known.union(remembered);
    }
    // Read before the drop, which takes the live keys this looks at.
    let current_revoked = current_keys_revoked(identity, &known.destroyable());
    let current_halted: Vec<&str> =
        current_keys_revoked(identity, &RevokedSet::from_keys(known.halted()))
            .into_iter()
            .filter(|k| !current_revoked.contains(k))
            .collect();
    let current_suspended =
        current_keys_revoked(identity, &RevokedSet::from_keys(known.suspended()));
    drop_revoked_live(identity, &known).await;
    // Each cause is recorded, the revocation last for its reason to show: with
    // another beside it, moving on from the revoked key does not lift it.
    if !current_halted.is_empty() {
        identity.suspend_for_halt(&current_halted).await;
    } else if !current_suspended.is_empty() {
        identity.suspend_for_unverified(&current_suspended).await;
    }
    if !current_revoked.is_empty() {
        identity
            .suspend_revoked(&current_revoked, !current_halted.is_empty())
            .await;
    }

    in_log?;
    let identity_ks = identity_ks?;
    super::revocation::remember(&identity_ks, &stated).await?;
    remembered?;

    if !known.is_empty()
        && let Some(mut secrets) = secret_store.get().await?
    {
        super::revocation::settle_uncleared(&identity_ks, &known, &held_keys(&secrets)).await?;
        let report = super::revocation::purge(&mut secrets, &known);
        if report.changed() {
            prune_retired(identity, store, &mut secrets, now_epoch()).await;
            secret_store.set(&secrets).await?;
            warn!(
                did = %identity.did,
                security_alert = true,
                stripped = report.stripped,
                "deleted revoked key(s) from the secret store"
            );
        }
        super::revocation::alert(&report);
    }
    purge_revoked_generations(&identity_ks, &known, identity.current().id).await?;
    Ok(known)
}

/// Which of the current generation's keys `revoked` names (`"signing"`,
/// `"key agreement"`): by the public key the generation records, or by the
/// live key loaded under its kid.
fn current_keys_revoked(identity: &ServiceIdentity, revoked: &RevokedSet) -> Vec<&'static str> {
    let current = identity.current();
    let is_revoked = |kid: &str, recorded: Option<&str>| {
        recorded.is_some_and(|p| revoked.contains(p))
            || identity
                .secret(kid)
                .is_some_and(|s| revoked.contains_secret(&s))
    };
    let mut out = Vec::new();
    if is_revoked(
        &current.signing_kid,
        current.signing_public_multibase.as_deref(),
    ) {
        out.push("signing");
    }
    if is_revoked(&current.ka_kid, current.ka_public_multibase.as_deref()) {
        out.push("key agreement");
    }
    out
}

/// `enforce_revocations` at boot, right after [`load_identity`], under the
/// rotation lock: the first reload is not waited for. `load_identity` has
/// already kept every revoked key out of memory, and refused to start when
/// the remembered set could not be read; what is left is suspending signing
/// for a revoked current key and purging the secret store and the generation
/// records, so a failure is logged (the next reload tries again), never
/// fatal.
pub async fn enforce_revocations_at_boot(
    identity: Option<&ServiceIdentity>,
    store: &Store,
    secret_store: Result<Box<dyn SecretStore>, AppError>,
) {
    let Some(identity) = identity else {
        return;
    };
    let result = match secret_store {
        Ok(secret_store) => {
            let _guard = identity.rotation.lock().await;
            enforce_revocations(
                identity,
                store,
                secret_store.as_ref(),
                &RevokedSet::default(),
            )
            .await
        }
        Err(e) => Err(e),
    };
    identity.apply_tsp_decryption_kids().await;
    if let Err(e) = result {
        warn!(
            did = %identity.did,
            security_alert = true,
            "could not purge revoked keys at start ({e}); they are not loaded, and the next \
             reload tries again"
        );
    }
}

/// Delete every generation record but `current_id` whose key-agreement key is
/// revoked: such a generation decrypts nothing again. Returns how many.
async fn purge_revoked_generations(
    identity_ks: &KeyspaceHandle,
    revoked: &RevokedSet,
    current_id: u64,
) -> Result<usize, AppError> {
    // A halted or suspended key is refused, never destroyed: its generation
    // stays.
    let revoked = &revoked.destroyable();
    if revoked.is_empty() {
        return Ok(0);
    }
    let mut removed = 0;
    for (key, value) in identity_ks.prefix_iter_raw(GEN_PREFIX.as_bytes()).await? {
        let Ok(record) = serde_json::from_slice::<IdentityGeneration>(&value) else {
            continue;
        };
        if record.id != current_id
            && record
                .ka_public_multibase
                .as_deref()
                .is_some_and(|p| revoked.contains(p))
        {
            identity_ks.remove(key).await?;
            removed += 1;
        }
    }
    Ok(removed)
}

/// Drop from `secrets.retired` what has expired ([`drop_expired_retired`]),
/// against every generation in memory or in the store: pruning rides on a
/// write this service owns (a rotation, a revocation purge), never on the
/// sweep, which does not write the secret store.
async fn prune_retired(
    identity: &ServiceIdentity,
    store: &Store,
    secrets: &mut ServerSecrets,
    now: u64,
) {
    let mut named = identity.generations();
    match store.keyspace(KS_IDENTITY) {
        Ok(ks) => match load_generations(&ks, now).await {
            Ok(stored) => named.extend(stored),
            // Unread, nothing is pruned: a generation might name anything.
            Err(_) => return,
        },
        Err(_) => return,
    }
    drop_expired_retired(&mut secrets.retired, &named, now);
}

/// The current generation's private keys, read before a reload drops the
/// revoked and suspended ones from memory.
struct OutgoingKeys {
    /// What files the generation as retired ([`retired_keys_for`]).
    generation: Option<RetiredKeys>,
    /// Its other key-agreement keys.
    extras: Vec<super::secret_store::OperatingKey>,
}

/// [`reload_against`] once the revoked keys are known and dropped.
#[allow(clippy::too_many_arguments)]
async fn reload_screened(
    identity: &ServiceIdentity,
    store: &Store,
    secret_store: &dyn SecretStore,
    mediator_did: Option<&str>,
    protocols: ProtocolSet,
    grace_secs: u64,
    doc: &ResolvedIdentityDoc,
    revoked: &RevokedSet,
    outgoing: OutgoingKeys,
) -> Result<ReloadOutcome, AppError> {
    let current = identity.current();
    let now = now_epoch();
    let identity_ks = store.keyspace(KS_IDENTITY)?;

    // Has a generation ever actually been recorded?
    //
    // A service that hosts its own DID cannot resolve it at boot — it is the
    // thing that serves it — so `load_identity` comes up on guessed
    // `#key-0`/`#key-1` kids and deliberately persists nothing. The in-memory
    // "current" generation at that point is a placeholder, not history. Rotating
    // away from it would retire a generation that never existed, and for any DID
    // whose document does not happen to use those fragments it would fire on the
    // first boot of a service that has never rotated.
    //
    // So the store, not memory, decides which this is: no record → establish.
    let persisted: Option<u64> = identity_ks.get(KEY_CURRENT.as_bytes().to_vec()).await?;

    let candidate = IdentityGeneration {
        // An establish keeps generation 0; a rotation takes the next id.
        id: if persisted.is_some() {
            current.id + 1
        } else {
            current.id
        },
        did: identity.did.clone(),
        signing_kid: doc.signing_kid.clone(),
        ka_kid: doc.ka_kid.clone(),
        ka_public_multibase: doc.ka_public_multibase.clone(),
        signing_public_multibase: doc.signing_public_multibase.clone(),
        key_roles: doc.separates_keys_by_role,
        doc_version: carried_doc_version(&identity.did, Some(&current), doc.version),
        older_log_accepted: Some(&current)
            .filter(|g| g.did == identity.did)
            .and_then(|g| g.older_log_accepted.clone()),
        key_agreement_set: doc.key_agreement_set.clone(),
        pq_signing_set: doc.pq_signing_set.clone(),
        mediator_did: mediator_did.map(str::to_string),
        protocols,
        created_at: now,
        retired_at: None,
        expires_at: None,
    };

    // Whatever the document now names as the signing key, the secret store
    // must hold its private half before it is adopted (VTI-KEY-081): a move to
    // key assurance level 2 changes the signing kid to the `operational` key.
    if persisted.is_none()
        || current.signing_kid != candidate.signing_kid
        || current.differs_from(&candidate)
    {
        let Some(stored) = secret_store.get().await? else {
            return Ok(ReloadOutcome::Refused {
                reason: "secret store holds no server secrets".into(),
            });
        };
        if let Err(reason) = signing_secret_matches(
            stored.signing_key_for(&candidate.signing_kid),
            &candidate.signing_kid,
            doc.signing_public_multibase.as_deref(),
        ) {
            return Ok(ReloadOutcome::Refused { reason });
        }
    }

    if persisted.is_none() {
        // First real resolve. Replace the placeholder in place — no retirement,
        // no expiry, no old key to preserve, because there was no old identity.
        establish_generation(
            identity,
            store,
            &identity_ks,
            &candidate,
            secret_store,
            revoked,
        )
        .await?;
        info!(
            generation = candidate.id,
            signing_kid = %candidate.signing_kid,
            ka_kid = %candidate.ka_kid,
            "service identity established from the DID document"
        );
        return Ok(ReloadOutcome::Established {
            generation: candidate.id,
        });
    }

    if !current.differs_from(&candidate) {
        // The document is the one followed, but the store may hold keys of it
        // the live set lacks: a runtime key pull installed them after the
        // document was first seen (a key published before the service held
        // it). Loaded in place, as a changed key set is, so they reach the
        // resolver the listener shares and, through the caller, the TSP
        // decryption kids. Revoked and halted keys are filtered out by
        // `revoked`, here and in the load.
        if store_holds_unloaded_keys(identity, secret_store, &current, revoked).await? {
            // The signing key the store now holds must still be the one the
            // document gives (VTI-KEY-081), as for a changed document.
            let Some(stored) = secret_store.get().await? else {
                return Ok(ReloadOutcome::Refused {
                    reason: "secret store holds no server secrets".into(),
                });
            };
            if let Err(reason) = signing_secret_matches(
                stored.signing_key_for(&candidate.signing_kid),
                &candidate.signing_kid,
                doc.signing_public_multibase.as_deref(),
            ) {
                return Ok(ReloadOutcome::Refused { reason });
            }
            return reload_key_set(
                identity,
                store,
                secret_store,
                &identity_ks,
                &current,
                &candidate,
                grace_secs,
                revoked,
                outgoing.extras,
            )
            .await;
        }
        // Record a newer version seen, quietly: it changes nothing else.
        if candidate.doc_version > current.doc_version {
            let seen = IdentityGeneration {
                doc_version: candidate.doc_version,
                ..current.clone()
            };
            update_current_generation_in_place(identity, store, &identity_ks, &seen).await?;
        }
        debug!("identity unchanged");
        return Ok(ReloadOutcome::Unchanged);
    }

    // Something changed — but is it the *key*, or only metadata? A rotation
    // (retire + grace + eventual key deletion) is only correct when the key
    // material changes. A `protocols`/`mediator_did` change carries no new key
    // and no old key to preserve; retiring the current generation for it would
    // arm a grace window whose expiry later deletes the still-in-use `ka_kid`
    // key, leaving the service with no usable key-agreement key.
    let key_changed = current.signing_kid != candidate.signing_kid
        || current.ka_kid != candidate.ka_kid
        || current.key_material_differs_from(&candidate);
    if !key_changed && current.key_set_differs_from(&candidate) {
        return reload_key_set(
            identity,
            store,
            secret_store,
            &identity_ks,
            &current,
            &candidate,
            grace_secs,
            revoked,
            outgoing.extras,
        )
        .await;
    }
    if !key_changed {
        // Keep the current id — this is the same generation — and update in
        // place, preserving any live retired generations and the key material.
        let updated = IdentityGeneration {
            id: current.id,
            ..candidate.clone()
        };
        update_current_generation_in_place(identity, store, &identity_ks, &updated).await?;
        info!(
            generation = updated.id,
            didcomm = updated.protocols.didcomm,
            tsp = updated.protocols.tsp,
            "identity metadata changed (protocols/mediator) but keys did not — \
             updated in place, no rotation"
        );
        return Ok(ReloadOutcome::MetadataUpdated {
            generation: updated.id,
        });
    }

    // Re-read the secret store. Our in-memory `ServerSecrets` is stale the
    // moment any CLI writes new key material — and a CLI runs in a *different
    // process*, so the new key can only be here.
    let Some(mut secrets) = secret_store.get().await? else {
        return Ok(ReloadOutcome::Refused {
            reason: "secret store holds no server secrets".into(),
        });
    };

    // Refuse to half-rotate. If the key in the store is not the private half of
    // what the document now advertises, the operator published before writing
    // the key. Installing this generation would leave us unable to decrypt
    // anything addressed to it.
    let new_ka = Secret::from_multibase(
        secrets.key_agreement_key_for(&candidate.ka_kid),
        Some(&candidate.ka_kid),
    )
    .map_err(|e| AppError::Config(format!("failed to decode key_agreement_key: {e}")))?;

    if !secret_matches_document(&new_ka, doc.ka_public_multibase.as_deref()) {
        return Ok(ReloadOutcome::Refused {
            reason: format!(
                "the DID document advertises key-agreement key {} but the secret store holds a \
                 different private key — write the new key to the secret store before publishing \
                 the DID (keys, then rotate)",
                candidate.ka_kid
            ),
        });
    }

    // A rotation that reused the verification-method fragment.
    //
    // No overlap is possible here, and not because of any shortcoming in this
    // code: the secrets resolver is keyed by kid and inbound JWEs name their
    // recipient by kid, so two keys cannot both answer to `#key-1`. Whichever we
    // hold, half the peers fail.
    //
    // Take the new key — the document is authoritative, and peers still on the
    // old one heal as their caches expire — and say plainly what could not be
    // done. Rotating onto a *fresh* fragment is what makes the grace window work.
    if current.is_same_kid_rotation(&candidate) {
        establish_generation(
            identity,
            store,
            &identity_ks,
            &candidate,
            secret_store,
            revoked,
        )
        .await?;
        warn!(
            ka_kid = %candidate.ka_kid,
            "the DID document rotated its key-agreement key but kept the same \
             verification-method id ({}) — so NO grace period is possible: a kid identifies \
             exactly one key, and messages already encrypted to the previous one cannot be \
             decrypted. Adopted the new key; peers holding a stale document cannot reach this \
             service until their cache expires. Rotate onto a NEW fragment to get an overlap.",
            candidate.ka_kid
        );
        return Ok(ReloadOutcome::RotatedWithoutOverlap {
            generation: candidate.id,
            ka_kid: candidate.ka_kid,
        });
    }

    // Retire the outgoing generation and stash its key material. Its `Secret`s
    // are still in memory from when it was current, which is the only place the
    // old private key still exists once the store has been overwritten.
    let expires_at = now.saturating_add(grace_secs);
    let mut retiring = current.clone();
    retiring.retired_at = Some(now);
    retiring.expires_at = Some(expires_at);

    // Expired retired material goes with this write, which this service owns.
    prune_retired(identity, store, &mut secrets, now).await;

    if grace_secs > 0 {
        match outgoing.generation {
            Some(mut keys) => {
                // Its own expiry: a crash before the generation records below
                // are written restarts with no retired generation naming it,
                // and the entry alone keeps it decrypting. A hold the VTA
                // already gave the key (a `retiring` key pulled before this
                // reload) outlasts the generation.
                keys.expires_at = secrets
                    .retired
                    .iter()
                    .filter(|r| r.ka_kid == keys.ka_kid)
                    .filter_map(|r| r.expires_at)
                    .max()
                    .max(Some(expires_at));
                secrets.retired.retain(|r| r.ka_kid != keys.ka_kid);
                secrets.retired.push(keys);
            }
            None => warn!(
                id = retiring.id,
                "outgoing generation's key material is not in memory — \
                 it cannot be honoured after a restart"
            ),
        }
    }
    // The replaced pair leaves the pair slots: from here on only its retired
    // entry holds it.
    let signing = secrets.signing_key_for(&candidate.signing_kid).to_string();
    let ka = secrets.key_agreement_key_for(&candidate.ka_kid).to_string();
    super::key_import::settle_pair(
        &mut secrets,
        signing,
        ka,
        &RevokedSet::from_keys(
            candidate
                .key_agreement_set
                .iter()
                .filter_map(|m| m.public_multibase.as_deref()),
        ),
        grace_secs == 0,
    );
    // No revoked key stays in the retired set.
    super::revocation::purge(&mut secrets, revoked);

    // One write: the new keys are already here, and the outgoing key rides
    // along. A crash after this leaves both recoverable.
    secret_store.set(&secrets).await?;

    let identity_ks = store.keyspace(KS_IDENTITY)?;
    let mut batch = store.batch();
    batch.insert(&identity_ks, gen_key(retiring.id), &retiring)?;
    batch.insert(&identity_ks, gen_key(candidate.id), &candidate)?;
    batch.insert(&identity_ks, KEY_CURRENT.as_bytes().to_vec(), &candidate.id)?;
    batch.commit().await?;

    // Swap the live set. The new generation's secrets go into the *same*
    // secrets resolver — it takes `&self`, so every `AppState` holding a clone
    // of the Arc sees them immediately, with no state to re-thread.
    let new_secrets = secrets_for(&candidate, &secrets, revoked);
    // Withdrawn while this rotation held the lock: nothing goes back in.
    resolve_unless_withdrawn(identity, &new_secrets).await;
    let new_extra_kids = extra_kids_for(&candidate, &secrets, revoked);
    let new_current_extra: Vec<_> = extra_ka_keys(&candidate, &secrets, revoked)
        .into_iter()
        .cloned()
        .collect();
    let new_signing_extra = pq_signing_kids_for(&candidate, &secrets, revoked);
    let previously = identity.live_kids();
    // The outgoing signing key stops signing now: a retired generation is kept
    // to decrypt, never to sign. Its private half is in `secrets.retired` for
    // the record; it leaves the resolver and the live set here.
    if retiring.signing_kid != candidate.signing_kid {
        identity
            .secrets_resolver
            .remove_secret(&retiring.signing_kid)
            .await;
    }

    {
        let mut live = identity.live.write().expect("identity lock");
        let mut generations = vec![candidate.clone()];
        if grace_secs > 0 {
            generations.push(retiring.clone());
            generations.extend(live.generations.iter().skip(1).cloned());
        }

        let mut all = new_secrets;
        let mut extra_kids = std::collections::HashMap::new();
        if grace_secs > 0 {
            // Everything the old live set held stays: the retiring generation's
            // keys are exactly the ones peers with a stale document are still
            // encrypting to.
            let retained: std::collections::HashSet<&str> = generations
                .iter()
                .skip(1)
                .flat_map(|g| {
                    std::iter::once(g.ka_kid.as_str()).chain(
                        live.extra_kids
                            .get(&g.id)
                            .into_iter()
                            .flatten()
                            .map(String::as_str),
                    )
                })
                .collect();
            let kept: Vec<Secret> = live
                .secrets
                .iter()
                // Only the retired generations' key-agreement keys: a
                // retired signing key never signs.
                .filter(|s| {
                    s.id != candidate.signing_kid
                        && retained.contains(s.id.as_str())
                        && !all.iter().any(|n| n.id == s.id)
                })
                .cloned()
                .collect();
            all.extend(kept);
            for g in generations.iter().skip(1) {
                if let Some(kids) = live.extra_kids.get(&g.id) {
                    extra_kids.insert(g.id, kids.clone());
                }
            }
        } else if let Some(kids) = live.extra_kids.get(&retiring.id) {
            // Dropped just below, with the rest of its keys.
            extra_kids.insert(retiring.id, kids.clone());
        }
        extra_kids.insert(candidate.id, new_extra_kids);
        let held_over = live.carry_held_over(&mut all);
        live.held_over = held_over;
        live.generations = generations;
        live.secrets = all;
        live.extra_kids = extra_kids;
        live.current_extra = new_current_extra;
        live.signing_extra = new_signing_extra;
    }

    if grace_secs == 0 {
        // Immediate retirement: drop the old key material now. Correct for a
        // compromised key, and the operator opted into the breakage.
        drop_generation_secrets(identity, &retiring).await;
    }
    // The resolver the listener shares holds exactly the new live set: the
    // outgoing generation's post-quantum signing keys leave with it.
    identity.resync_resolver(&previously).await;

    info!(
        new_generation = candidate.id,
        retired_generation = retiring.id,
        ka_kid = %candidate.ka_kid,
        expires_at,
        "service identity rotated"
    );

    Ok(ReloadOutcome::Rotated {
        new_generation: candidate.id,
        retired_generation: retiring.id,
        expires_at,
        listener_changed: retiring.mediator_did != candidate.mediator_did
            || retiring.protocols != candidate.protocols,
    })
}

/// [`ReloadOutcome::KeySetChanged`]: the current generation, updated in place
/// to `candidate` (same id), with its keys reloaded from the secret store.
///
/// The X25519 and signing keys are unchanged (the caller checked), so no
/// generation retires. What changes is which other keys are held: the
/// store is re-read (a CLI in another process wrote the new keys), the
/// current generation's extra key-agreement keys and post-quantum
/// operational keys are reloaded from it, and the held-over keys an import
/// filed are picked up. A key-agreement key that leaves memory — held before,
/// in the store no longer, and not already held over — is held over to
/// decrypt only until the grace period ends, unless it is revoked or there is
/// no grace period. Every key goes through the revocation gate
/// ([`secrets_for`], [`held_over_secrets`]).
///
/// The secrets resolver is the one the listener shares, so the running
/// connection picks up the new set at once (no rebuild, no dropped
/// websocket); the caller names the TSP decryption keys afterwards.
#[allow(clippy::too_many_arguments)]
async fn reload_key_set(
    identity: &ServiceIdentity,
    store: &Store,
    secret_store: &dyn SecretStore,
    identity_ks: &KeyspaceHandle,
    current: &IdentityGeneration,
    candidate: &IdentityGeneration,
    grace_secs: u64,
    revoked: &RevokedSet,
    extras: Vec<super::secret_store::OperatingKey>,
) -> Result<ReloadOutcome, AppError> {
    let Some(mut secrets) = secret_store.get().await? else {
        return Ok(ReloadOutcome::Refused {
            reason: "secret store holds no server secrets".into(),
        });
    };
    let now = now_epoch();

    // The key-agreement keys leaving memory: held as extras, but the store
    // holds them no longer (by kid and key), and no held-over entry keeps
    // them. A revoked key is never kept; a suspended one is, and stays
    // refused.
    let outgoing: Vec<super::secret_store::OperatingKey> = extras
        .into_iter()
        .filter(|k| {
            !secrets
                .operating_keys
                .iter()
                .any(|n| n.kid == k.kid && n.private == k.private)
                && !secrets.retired.iter().any(|r| {
                    r.operating_keys
                        .iter()
                        .any(|o| o.kid == k.kid && o.private == k.private)
                })
        })
        .filter(|k| k.to_secret().is_ok_and(|s| revoked.may_keep(&s)))
        .collect();
    // A key re-issued under its own kid cannot be held beside its successor:
    // the resolver holds one key per kid. It stops decrypting now, and is not
    // kept in the store either, where nothing could load it.
    let (replaced_in_place, leaving): (Vec<_>, Vec<_>) = outgoing
        .into_iter()
        .partition(|k| secrets.operating_keys.iter().any(|n| n.kid == k.kid));
    if !replaced_in_place.is_empty() {
        warn!(
            did = %identity.did,
            replaced = ?replaced_in_place.iter().map(|k| k.kid.as_str()).collect::<Vec<_>>(),
            "key-agreement key(s) re-issued under the same kid stop decrypting at once: a kid \
             names one key, so the old one cannot be held over. Ask the VTA for keys under new \
             fragments to keep an overlap"
        );
    }

    // No revoked key stays anywhere in the store, and expired retired
    // material goes with this write, which this service owns.
    let purged = super::revocation::purge(&mut secrets, revoked);
    prune_retired(identity, store, &mut secrets, now).await;
    let held_over = if grace_secs > 0 && !leaving.is_empty() {
        // Filed under the first leaving key's own kid, which no generation
        // is keyed by (a generation's is its X25519 kid), so only its expiry
        // ends it ([`drop_expired_retired`]).
        let kid = leaving[0].kid.clone();
        let expires_at = now.saturating_add(grace_secs);
        match secrets.retired.iter_mut().find(|r| r.ka_kid == kid) {
            Some(entry) => {
                for key in &leaving {
                    entry.operating_keys.retain(|o| o.kid != key.kid);
                    entry.operating_keys.push(key.clone());
                }
                entry.expires_at = Some(entry.expires_at.unwrap_or(0).max(expires_at));
            }
            None => secrets.retired.push(RetiredKeys {
                ka_kid: kid,
                key_agreement_key: String::new(),
                signing_kid: String::new(),
                signing_key: String::new(),
                operating_keys: leaving.clone().into(),
                expires_at: Some(expires_at),
            }),
        }
        leaving.len()
    } else {
        if !leaving.is_empty() {
            warn!(
                did = %identity.did,
                dropped = leaving.len(),
                "key-agreement key(s) the DID document dropped leave at once: no grace period"
            );
        }
        0
    };
    if held_over > 0 || purged.changed() {
        secret_store.set(&secrets).await?;
    }

    let metadata_changed =
        current.mediator_did != candidate.mediator_did || current.protocols != candidate.protocols;
    let updated = IdentityGeneration {
        id: current.id,
        created_at: current.created_at,
        ..candidate.clone()
    };
    save_current_generation(store, identity_ks, &updated).await?;

    // Rebuild the live set around the updated current generation: its keys
    // from the store, the retired generations' keys as they are, the held-over
    // keys carried, and those the store now files (an import's, and the ones
    // just held over).
    let previously = identity.live_kids();
    let current_secrets = secrets_for(&updated, &secrets, revoked);
    let extra = extra_kids_for(&updated, &secrets, revoked);
    let current_extra: Vec<_> = extra_ka_keys(&updated, &secrets, revoked)
        .into_iter()
        .cloned()
        .collect();
    let signing_extra = pq_signing_kids_for(&updated, &secrets, revoked);
    let filed = held_over_secrets(&secrets, now, revoked);
    {
        let mut live = identity.live.write().expect("identity lock");
        let mut all = current_secrets;
        let retained: std::collections::HashSet<String> = live
            .generations
            .iter()
            .skip(1)
            .flat_map(|g| {
                std::iter::once(g.ka_kid.clone())
                    .chain(live.extra_kids.get(&g.id).into_iter().flatten().cloned())
            })
            .collect();
        let kept: Vec<Secret> = live
            .secrets
            .iter()
            .filter(|s| retained.contains(&s.id) && !all.iter().any(|n| n.id == s.id))
            .cloned()
            .collect();
        all.extend(kept);
        let mut held = live.carry_held_over(&mut all);
        for (secret, expires_at) in filed {
            if all.iter().any(|s| s.id == secret.id) {
                continue;
            }
            held.push((secret.id.clone(), expires_at));
            all.push(secret);
        }
        if let Some(first) = live.generations.first_mut() {
            *first = updated.clone();
        }
        live.extra_kids.insert(updated.id, extra);
        live.current_extra = current_extra;
        live.signing_extra = signing_extra;
        live.held_over = held;
        live.secrets = all;
    }
    identity.resync_resolver(&previously).await;

    info!(
        did = %identity.did,
        generation = updated.id,
        held_over,
        key_agreement_keys = updated.key_agreement_set.len(),
        pq_signing_keys = updated.pq_signing_set.len(),
        "the DID document's key-agreement or post-quantum signing keys changed; reloaded in \
         place (no rotation, no listener rebuild)"
    );
    Ok(ReloadOutcome::KeySetChanged {
        generation: updated.id,
        metadata_changed,
        held_over,
    })
}

/// Whether the secret store holds a key `current` would load — its own
/// keys ([`secrets_for`]) or a held-over one ([`held_over_secrets`]), both
/// filtered by `revoked` (revoked and halted keys) — that the live set does
/// not hold: its own keys by kid and key, a held-over one by kid alone, as
/// `carry_held_over` keeps the live key where a kid is shared (so a
/// differing held-over key cannot make every reload reload again).
async fn store_holds_unloaded_keys(
    identity: &ServiceIdentity,
    secret_store: &dyn SecretStore,
    current: &IdentityGeneration,
    revoked: &RevokedSet,
) -> Result<bool, AppError> {
    let Some(secrets) = secret_store.get().await? else {
        return Ok(false);
    };
    let public = |s: &Secret| s.get_public_keymultibase().ok();
    let own = secrets_for(current, &secrets, revoked);
    let held_over = held_over_secrets(&secrets, now_epoch(), revoked);
    let live = identity.live.read().expect("identity lock");
    let own_missing = own.iter().any(|w| {
        !live
            .secrets
            .iter()
            .any(|l| l.id == w.id && public(l) == public(w))
    });
    let held_over_missing = held_over
        .iter()
        .any(|(w, _)| !live.secrets.iter().any(|l| l.id == w.id));
    Ok(own_missing || held_over_missing)
}

/// Record generation 0 for the first time, replacing the boot-time placeholder.
///
/// The placeholder's kids were guessed (`#key-0` / `#key-1`), so the secrets
/// resolver and the listener profile are keyed on fragments the document may not
/// use. Both have to be re-keyed onto the document's real kids — and the stale
/// entries dropped, or an inbound JWE addressed to the real kid would find no
/// secret while a fabricated one lingered.
/// Update the current generation's non-key attributes (`protocols`,
/// `mediator_did`) in place.
///
/// Unlike [`establish_generation`], this does **not** touch key material or the
/// live set's retired generations: the kids are unchanged, so the secrets
/// resolver already holds exactly the right keys, and any generation still in
/// its grace window must keep decrypting. Only the current generation's record
/// (store) and its in-memory copy are rewritten.
async fn update_current_generation_in_place(
    identity: &ServiceIdentity,
    store: &Store,
    identity_ks: &KeyspaceHandle,
    updated: &IdentityGeneration,
) -> Result<(), AppError> {
    save_current_generation(store, identity_ks, updated).await?;
    let mut live = identity.live.write().expect("identity lock");
    if let Some(first) = live.generations.first_mut() {
        *first = updated.clone();
    } else {
        live.generations = vec![updated.clone()];
    }
    Ok(())
}

async fn establish_generation(
    identity: &ServiceIdentity,
    store: &Store,
    identity_ks: &KeyspaceHandle,
    generation: &IdentityGeneration,
    secret_store: &dyn SecretStore,
    revoked: &RevokedSet,
) -> Result<(), AppError> {
    let Some(secrets) = secret_store.get().await? else {
        return Err(AppError::Config(
            "secret store holds no server secrets".into(),
        ));
    };

    save_current_generation(store, identity_ks, generation).await?;

    // Drop the placeholder's key material before inserting the real thing.
    let placeholder = identity.current();
    identity
        .secrets_resolver
        .remove_secret(&placeholder.ka_kid)
        .await;
    identity
        .secrets_resolver
        .remove_secret(&placeholder.signing_kid)
        .await;

    let previously = identity.live_kids();
    let new_secrets = secrets_for(generation, &secrets, revoked);
    resolve_unless_withdrawn(identity, &new_secrets).await;

    {
        let mut live = identity.live.write().expect("identity lock");
        let mut new_secrets = new_secrets;
        let held_over = live.carry_held_over(&mut new_secrets);
        live.held_over = held_over;
        live.generations = vec![generation.clone()];
        live.secrets = new_secrets;
        live.extra_kids = [(generation.id, extra_kids_for(generation, &secrets, revoked))]
            .into_iter()
            .collect();
        live.current_extra = extra_ka_keys(generation, &secrets, revoked)
            .into_iter()
            .cloned()
            .collect();
        live.signing_extra = pq_signing_kids_for(generation, &secrets, revoked);
    }
    identity.resync_resolver(&previously).await;

    Ok(())
}

/// Extract a generation's key material from the in-memory live set, so it can
/// be persisted as retired.
///
/// The private key is read back out of the `Secret`s the profile is holding —
/// after the CLI has overwritten `ServerSecrets`, this is the only copy left.
fn retired_keys_for(
    identity: &ServiceIdentity,
    generation: &IdentityGeneration,
) -> Option<RetiredKeys> {
    let live = identity.live.read().expect("identity lock");

    let find = |kid: &str| {
        live.secrets
            .iter()
            .find(|s| s.id == kid)
            .and_then(|s| s.get_private_keymultibase().ok())
    };

    Some(RetiredKeys {
        ka_kid: generation.ka_kid.clone(),
        key_agreement_key: find(&generation.ka_kid)?,
        signing_kid: generation.signing_kid.clone(),
        // Retired material only decrypts: a signing key no longer in memory
        // (revoked, say) does not cost the key-agreement key its grace.
        signing_key: find(&generation.signing_kid).unwrap_or_default(),
        // The current generation's other key-agreement keys go with it.
        operating_keys: if live.generations.first().map(|g| g.id) == Some(generation.id) {
            live.current_extra.clone().into()
        } else {
            Default::default()
        },
        expires_at: None,
    })
}

/// Remove a generation's key material from the secrets resolver and the live
/// set. After this, inbound messages addressed to its kids no longer decrypt.
async fn drop_generation_secrets(identity: &ServiceIdentity, generation: &IdentityGeneration) {
    // Every kid the generation answered to, less any a surviving generation
    // still answers to: the current generation commonly keeps the signing kid
    // across a key-agreement rotation, and a raise may keep a key under its
    // kid, and the resolver holds one key per kid.
    let doomed: Vec<String> = {
        let live = identity.live.read().expect("identity lock");
        let mut kids = vec![generation.ka_kid.clone(), generation.signing_kid.clone()];
        kids.extend(
            live.extra_kids
                .get(&generation.id)
                .into_iter()
                .flatten()
                .cloned(),
        );
        let surviving: std::collections::HashSet<&str> = live
            .generations
            .iter()
            .filter(|g| g.id != generation.id)
            .flat_map(|g| {
                // A retired survivor never signs: only the current
                // generation's signing kid is in use.
                let signing = g.retired_at.is_none().then_some(g.signing_kid.as_str());
                std::iter::once(g.ka_kid.as_str()).chain(signing).chain(
                    live.extra_kids
                        .get(&g.id)
                        .into_iter()
                        .flatten()
                        .map(String::as_str),
                )
            })
            .chain(live.held_over.iter().map(|(k, _)| k.as_str()))
            .collect();
        kids.retain(|k| !surviving.contains(k.as_str()));
        kids.sort();
        kids.dedup();
        kids
    };
    for kid in &doomed {
        identity.secrets_resolver.remove_secret(kid).await;
    }

    let mut live = identity.live.write().expect("identity lock");
    live.generations.retain(|g| g.id != generation.id);
    live.secrets.retain(|s| !doomed.contains(&s.id));
    live.extra_kids.remove(&generation.id);
}

// ---------------------------------------------------------------------------
// Expiry
// ---------------------------------------------------------------------------

/// How often the expiry sweep runs.
///
/// Local and cheap — it compares timestamps against the in-memory live set and
/// reads the store; it touches no network. Not configurable, deliberately:
/// operators wanting prompter retirement should shorten
/// `identity.rotation_grace_period`, not the sweep interval. Mirrors
/// `purge_sweep`.
pub const DEFAULT_SWEEP_INTERVAL: std::time::Duration = std::time::Duration::from_secs(60);

/// How often the identity is re-resolved from its DID document.
///
/// Deliberately **five times slower than the expiry sweep**. Re-resolving means
/// invalidating our own DID-cache entry and fetching the document over the
/// network; running that every 60s would mean ~1,400 self-resolves a day per
/// service, for a check that is redundant on control and server (their publish
/// hooks already catch the change the moment it happens).
///
/// Five minutes is comfortably inside any sane grace period — the default is an
/// hour — so nothing is at risk from noticing a rotation a few minutes late. The
/// witness is the one service for which this is the *only* trigger, and even
/// there 5 minutes against a 1-hour window is ample.
pub const DEFAULT_RELOAD_INTERVAL: std::time::Duration = std::time::Duration::from_secs(300);

/// Retire every generation whose grace period has elapsed, and drop every
/// held-over decrypt-only key whose time has passed, returning how many
/// generations and keys left the live set (non-zero: rebuild the listener).
///
/// Purely local: no DID resolution, no network. That is why it can run on a
/// tight interval — see [`DEFAULT_RELOAD_INTERVAL`] for the part that cannot.
///
/// Also reconciles the in-memory live set against the store: a generation whose
/// record has been **deleted out of band** — by the offline `identity-retire-now`
/// CLI, or by another process sharing the store — is dropped here too. Without
/// this, a CLI retire would remove the record and the key from disk while the
/// running process happily kept decrypting with the copy in its resolver, which
/// is precisely the opposite of what someone reaching for the kill switch wants.
///
/// Takes no secret store: the sweep never writes it (a CLI in another process
/// may be writing it, and the store has no compare-and-swap), so that is
/// held by the signature rather than by care. Expired retired material is
/// pruned by the next write this service owns.
///
/// When anything left, the TSP decryption keys are named afresh
/// ([`ServiceIdentity::apply_tsp_decryption_kids`]), so an expired key stops
/// being named at once.
pub async fn run_sweep_once(identity: &ServiceIdentity, store: &Store) -> u64 {
    let left = sweep_once_locked(identity, store).await;
    if left > 0 {
        identity.recheck_coverage();
        identity.apply_tsp_decryption_kids().await;
    }
    left
}

/// [`run_sweep_once`], under the rotation lock.
async fn sweep_once_locked(identity: &ServiceIdentity, store: &Store) -> u64 {
    // Under the rotation lock, so a sweep never interleaves with a rotation's
    // change to the live set. It reads the secret store not at all, and
    // writes it never.
    let _guard = identity.rotation.lock().await;
    let now = now_epoch();
    let live = identity.generations();

    // Which generations does the store still vouch for?
    let persisted: Vec<u64> = match store.keyspace(KS_IDENTITY) {
        Ok(ks) => match load_generations(&ks, now).await {
            Ok(records) => records.iter().map(|g| g.id).collect(),
            Err(e) => {
                warn!("identity sweep: could not read generations: {e}");
                return 0;
            }
        },
        Err(e) => {
            warn!("identity sweep: could not open the identity keyspace: {e}");
            return 0;
        }
    };

    let current_id = live.first().map(|g| g.id);
    let doomed_ids: Vec<u64> = live
        .iter()
        .filter(|g| {
            // Never drop the current generation: it is the key the service is
            // actively using, and losing it would leave us unable to decrypt
            // anything at all. Its store record is rewritten on every rotation,
            // so a transient read miss must not take it out.
            if Some(g.id) == current_id {
                return false;
            }
            !g.is_live(now) || !persisted.contains(&g.id)
        })
        .map(|g| g.id)
        .collect();

    // Expired keys stop decrypting here, in memory. The sweep never writes the
    // secret store: a CLI writes it from another process, out of reach of the
    // rotation lock, and the store has no compare-and-swap, so a sweep's write
    // could put back a stale copy over the CLI's. Expired retired material is
    // pruned from the store by the next write this service owns
    // ([`prune_retired`]); it is never loaded meanwhile.
    let held_over_dropped = drop_expired_held_over(identity, now).await as u64;

    if doomed_ids.is_empty() {
        return held_over_dropped;
    }

    // Safety net: expiring a generation removes its `ka_kid`'s key material from
    // the resolver. Never expire one whose `ka_kid` is still used by a surviving
    // generation — that would strip the key the survivor (usually the current
    // generation) is still using and leave the service with no usable
    // key-agreement key. Post-fix a retired generation never shares the current
    // `ka_kid`; this catches leftover damage from a server that rotated wrongly
    // before that fix, so that a grace expiry can never disarm it.
    let surviving_ka_kids: std::collections::HashSet<&str> = live
        .iter()
        .filter(|g| !doomed_ids.contains(&g.id))
        .map(|g| g.ka_kid.as_str())
        .collect();
    let mut to_expire: Vec<IdentityGeneration> = Vec::new();
    let mut rescued: Vec<u64> = Vec::new();
    for g in live.iter().filter(|g| doomed_ids.contains(&g.id)) {
        if surviving_ka_kids.contains(g.ka_kid.as_str()) {
            rescued.push(g.id);
        } else {
            to_expire.push(g.clone());
        }
    }
    if !rescued.is_empty() {
        error!(
            ?rescued,
            "identity sweep: NOT expiring generation(s) whose key-agreement key is still used by \
             a surviving generation — expiring them would strip the key in active use and leave \
             no usable key-agreement key. This indicates a same-`ka_kid` rotation that should no \
             longer happen (see reload_service_identity's metadata-vs-key split); the shared key \
             material stays loaded until the drift is resolved."
        );
    }

    let mut reaped = 0;
    for generation in &to_expire {
        if let Err(e) = expire_generation(identity, store, None, generation).await {
            warn!(id = generation.id, "failed to expire generation: {e}");
            continue;
        }
        info!(
            id = generation.id,
            ka_kid = %generation.ka_kid,
            "identity generation expired — its key material is no longer honoured"
        );
        reaped += 1;
    }

    reaped + held_over_dropped
}

/// Remove from `retired` every entry no generation in `named` names whose
/// own expiry has passed, or which has none (it went with its generation);
/// returns how many were removed.
fn drop_expired_retired(
    retired: &mut Vec<RetiredKeys>,
    named: &[IdentityGeneration],
    now: u64,
) -> usize {
    let before = retired.len();
    retired.retain(|r| {
        r.expires_at.is_some_and(|at| at > now) || named.iter().any(|g| g.ka_kid == r.ka_kid)
    });
    before - retired.len()
}

/// Expire one generation early, regardless of its grace period — the kill
/// switch.
///
/// This is the compromise response. Inbound messages still addressed to the old
/// key-agreement key stop decrypting the moment this returns, and that is the
/// point: a compromised key must stop being honoured immediately, breakage
/// accepted.
pub async fn retire_generation_now(
    identity: &ServiceIdentity,
    store: &Store,
    secret_store: &dyn SecretStore,
    generation_id: u64,
) -> Result<(), AppError> {
    let _guard = identity.rotation.lock().await;

    let generations = identity.generations();
    let Some(generation) = generations.iter().find(|g| g.id == generation_id) else {
        return Err(AppError::validation(
            crate::server::error::ValidationKind::Other,
            format!("no live identity generation with id {generation_id}"),
        ));
    };

    if generation.retired_at.is_none() {
        return Err(AppError::Config(
            "refusing to expire the current generation — rotate to a new one first".into(),
        ));
    }

    let expired = expire_generation(identity, store, Some(secret_store), generation).await;
    drop(_guard);
    identity.recheck_coverage();
    identity.apply_tsp_decryption_kids().await;
    expired?;
    Ok(())
}

/// Drop a generation: from the secrets resolver, the live set, the store, and
/// the secret store. The caller holds the rotation lock.
async fn expire_generation(
    identity: &ServiceIdentity,
    store: &Store,
    secret_store: Option<&dyn SecretStore>,
    generation: &IdentityGeneration,
) -> Result<(), AppError> {
    // Key material first. If a later step fails we have still stopped honouring
    // the key, which is the direction to fail in.
    drop_generation_secrets(identity, generation).await;

    // Only the operator's kill switch writes the secret store; the sweep
    // passes `None` and the next owned write prunes the entry.
    if let Some(secret_store) = secret_store
        && let Some(mut secrets) = secret_store.get().await?
    {
        let before = secrets.retired.len();
        secrets.retired.retain(|r| r.ka_kid != generation.ka_kid);
        if secrets.retired.len() != before {
            secret_store.set(&secrets).await?;
        }
    }

    let identity_ks = store.keyspace(KS_IDENTITY)?;
    identity_ks.remove(gen_key(generation.id)).await?;

    Ok(())
}

#[cfg(test)]
#[path = "identity_tests.rs"]
mod tests;
