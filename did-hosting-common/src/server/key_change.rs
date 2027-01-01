//! Following a change the VTA makes to the service's own keys: the notice
//! (`vta/contexts/secrets/changed/0.2`), and the answer that lets the VTA
//! publish the new keys and later remove the old ones
//! (`vta/contexts/secrets/adopted/0.2`).
//!
//! The VTA mints new keys, tells their holder of record, and publishes them
//! only once the holder has proved it holds them (VTI-KEY-228). Without the
//! answer the change waits for an administrator.
//!
//! 1. [`KeyPull::hear`] takes a notice: only one whose proof verifies as the
//!    VTA the held credential names, addressed to that credential, about this
//!    service's DID and context. It keeps the change (`OpenChange`) in the
//!    store, so a restart still answers, and has the pull fetch the keys at
//!    once.
//! 2. The pull installs the release and notes which bundle it was
//!    (`note_release`).
//! 3. [`KeyPull::follow_change`], after the reload, reads the secret store
//!    back, checks that the new key-agreement keys decrypt, proves every key
//!    the notice challenges, and answers. It does not answer when the service
//!    could not go on without the keys the change replaces, whichever they are
//!    (`KeyPull::objects`): the change can still be ended then, and no more
//!    once the new keys are published.
//!
//! **The other phases** go the same way: the keys are fetched, their states
//! say what to do with each (`key_order`), and the answer is sent
//! once it is done and only if it is true (`KeyPull::done`).
//!
//! - `switch`, answered `switched`: the service signs and sends with the new
//!   keys. The messaging client sends with the first X25519 key of the
//!   published document it holds, and the VTA publishes the old one first. So
//!   while the old one is held to decrypt, a new X25519 key is not sent with,
//!   and the VTA gets no answer: an administrator confirms that step.
//! - `retire`, answered `retired`: an old signing key is destroyed, an old
//!   key-agreement key held to decrypt until the latest `holdUntil` given.
//! - `revoke`, answered `revoked`: the keys the notice names are destroyed
//!   when it is heard, before anything is fetched.
//!
//! One change is followed at a time, the one of the newest notice. The VTA
//! repeats a notice it has no answer to.
//!
//! **Several nodes on one store** share the credential, and a mediator holds
//! one connection for each DID. So one node, the owner of a lease in the
//! store, listens and answers; the others fetch when they see the change. Each
//! node keeps a row there at all times, which says what it holds, so the one
//! that answers knows whom to wait for (`LeaseRow`, `NodeRow`). A store
//! only one process can open needs none of it ([`Store::is_shared`]).

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use affinidi_data_integrity::signer::Signer as _;
use affinidi_tdk::secrets_resolver::SecretsResolver as _;
use affinidi_tdk::secrets_resolver::secrets::{KeyType as SecretKeyType, Secret};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as BASE64;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tokio::sync::mpsc;
use tracing::{debug, info, warn};
use vta_sdk::credentials::CredentialBundle;
use vta_sdk::keys::KeyType;
use vta_sdk::sealed_transfer::hpke::{MlKem1024Secret, XWingSecret};
use vta_sdk::sealed_transfer::possession::{self, OpeningKey};
use zeroize::Zeroizing;

use super::identity::{
    PostQuantumSigningKey, ServiceIdentity, enforce_revocations, listed_in_order,
    own_document_as_published, signing_set,
};
use super::key_pull::{AnswerRequest, KeyPull, MAX_REPLY_SKEW_SECS, PullContext, read_credential};
use super::log_limit::{DEFAULT_INTERVAL_SECS, WarnLimit};
use super::revocation::{self, RevokedSet};
use super::secret_store::ServerSecrets;
use super::store::{KS_IDENTITY, KeyspaceHandle, Store};

/// The notice.
pub const CHANGED: &str = vta_sdk::trust_tasks::TASK_CONTEXTS_SECRETS_CHANGED_0_2;
/// The answer.
pub const ADOPTED: &str = vta_sdk::trust_tasks::TASK_CONTEXTS_SECRETS_ADOPTED_0_2;

/// The identity-keyspace row of the change being followed
/// (`key-pull:change:<did>` → [`OpenChange`]). Not carried by a backup: the
/// VTA repeats a notice it has no answer to.
const CHANGE_PREFIX: &str = "key-pull:change:";
/// The row of the node that listens and answers ([`LeaseRow`]).
const LEASE_KEY: &str = "key-pull:listener";
/// The rows of the nodes that share the store ([`NodeRow`]).
const NODE_PREFIX: &str = "key-pull:node:";

/// How long the listening node keeps its lease without renewing it.
const LEASE_SECS: u64 = 60;
/// How long after a notice a node that is just starting has to show itself.
const NODES_SETTLE_SECS: u64 = 60;
/// How often a node renews its row while no change is open.
const NODE_ROW_SECS: u64 = 60;
/// How long an answer waits for another node before that is a warning, and how
/// often it is said again.
const WAIT_WARN_SECS: u64 = 300;
const WAIT_WARN_AGAIN_SECS: u64 = 1800;
/// A node's row not renewed for this long is a stopped node's.
const NODE_STALE_SECS: u64 = 180;
/// A notice issued longer ago is not acted on: the VTA repeats, as a new
/// document, one it still wants answered.
const MAX_NOTICE_AGE_SECS: u64 = 86_400;
/// How long after a notice's `adoptBefore` an answer is still tried: the VTA
/// takes a late one while the change is open.
const LATE_ANSWER_SECS: u64 = 7 * 86_400;
/// How many notices are remembered, so that a repeated document does nothing.
const KEEP_HEARD: usize = 256;
/// How often the VTA is asked which tasks it serves while it is not known to
/// take the answer, and the most added to that at random, so that the services
/// started together do not ask together.
const ASK_SERVED_SECS: u64 = 86_400;
const ASK_SERVED_SPREAD_SECS: u64 = 7_200;
/// The first wait before an answer is tried again, and the longest.
const RETRY_SECS: u64 = 30;
const RETRY_MAX_SECS: u64 = 3600;
/// How long after an objection to a change the keys are fetched again, to see
/// whether it still stands.
const OBJECT_AGAIN_SECS: u64 = 3600;

/// Where a change stands, in the order the phases come. `Revoke` is no step
/// of a planned change: it is a change of its own.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
enum Phase {
    Deliver,
    Switch,
    Retire,
    Revoke,
}

impl Phase {
    /// What the holder calls having done it.
    fn answer(self) -> &'static str {
        match self {
            Self::Deliver => "loaded",
            Self::Switch => "switched",
            Self::Retire => "retired",
            Self::Revoke => "revoked",
        }
    }
}

/// What the VTA asks as proof that a key is held.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged, rename_all_fields = "camelCase")]
enum Challenge {
    /// For a key-agreement key: open this value.
    Sealed {
        key_id: String,
        suite: String,
        enc: String,
        ciphertext: String,
    },
    /// For a signing key: sign this nonce.
    Sign { key_id: String, nonce: String },
}

impl Challenge {
    fn key_id(&self) -> &str {
        match self {
            Self::Sealed { key_id, .. } | Self::Sign { key_id, .. } => key_id,
        }
    }
}

/// The members of a notice the service reads, once its schema is checked.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct NoticePayload {
    change_id: String,
    phase: Phase,
    #[serde(default)]
    add: Vec<String>,
    #[serde(default)]
    switch: Vec<String>,
    #[serde(default)]
    retire: Vec<String>,
    #[serde(default)]
    revoke: Vec<String>,
    hold_until: Option<String>,
    /// Present in every notice of a raise, and in no other
    /// (`vta/dids/_shared` CONVENTIONS §22.10).
    carried: Option<Vec<String>>,
    #[serde(default)]
    challenges: Vec<Challenge>,
    adopt_before: String,
}

/// The change being followed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct OpenChange {
    change_id: String,
    phase: Phase,
    /// The keys to load, or to use from `switch` on.
    add: Vec<String>,
    /// The keys to retire or to destroy.
    #[serde(default)]
    remove: Vec<String>,
    /// The public signing keys held when the VTA first said to switch, without
    /// the new ones: the notice does not name those it replaces. `None` while
    /// they could not be read.
    #[serde(default)]
    replaces: Option<BTreeSet<String>>,
    /// The public keys a revocation destroys, by the id it names them by. Read
    /// once and then kept: an id can come to stand for another key, a public
    /// key cannot.
    #[serde(default)]
    revoked: BTreeMap<String, BTreeSet<String>>,
    /// Until when (Unix seconds) the retired ones are held to decrypt.
    #[serde(default)]
    hold_until: Option<u64>,
    carried: Option<Vec<String>>,
    challenges: Vec<Challenge>,
    /// When the VTA issued the notice (Unix seconds).
    issued_at: u64,
    /// When the change was opened, or opened again after it was settled, and by
    /// when the VTA expects an answer to its last notice (Unix seconds).
    noted_at: u64,
    adopt_before: u64,
    /// The release installed since the notice; none yet, or none that fits.
    release: Option<LoadedRelease>,
    /// Nothing more is sent for this phase: the VTA recorded the answer, or
    /// refused it for good, or the service cannot answer.
    settled: bool,
    /// Answers that failed, and no further one before this Unix second.
    attempts: u32,
    not_before: u64,
    /// When (Unix seconds) the operator was last told that the service could not
    /// go on without the keys this change replaces, so that it does not say
    /// `loaded`.
    #[serde(default)]
    objected_at: Option<u64>,
    /// While the service objects: when (Unix seconds) the keys are fetched again
    /// to see whether that still stands, if no release has come by then.
    #[serde(default)]
    look_again_at: Option<u64>,
}

impl OpenChange {
    /// Whether an answer is still owed at `now`.
    fn owes_answer(&self, now: u64) -> bool {
        !self.settled && now <= self.adopt_before.saturating_add(LATE_ANSWER_SECS)
    }

    /// Every key the answer says is held, and the states it may have been
    /// released in. None for a revocation: what replaces the key may be gone
    /// itself by now.
    fn keys(&self) -> impl Iterator<Item = (&str, &'static [KeyState])> {
        let states: &[KeyState] = match self.phase {
            Phase::Deliver => &[KeyState::Staged, KeyState::Active],
            _ => &[KeyState::Active],
        };
        let new = self.add.iter().filter(|_| self.phase != Phase::Revoke);
        let kept = self.carried.iter().flatten();
        new.map(move |k| (k.as_str(), states))
            .chain(kept.map(|k| (k.as_str(), &[KeyState::Active][..])))
    }

    /// Whether `release` still gives a key the change takes away. One that
    /// retires may come to be held, and no other.
    fn still_given(&self, release: &LoadedRelease) -> Option<&str> {
        let given = |kid: &&String| {
            release.keys.get(*kid).is_some_and(|(_, state)| {
                self.phase != Phase::Retire || *state != KeyState::Retiring
            })
        };
        self.remove.iter().find(given).map(String::as_str)
    }

    /// Every public key this revocation destroys, as far as they are known.
    fn revoked_keys(&self) -> RevokedSet {
        RevokedSet::from_keys(self.revoked.values().flatten())
    }

    /// The ids it revokes for which no public key is known yet.
    fn unknown(&self) -> Vec<String> {
        let mut kids = self.remove.clone();
        kids.retain(|kid| !self.revoked.contains_key(kid));
        kids
    }

    /// What a node has done when it says so: this step, on `release`.
    fn step(&self, release: &LoadedRelease) -> String {
        format!("{} {}", self.phase.answer(), release.digest)
    }

    /// Whether it may replace keys without saying which: a raise replaces none,
    /// and the later notices come after the new keys are published.
    fn takes_keys_unnamed(&self) -> bool {
        self.phase == Phase::Deliver && self.carried.is_none()
    }

    /// What it would leave the service at `did` to sign with, beside the new
    /// `keys`. Nothing speaks against it while the DID document cannot be read.
    fn leaves(
        &self,
        did: &str,
        document: Option<&Value>,
        keys: &BTreeMap<String, Secret>,
    ) -> Outlook {
        let Some(document) = document.filter(|_| self.takes_keys_unnamed()) else {
            return Outlook::Good;
        };
        let listed: Vec<_> = signing_set(did, document)
            .into_iter()
            .filter(|m| !self.add.contains(&m.kid))
            .map(|m| KeyType::from_public_multibase(m.public_multibase.as_deref()?))
            .collect();
        let new: Vec<_> = keys
            .values()
            .filter(|key| is_signing(key))
            .map(|key| KeyType::from_public_multibase(&key.get_public_keymultibase().ok()?))
            .collect();
        outlook(&listed, &new)
    }

    /// Whether the operator was told of an objection, and not long ago.
    fn objected_lately(&self, now: u64) -> bool {
        let again = |at: u64| at.saturating_add(OBJECT_AGAIN_SECS);
        self.objected_at.is_some_and(|at| now < again(at))
    }

    /// Put the next attempt off, longer each time.
    fn back_off(&mut self, now: u64) {
        let wait = RETRY_SECS
            .saturating_mul(1 << self.attempts.min(16))
            .min(RETRY_MAX_SECS);
        self.attempts = self.attempts.saturating_add(1);
        self.not_before = now.saturating_add(wait);
    }
}

/// How a release gave a key.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub(super) enum KeyState {
    Active,
    Staged,
    Retiring,
    /// A state this build does not know.
    Other,
}

/// The release an answer names, by what is public in it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(super) struct LoadedRelease {
    pub(super) digest: String,
    pub(super) version: u64,
    /// Key id → its public multikey and its state.
    pub(super) keys: BTreeMap<String, (String, KeyState)>,
}

/// Which node listens and answers, and until when.
#[derive(Debug, Serialize, Deserialize)]
struct LeaseRow {
    node: String,
    until: u64,
}

/// What a node says of itself, open change or not. A node that has nothing to
/// say of the change is one to wait for.
#[derive(Debug, Serialize, Deserialize)]
struct NodeRow {
    at: u64,
    /// The change it last saw, and what it has done for it
    /// ([`OpenChange::step`]).
    #[serde(default)]
    change_id: Option<String>,
    #[serde(default)]
    step: Option<String>,
}

/// What [`KeyPull::follow_change`] needs of its caller.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Follow {
    /// Nothing.
    Done,
    /// The secret store holds keys the service has not loaded: reload, then
    /// call it again.
    Reload,
}

/// What a node keeps in memory about the changes it follows.
pub(super) struct Changes {
    /// This process, among those that share the store.
    node: String,
    /// It holds the lease ([`KeyPull::may_listen`]).
    leads: AtomicBool,
    /// When the VTA is next asked which tasks it serves; 0 before the first
    /// look.
    ask_served_at: AtomicU64,
    /// The ids of the notices heard.
    heard: Mutex<VecDeque<String>>,
    /// The notice and release this node has fetched the keys for of its own
    /// accord ([`asked`]).
    fetched_for: Mutex<Option<String>>,
    /// The notice and release this node has reloaded for.
    reloaded_for: Mutex<Option<String>>,
    /// When it last wrote its [`NodeRow`]; 0 before the first.
    reported_at: AtomicU64,
    /// The notice and release it last said it has done its part for; none since
    /// it said that it has not.
    said_done: Mutex<Option<String>>,
    /// The revocation whose keys it has destroyed ([`destroyed`]).
    destroyed: Mutex<Option<String>>,
    /// The notice and release it last said of that it is not known whether the
    /// service can go on after the change.
    unclear_for: Mutex<Option<String>>,
    /// When it last warned that its answer waits for another node; 0 before.
    warned_at: AtomicU64,
    /// Whose notices it believes: the VTA's DID and the DID of the credential,
    /// as last read. So a notice that is not believed costs no read of the
    /// secret store.
    parties: Mutex<Option<(String, String)>>,
}

impl Default for Changes {
    fn default() -> Self {
        Self {
            node: uuid::Uuid::new_v4().to_string(),
            leads: AtomicBool::new(false),
            ask_served_at: AtomicU64::new(0),
            heard: Mutex::default(),
            fetched_for: Mutex::default(),
            reloaded_for: Mutex::default(),
            reported_at: AtomicU64::new(0),
            said_done: Mutex::default(),
            destroyed: Mutex::default(),
            unclear_for: Mutex::default(),
            warned_at: AtomicU64::new(0),
            parties: Mutex::default(),
        }
    }
}

fn lock<T>(slot: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    slot.lock().unwrap_or_else(|p| p.into_inner())
}

/// What a node does once, whether it succeeds or not: something for this
/// notice and release. The VTA repeats a notice it has no answer to, with the
/// same release, and each time the node tries again. Only a newer notice is
/// followed, so one that is sent again by somebody else gives no new try.
fn asked(change: &OpenChange, release: &LoadedRelease) -> String {
    format!(
        "{} {} {}",
        change.change_id,
        change.issued_at,
        change.step(release)
    )
}

/// The revocation `change` and the keys it is known to destroy.
fn destroyed(change: &OpenChange) -> String {
    format!(
        "{} {} {:?}",
        change.change_id, change.issued_at, change.revoked
    )
}

/// Set `slot` to `value`; whether it held something else.
fn is_news(slot: &Mutex<Option<String>>, value: &str) -> bool {
    let mut slot = lock(slot);
    let news = slot.as_deref() != Some(value);
    *slot = Some(value.to_string());
    news
}

impl Changes {
    /// Remember whose notices are believed: `credential`'s.
    fn believe(&self, credential: &CredentialBundle) -> (String, String) {
        let parties = (credential.vta_did.clone(), credential.did.clone());
        *lock(&self.parties) = Some(parties.clone());
        parties
    }

    /// Whether to warn at `now` that the answer to `change` still waits.
    fn warns_of_wait(&self, change: &OpenChange, now: u64) -> bool {
        let last = self.warned_at.load(Ordering::SeqCst);
        let due = now >= change.noted_at.saturating_add(WAIT_WARN_SECS)
            && (last == 0 || now >= last.saturating_add(WAIT_WARN_AGAIN_SECS));
        if due {
            self.warned_at.store(now, Ordering::SeqCst);
        }
        due
    }

    /// Whether the document `id` was heard before; it is remembered.
    fn heard_before(&self, id: &str) -> bool {
        let mut heard = lock(&self.heard);
        if heard.iter().any(|h| h == id) {
            return true;
        }
        if heard.len() == KEEP_HEARD {
            heard.pop_front();
        }
        heard.push_back(id.to_string());
        false
    }
}

/// The identity keyspace, its scans consistent: what another node wrote is
/// what an answer waits for.
fn rows(store: &Store) -> Result<KeyspaceHandle, String> {
    store
        .keyspace_consistent_with_scans(KS_IDENTITY)
        .map_err(|e| e.to_string())
}

fn change_key(did: &str) -> Vec<u8> {
    format!("{CHANGE_PREFIX}{did}").into_bytes()
}

/// The change being followed for `did`, if any. A row that cannot be read is
/// none: the VTA repeats its notice.
async fn load(store: &Store, did: &str) -> Result<Option<OpenChange>, String> {
    let raw = rows(store)?
        .get_raw(change_key(did))
        .await
        .map_err(|e| e.to_string())?;
    Ok(raw.and_then(|raw| serde_json::from_slice(&raw).ok()))
}

/// Change the row of the change `change_id`, durably. Nothing happens when the
/// store follows another change by now. Compared and set, since the nodes that
/// share a store all write it.
async fn update(
    store: &Store,
    did: &str,
    change_id: &str,
    edit: impl Fn(&mut OpenChange),
) -> Result<(), String> {
    let ks = rows(store)?;
    for _ in 0..8 {
        let raw = ks
            .get_raw(change_key(did))
            .await
            .map_err(|e| e.to_string())?;
        let Some(mut change) = raw
            .as_deref()
            .and_then(|raw| serde_json::from_slice::<OpenChange>(raw).ok())
            .filter(|c| c.change_id == change_id)
        else {
            return Ok(());
        };
        edit(&mut change);
        let new = serde_json::to_vec(&change).map_err(|e| e.to_string())?;
        if raw.as_deref() == Some(new.as_slice()) {
            return Ok(());
        }
        let swapped = ks
            .compare_and_swap_raw(change_key(did), raw, new)
            .await
            .map_err(|e| e.to_string())?;
        if swapped {
            return store.persist().await.map_err(|e| e.to_string());
        }
    }
    Err("the record of the key change kept changing".into())
}

/// Note `release`, just installed, on the change being followed: the bundle an
/// answer names. Without an open change nothing is written.
pub(super) async fn note_release(
    store: &Store,
    did: &str,
    release: &LoadedRelease,
) -> Result<(), String> {
    let Some(change) = load(store, did).await? else {
        return Ok(());
    };
    if change.settled {
        return Ok(());
    }
    update(store, did, &change.change_id, |change| {
        if change
            .release
            .as_ref()
            .is_none_or(|held| held.version <= release.version)
        {
            change.release = Some(release.clone());
        }
    })
    .await
}

/// What the VTA's last verified notice had the service switch to and from. Empty
/// while it only delivered keys, or revoked others, and in a raise, which adds
/// keys beside the ones in use and replaces none.
#[derive(Debug, Default)]
pub(super) struct Switched {
    /// The ids of the keys to use.
    pub(super) to: Vec<String>,
    /// The ids of the keys that retire, while that is not answered.
    retires: Vec<String>,
    /// The public keys a switch replaces.
    replaces: BTreeSet<String>,
}

impl Switched {
    /// Whether the notice does not name the keys it replaces, only as many new
    /// ones.
    pub(super) fn one_for_one(&self) -> bool {
        self.retires.is_empty()
    }

    /// Whether the notice replaces the signing key `public`, held as `kid`.
    pub(super) fn replaces(&self, kid: &str, public: &str) -> bool {
        let mut noted = self.replaces.iter();
        self.retires.iter().any(|k| k == kid) || noted.any(|p| revocation::same_multikey(p, public))
    }
}

pub(super) async fn switched(store: &Store, did: &str) -> Result<Switched, String> {
    let Some(change) = load(store, did).await? else {
        return Ok(Switched::default());
    };
    if change.carried.is_some() {
        return Ok(Switched::default());
    }
    Ok(match change.phase {
        Phase::Switch => Switched {
            to: change.add,
            retires: Vec::new(),
            replaces: change.replaces.unwrap_or_default(),
        },
        Phase::Retire if !change.settled => Switched {
            to: change.add,
            retires: change.remove,
            replaces: BTreeSet::new(),
        },
        _ => Switched::default(),
    })
}

/// The public signing keys in use, without those under the ids `new`. A slot of
/// the secret store says no id, so a key there is new when it is known under one
/// of them.
async fn signing_keys_but(
    ctx: &PullContext<'_>,
    new: &[String],
) -> Result<BTreeSet<String>, String> {
    let held = ctx.secret_store.get().await.map_err(|e| e.to_string())?;
    let Some(held) = held else {
        return Ok(BTreeSet::new());
    };
    let known = known_keys(ctx.identity, Some(&held));
    let is_new = |public: &str| {
        let mut new = known.iter().filter(|k| !k.filed && new.contains(&k.kid));
        new.any(|k| revocation::same_multikey(&k.public, public))
    };
    let slot = Secret::from_multibase(&held.signing_key, None).ok();
    let others = held
        .operating_keys
        .iter()
        .filter_map(|k| k.to_secret().ok());
    let keys = slot.into_iter().chain(others).filter(is_signing);
    Ok(keys
        .filter_map(|key| key.get_public_keymultibase().ok())
        .filter(|public| !is_new(public))
        .collect())
}

/// Why a notice changes nothing.
#[derive(Debug, PartialEq, Eq)]
enum Ignored {
    /// It is not shown to be the VTA's, or is about something else.
    NotOurs(String),
    /// It is, and says nothing new.
    Nothing(&'static str),
}

/// What an authentic notice asks for.
#[derive(Debug, PartialEq, Eq)]
enum Notice {
    /// To be done and answered.
    Follow(Box<OpenChange>),
    /// To fetch the keys: it cannot be read further.
    Unreadable(String),
}

impl KeyPull {
    /// Once a day, while the VTA is not known to take the answer to a key
    /// change, ask it: it may have been upgraded, and nothing else asks unless
    /// keys are missing. The first question comes a day after the start, which
    /// asks for the keys anyway.
    pub async fn ask_served_if_due(&self, ctx: &PullContext<'_>, now: u64) {
        if ctx.identity.withdrawn() || self.fetcher().hears() {
            return;
        }
        let at = &self.changes().ask_served_at;
        let due = at.load(Ordering::SeqCst);
        if due != 0 && now < due {
            return;
        }
        let spread = rand::random_range(0..=ASK_SERVED_SPREAD_SECS);
        at.store(now + ASK_SERVED_SECS + spread, Ordering::SeqCst);
        if due == 0 {
            return;
        }
        let asked = match read_credential(ctx.secret_store).await {
            Ok(Some(credential)) => self.fetcher().ask_served(&credential, self.timeout()).await,
            Ok(None) => return,
            Err(e) => Err(e),
        };
        match asked {
            Ok(()) if self.fetcher().hears() => {
                info!("the VTA takes answers to key changes now; this service listens for them")
            }
            Ok(()) => debug!("the VTA takes no answers to key changes"),
            Err(e) => debug!("the VTA did not say which tasks it serves; asking tomorrow: {e}"),
        }
    }

    /// Whether this node is the one that listens to the VTA now: the VTA is
    /// known to serve the answers, and no other node that shares the store is
    /// listening. Asked on every tick, which renews the lease.
    pub async fn may_listen(&self, ctx: &PullContext<'_>, now: u64) -> bool {
        let may = !ctx.identity.withdrawn()
            && self.fetcher().hears()
            && match lease(ctx.store, &self.changes().node, now).await {
                Ok(ours) => ours,
                Err(e) => {
                    warn!("which node listens for key changes could not be settled: {e}");
                    false
                }
            };
        self.changes().leads.store(may, Ordering::SeqCst);
        may
    }

    /// Listen to the VTA, giving its notices to `heard`
    /// ([`super::key_pull::KeyFetcher::listen`]).
    pub async fn listen(
        &self,
        ctx: &PullContext<'_>,
        heard: mpsc::Sender<Value>,
    ) -> Result<(), String> {
        match read_credential(ctx.secret_store).await? {
            Some(credential) => {
                self.changes().believe(&credential);
                self.fetcher().listen(&credential, heard).await
            }
            None => Ok(()),
        }
    }

    /// Take a notice. Whether the keys are to be fetched now.
    ///
    /// One that is not shown to be the VTA's changes nothing, and fetches
    /// nothing either, so nobody else can have the service load its VTA.
    pub async fn hear(&self, ctx: &PullContext<'_>, document: Value, now: u64) -> bool {
        let id = document["id"].as_str().unwrap_or_default().to_string();
        let notice = match self.read_notice(ctx, document, now).await {
            Ok(notice) => notice,
            Err(Ignored::NotOurs(why)) => {
                // Anybody can send one: a line a minute, not one for each.
                static NOT_BELIEVED: WarnLimit = WarnLimit::new(DEFAULT_INTERVAL_SECS);
                match NOT_BELIEVED.admit() {
                    Some(held_back) => warn!(
                        security_alert = true,
                        reason = %why,
                        held_back,
                        "a notice of a key change that is not believed; it is ignored"
                    ),
                    None => debug!(
                        reason = %why,
                        "a notice of a key change that is not believed; it is ignored"
                    ),
                }
                return false;
            }
            Err(Ignored::Nothing(why)) => {
                debug!(
                    reason = why,
                    "a notice of a key change that changes nothing"
                );
                return false;
            }
        };
        // Only now: a document nobody has shown to be the VTA's must not
        // stand in for one that is.
        if self.changes().heard_before(&id) {
            return false;
        }
        // The credential may be another one by now. Read only here: nobody but
        // the VTA has the secret store read. One that cannot be read says
        // nothing against the notice.
        let known = lock(&self.changes().parties).clone();
        if let Ok(Some(credential)) = read_credential(ctx.secret_store).await
            && known.is_some_and(|known| known != self.changes().believe(&credential))
        {
            warn!(
                security_alert = true,
                "a notice of a key change from the VTA of an earlier credential; it is ignored"
            );
            return false;
        }
        let did = &ctx.identity.did;
        match notice {
            Notice::Follow(mut change) => {
                if change.phase == Phase::Revoke {
                    warn!(
                        did = %did,
                        change = %change.change_id,
                        keys = ?change.remove,
                        security_alert = true,
                        "the VTA revokes keys of this service's DID: they are destroyed now, and \
                         those that replace them are fetched"
                    );
                    // Before anything that can fail or wait. Tried again on
                    // each look at the change until it is done.
                    if let Err(e) = self.destroy(ctx, &mut change).await {
                        warn!(
                            security_alert = true,
                            "a revoked key is not destroyed yet: {e}"
                        );
                    }
                } else {
                    info!(
                        did = %did,
                        change = %change.change_id,
                        phase = ?change.phase,
                        keys = ?change.add,
                        raise = change.carried.is_some(),
                        "the VTA changes the keys of this service's DID; fetching them"
                    );
                }
                if change.phase == Phase::Switch && change.replaces.is_none() {
                    match signing_keys_but(ctx, &change.add).await {
                        Ok(keys) => change.replaces = Some(keys),
                        // The VTA repeats the notice, and until then the old
                        // key is kept.
                        Err(e) => warn!(
                            "the held secrets cannot be read ({e}), so it is not known yet which \
                             signing key the VTA replaces"
                        ),
                    }
                }
                let revokes = change.phase == Phase::Revoke;
                // One that comes late destroys keys and does not take the place
                // of the newer change. The VTA repeats it for its answer.
                let followed = load(ctx.store, did).await.ok().flatten();
                if revokes && followed.is_some_and(|c| change.issued_at < c.issued_at) {
                    self.fetch_soon();
                    return true;
                }
                if let Err(e) = open(ctx.store, did, *change).await {
                    // The VTA repeats the notice, and asks nothing of a
                    // service that says nothing.
                    warn!("the key change could not be recorded ({e}); it is not answered yet");
                    if !revokes {
                        return false;
                    }
                }
            }
            Notice::Unreadable(why) => {
                warn!(
                    did = %did,
                    reason = %why,
                    "the VTA sent a notice of a key change that this release cannot follow. The \
                     keys are fetched, and the VTA gets no answer: upgrade this service, or have \
                     an administrator confirm the change"
                );
            }
        }
        self.fetch_soon();
        true
    }

    /// Whose notice `document` is and what it asks for, against the change
    /// being followed.
    async fn read_notice(
        &self,
        ctx: &PullContext<'_>,
        document: Value,
        now: u64,
    ) -> Result<Notice, Ignored> {
        let not_ours = |why: String| Ignored::NotOurs(why);
        if document["type"].as_str() != Some(CHANGED) {
            return Err(not_ours("it is no notice of a key change".into()));
        }
        let known = lock(&self.changes().parties).clone();
        let (vta_did, credential_did) = match known {
            Some(parties) => parties,
            None => {
                let credential = read_credential(ctx.secret_store)
                    .await
                    .map_err(Ignored::NotOurs)?
                    .ok_or_else(|| not_ours("no VTA credential is held".into()))?;
                self.changes().believe(&credential)
            }
        };
        let doc: trust_tasks_rs::TrustTask<Value> = serde_json::from_value(document)
            .map_err(|e| not_ours(format!("it is no Trust Task document ({e})")))?;
        if doc.issuer.as_deref() != Some(vta_did.as_str()) {
            return Err(not_ours(format!(
                "it is issued by {:?}, not the VTA ({vta_did})",
                doc.issuer
            )));
        }
        if doc.recipient.as_deref() != Some(credential_did.as_str()) {
            return Err(not_ours(format!(
                "it is addressed to {:?}, not the credential's DID",
                doc.recipient
            )));
        }
        super::trust_tasks::build_service_verifier(Some(ctx.identity))
            .expect("an identity is given")
            .check_operational(&doc)
            .await
            .map_err(|e| not_ours(format!("its proof does not verify ({})", e.error)))?;
        let doc = serde_json::to_value(&doc).map_err(|e| not_ours(e.to_string()))?;
        let payload = &doc["payload"];
        if payload["did"].as_str() != Some(ctx.identity.did.as_str())
            || payload["contextId"].as_str() != Some(self.context_id())
        {
            return Err(not_ours(format!(
                "it is about {} in context {}, not this service",
                payload["did"], payload["contextId"]
            )));
        }
        let issued = doc["issuedAt"]
            .as_str()
            .and_then(|at| super::time::parse_epoch_secs(at).ok())
            .ok_or_else(|| not_ours("it does not say when it was issued".into()))?;
        if issued > now.saturating_add(MAX_REPLY_SKEW_SECS) {
            return Err(not_ours("it was issued in the future".into()));
        }
        if issued.saturating_add(MAX_NOTICE_AGE_SECS) < now {
            return Err(Ignored::Nothing("it is more than a day old"));
        }

        // The VTA's from here on: whatever it says, the keys are fetched.
        if let Err(why) = check_schema(payload) {
            return Ok(Notice::Unreadable(why));
        }
        let notice: NoticePayload = match serde_json::from_value(payload.clone()) {
            Ok(notice) => notice,
            Err(e) => return Ok(Notice::Unreadable(e.to_string())),
        };
        let followed = load(ctx.store, &ctx.identity.did)
            .await
            .unwrap_or_else(|e| {
                warn!("the key change being followed cannot be read: {e}");
                None
            });
        let same = followed
            .as_ref()
            .filter(|c| c.change_id == notice.change_id);
        if same.is_some_and(|c| notice.phase < c.phase) {
            return Err(Ignored::Nothing("the change is past this phase"));
        }
        // Late on its way, or sent again by somebody who kept it: it must not
        // take the place of a newer one, of this change or another. A
        // revocation is never too late.
        if notice.phase != Phase::Revoke && followed.as_ref().is_some_and(|c| issued < c.issued_at)
        {
            return Err(Ignored::Nothing("a newer notice was heard"));
        }
        let instant = |at: &str| super::time::parse_epoch_secs(at);
        let Ok(adopt_before) = instant(&notice.adopt_before) else {
            return Ok(Notice::Unreadable("its adoptBefore cannot be read".into()));
        };
        let Ok(hold_until) = notice.hold_until.as_deref().map(instant).transpose() else {
            return Ok(Notice::Unreadable("its holdUntil cannot be read".into()));
        };
        if let Err(why) = check_keys(&ctx.identity.did, &notice) {
            return Ok(Notice::Unreadable(why));
        }
        Ok(Notice::Follow(Box::new(OpenChange {
            change_id: notice.change_id,
            phase: notice.phase,
            add: if notice.switch.is_empty() {
                notice.add
            } else {
                notice.switch
            },
            remove: match notice.phase {
                Phase::Retire => notice.retire,
                Phase::Revoke => notice.revoke,
                Phase::Deliver | Phase::Switch => Vec::new(),
            },
            replaces: same
                .filter(|c| c.phase == Phase::Switch)
                .and_then(|c| c.replaces.clone()),
            revoked: same.map(|c| c.revoked.clone()).unwrap_or_default(),
            hold_until,
            carried: notice.carried,
            challenges: notice.challenges,
            issued_at: issued,
            noted_at: same
                .filter(|c| c.owes_answer(now))
                .map_or(now, |c| c.noted_at),
            adopt_before,
            release: None,
            settled: false,
            attempts: 0,
            not_before: 0,
            objected_at: same.and_then(|c| c.objected_at),
            look_again_at: same.and_then(|c| c.look_again_at),
        })))
    }

    /// Go on with the change being followed: say whether this node holds the
    /// keys, and, on the node that listens, answer the VTA once every node
    /// does. Run after a tick of the pull and the reload that follows it.
    pub async fn follow_change(&self, ctx: &PullContext<'_>, now: u64) -> Follow {
        if ctx.identity.withdrawn() {
            return Follow::Done;
        }
        match self.follow(ctx, now).await {
            Ok(follow) => follow,
            Err(why) => {
                warn!(reason = %why, "the key change could not be followed; trying again");
                Follow::Done
            }
        }
    }

    async fn follow(&self, ctx: &PullContext<'_>, now: u64) -> Result<Follow, String> {
        let did = ctx.identity.did.as_str();
        let change = load(ctx.store, did).await?.filter(|c| c.owes_answer(now));
        let Some(mut change) = change else {
            self.show_itself(ctx.store, now).await?;
            return Ok(Follow::Done);
        };
        let leads = self.changes().leads.load(Ordering::SeqCst);
        // By a node that did not hear the notice too, and before the keys that
        // replace these have come.
        if change.phase == Phase::Revoke {
            let known = change.revoked.clone();
            let done = self.destroy(ctx, &mut change).await;
            if change.revoked != known {
                let revoked = &change.revoked;
                update(ctx.store, did, &change.change_id, |c| {
                    for (kid, keys) in revoked {
                        let known = c.revoked.entry(kid.clone()).or_default();
                        known.extend(keys.iter().cloned());
                    }
                })
                .await?;
            }
            done?;
        }
        let Some(release) = change.release.clone() else {
            // The listening node's fetch is on its way.
            self.report(ctx.store, Some(&change), None, now).await?;
            if leads && change.look_again_at.is_some_and(|at| now >= at) {
                // Noted first, so that a fetch that fails is not the last one.
                update(ctx.store, did, &change.change_id, |c| {
                    c.look_again_at = Some(now.saturating_add(OBJECT_AGAIN_SECS));
                })
                .await?;
                self.fetch_soon();
            }
            return Ok(Follow::Done);
        };
        // Said before the secret store is read: while that fails or hangs, this
        // node must not look like one that stopped.
        let asked = asked(&change, &release);
        if lock(&self.changes().said_done).as_deref() != Some(&asked) {
            self.report(ctx.store, Some(&change), None, now).await?;
        }
        let step = change.step(&release);
        let still_given = change.still_given(&release);
        if change.phase == Phase::Retire && still_given.is_none() {
            let_go(ctx, &change).await?;
        }
        let held = ctx
            .secret_store
            .get()
            .await
            .map_err(|e| format!("the held secrets cannot be read: {e}"))?
            .ok_or("the secret store holds no keys")?;
        let keys = match still_given {
            Some(kid) => Err(format!("the VTA's bundle still gives {kid}")),
            None => held_keys(&change, &release, &held),
        };
        let keys = match keys {
            Ok(keys) => keys,
            Err(why) => {
                self.report(ctx.store, Some(&change), None, now).await?;
                *lock(&self.changes().said_done) = None;
                if !leads {
                    // Another node's secret store need not be this one's.
                    if is_news(&self.changes().fetched_for, &asked) {
                        self.fetch_soon();
                    }
                    return Ok(Follow::Done);
                }
                warn!(
                    change = %change.change_id,
                    phase = ?change.phase,
                    reason = %why,
                    "the keys the VTA gave do not fit its change, so it gets no answer; waiting \
                     for its next notice"
                );
                update(ctx.store, did, &change.change_id, |c| {
                    c.release = None;
                    c.objected_at = None;
                    c.look_again_at = None;
                })
                .await?;
                return Ok(Follow::Done);
            }
        };
        let done = self.done(ctx, &change, &keys, &held).await?;
        if matches!(done, Done::NotYet(_)) && is_news(&self.changes().reloaded_for, &asked) {
            return Ok(Follow::Reload);
        }
        let says = matches!(done, Done::Yes);
        let row = says.then_some(step.as_str());
        self.report(ctx.store, Some(&change), row, now).await?;
        *lock(&self.changes().said_done) = says.then_some(asked);
        if !leads || now < change.not_before {
            return Ok(Follow::Done);
        }
        match done {
            Done::Yes => {}
            Done::NotYet(why) => {
                warn!(
                    change = %change.change_id,
                    phase = ?change.phase,
                    reason = %why,
                    "the service has not done what the VTA's key change asks, so the VTA gets no \
                     answer yet"
                );
                update(ctx.store, did, &change.change_id, |c| c.back_off(now)).await?;
                return Ok(Follow::Done);
            }
            Done::Cannot(why) => {
                warn!(
                    change = %change.change_id,
                    phase = ?change.phase,
                    reason = %why,
                    "this release cannot confirm this step of the VTA's key change, so the VTA \
                     gets no answer. Have an administrator confirm it (`pnm did-mgmt key-changes \
                     advance`)"
                );
                update(ctx.store, did, &change.change_id, |c| c.settled = true).await?;
                return Ok(Follow::Done);
            }
        }
        if let Some(waiting) = self.waits_for(ctx.store, &change, &step, now).await? {
            if self.changes().warns_of_wait(&change, now) {
                warn!(
                    change = %change.change_id,
                    since = %super::time::rfc3339_at(change.noted_at),
                    reason = %waiting,
                    "the answer to the VTA's key change still waits for another node that shares \
                     this store; until then the VTA does not go on. Look at that node's log"
                );
            } else {
                debug!(reason = %waiting, "the answer to the key change waits");
            }
            return Ok(Follow::Done);
        }
        if self.objects(ctx, &change, &release, &keys, now).await? {
            return Ok(Follow::Done);
        }
        self.answer(ctx, &change, &release, &keys, now).await?;
        Ok(Follow::Done)
    }

    /// Whether the service holds back `loaded`, because it could not go on
    /// without the signing keys `change` replaces. Nothing is published yet, so
    /// an administrator can still end the change. The release is let go of: the
    /// next one shows whether the objection still stands.
    async fn objects(
        &self,
        ctx: &PullContext<'_>,
        change: &OpenChange,
        release: &LoadedRelease,
        keys: &BTreeMap<String, Secret>,
        now: u64,
    ) -> Result<bool, String> {
        if !change.takes_keys_unnamed() {
            return Ok(false);
        }
        let did = ctx.identity.did.as_str();
        let resolver = &ctx.identity.did_resolver;
        let document = own_document_as_published(ctx.store, did, resolver).await;
        let document = document.map(|(document, _)| document);
        match change.leaves(did, document.as_ref(), keys) {
            Outlook::Good => Ok(false),
            Outlook::Unclear { lost, ordinary } => {
                if is_news(&self.changes().unclear_for, &asked(change, release)) {
                    let lost = lost.join(" or ");
                    if ordinary {
                        info!(
                            change = %change.change_id,
                            "the VTA does not say which signing key its change replaces. This \
                             service could not go on without its last {lost} key"
                        );
                    } else {
                        warn!(
                            change = %change.change_id,
                            "the VTA does not say which signing key its change replaces. This \
                             service could not go on without its last {lost} key. If that is the \
                             one, have an administrator end the change at the VTA now, before the \
                             new keys are published (`pnm did-mgmt key-changes abort`)"
                        );
                    }
                }
                Ok(false)
            }
            Outlook::Bad { lost } => {
                let lately = change.objected_lately(now);
                if !lately {
                    warn!(
                        did = %did,
                        change = %change.change_id,
                        "this service could not go on after the VTA's key change: it would lose its \
                         last {} key, and the new keys bring none. The VTA gets no answer, so \
                         nothing is published, and the service goes on with the keys it has. Have \
                         an administrator end the change at the VTA (`pnm did-mgmt key-changes \
                         abort`). See \"A key replaced by another algorithm\" in \
                         docs/identity-rotation-runbook.md",
                        lost.join(" or ")
                    );
                }
                update(ctx.store, did, &change.change_id, |c| {
                    c.release = None;
                    if !lately {
                        c.objected_at = Some(now);
                        c.look_again_at = Some(now.saturating_add(OBJECT_AGAIN_SECS));
                    }
                })
                .await?;
                Ok(true)
            }
        }
    }

    /// Whether this node has done what `change` asks: what its answer says, no
    /// more and no less. `keys` are the new ones, as the secret store has them.
    async fn done(
        &self,
        ctx: &PullContext<'_>,
        change: &OpenChange,
        keys: &BTreeMap<String, Secret>,
        held: &ServerSecrets,
    ) -> Result<Done, String> {
        let identity = ctx.identity;
        let resolver = &identity.secrets_resolver;
        for (kid, key) in keys {
            if !is_signing(key) && resolver.get_secret(kid).await.is_none() {
                return Ok(Done::NotYet(format!("{kid} is held and not loaded")));
            }
        }
        let current = identity.current();
        match change.phase {
            Phase::Deliver => {}
            Phase::Switch => {
                for (kid, key) in keys {
                    let used = match key.get_key_type() {
                        SecretKeyType::Ed25519 => {
                            current.signing_kid == *kid
                                && identity.signing_suspension().is_none()
                                && identity.secret(kid).is_some()
                        }
                        SecretKeyType::MlDsa65 => matches!(
                            identity.post_quantum_signing_key(),
                            PostQuantumSigningKey::Held(key) if key.id == *kid
                        ),
                        SecretKeyType::X25519 => {
                            if current.ka_kid == *kid && !sends_with(ctx, kid).await? {
                                return Ok(Done::Cannot(format!(
                                    "the service receives with {kid}, and sends with an older key \
                                     the DID document lists before it"
                                )));
                            }
                            current.ka_kid == *kid
                        }
                        // Nothing is sent with these, only received.
                        SecretKeyType::MlKem768X25519 | SecretKeyType::MlKem1024 => true,
                        _ => {
                            return Ok(Done::Cannot(format!(
                                "{kid} is of a kind the service does not use"
                            )));
                        }
                    };
                    if !used {
                        return Ok(Done::NotYet(format!("{kid} is not in use")));
                    }
                }
            }
            Phase::Retire => {
                for kid in &change.remove {
                    if in_use(identity, kid) {
                        return Ok(Done::NotYet(format!("{kid} is still in use")));
                    }
                    if identity.secret(kid).is_some_and(|k| is_signing(&k)) {
                        return Ok(Done::NotYet(format!("{kid} is still loaded to sign")));
                    }
                    let beside = held.operating_keys.iter().any(|k| k.kid == *kid);
                    if beside || sends_with(ctx, kid).await? {
                        return Ok(Done::NotYet(format!("{kid} is not held to decrypt only")));
                    }
                }
            }
            Phase::Revoke => {
                let left = revocation::held_keys(held);
                if change.revoked.values().flatten().any(|p| left.contains(p)) {
                    // Put back by whoever else writes the secret store.
                    *lock(&self.changes().destroyed) = None;
                    return Ok(Done::NotYet("a revoked key is still held".into()));
                }
                for kid in &change.remove {
                    if identity.secret(kid).is_some() || resolver.get_secret(kid).await.is_some() {
                        return Ok(Done::NotYet(format!("{kid} is still loaded")));
                    }
                }
                // A key nobody can put a name to may be the one meant.
                let unknown = change.unknown();
                let unnamed = match &change.release {
                    Some(release) if !unknown.is_empty() => unnamed_keys(identity, held, release),
                    _ => Vec::new(),
                };
                if !unnamed.is_empty() {
                    return Ok(Done::NotYet(format!(
                        "it is not known which key {} is, and held keys are under no known id ({}). \
                         If one of them is revoked, delete it: see \"A revocation\" in \
                         docs/identity-rotation-runbook.md",
                        unknown.join(", "),
                        unnamed.join(", ")
                    )));
                }
            }
        }
        Ok(Done::Yes)
    }

    /// Destroy the keys `change` revokes: they leave memory first, then the
    /// secret store, and are refused from then on. Done once; tried again until
    /// it is.
    async fn destroy(&self, ctx: &PullContext<'_>, change: &mut OpenChange) -> Result<(), String> {
        if change.unknown().is_empty()
            && lock(&self.changes().destroyed).as_deref() == Some(&destroyed(change))
        {
            return Ok(());
        }
        let _rotation = ctx.identity.rotation_guard().await;
        // What memory holds goes even if the secret store cannot be read.
        let held = ctx.secret_store.get().await;
        let stored = held.as_ref().ok().and_then(Option::as_ref);
        for kid in change.unknown() {
            let keys = keys_under(ctx.identity, stored, &kid);
            if !keys.is_empty() {
                let keys = keys.into_iter().map(|k| k.public).collect();
                change.revoked.insert(kid, keys);
            }
        }
        let refuse = async |keys: &RevokedSet| {
            if keys.is_empty() {
                return Ok(());
            }
            enforce_revocations(ctx.identity, ctx.store, ctx.secret_store, keys)
                .await
                .map_err(|e| e.to_string())?;
            ctx.store.persist().await.map_err(|e| e.to_string())
        };
        // The VTA's word now, which no operator takes back.
        let ks = ctx.store.keyspace(KS_IDENTITY).map_err(|e| e.to_string())?;
        revocation::revoke_confirmed(&ks, &change.remove)
            .await
            .map_err(|e| e.to_string())?;
        refuse(&change.revoked_keys()).await?;
        // One this process has not loaded yet, though it may be stored: the
        // document says which it is.
        let unknown = change.unknown();
        if !unknown.is_empty() {
            for (kid, public) in published_under(ctx, &unknown).await {
                change.revoked.entry(kid).or_default().insert(public);
            }
            if change.unknown() != unknown {
                refuse(&change.revoked_keys()).await?;
            }
        }
        held.map_err(|e| format!("the held secrets cannot be read: {e}"))?;
        *lock(&self.changes().destroyed) = Some(destroyed(change));
        Ok(())
    }

    /// Prove the keys where that is asked and send the answer; note what the VTA
    /// says to it.
    async fn answer(
        &self,
        ctx: &PullContext<'_>,
        change: &OpenChange,
        release: &LoadedRelease,
        keys: &BTreeMap<String, Secret>,
        now: u64,
    ) -> Result<(), String> {
        let did = ctx.identity.did.as_str();
        let settle = |c: &mut OpenChange| c.settled = true;
        let refused = RevokedSet::load_for_import(ctx.store, did, None, ctx.server_did, false)
            .await
            .map_err(|e| format!("the revoked keys cannot be read: {e}"))?;
        let proofs = match prove(did, change, keys, &refused).await {
            Ok(proofs) => proofs,
            Err(why) => {
                warn!(
                    did = %did,
                    change = %change.change_id,
                    reason = %why,
                    "this service holds the VTA's new keys and cannot prove it, so the VTA gets \
                     no answer. Have an administrator confirm it (`pnm did-mgmt key-changes \
                     advance`)"
                );
                return update(ctx.store, did, &change.change_id, settle).await;
            }
        };
        let credential = read_credential(ctx.secret_store)
            .await?
            .ok_or("no VTA credential is held")?;
        let request = AnswerRequest {
            credential,
            payload: payload_of(did, change, release, proofs),
            timeout: self.timeout(),
        };
        let reply = match self.fetcher().answer(&request).await {
            Ok(reply) => reply,
            Err(why) => {
                warn!(
                    change = %change.change_id,
                    reason = %why,
                    "the answer to the key change did not reach the VTA; trying again"
                );
                return update(ctx.store, did, &change.change_id, |c| c.back_off(now)).await;
            }
        };
        let code = reply["payload"]["code"].as_str().unwrap_or_default();
        if reply["type"].as_str() == Some(&format!("{ADOPTED}#response")) {
            info!(
                did = %did,
                change = %change.change_id,
                keys = ?change.add,
                says = change.phase.answer(),
                "the VTA recorded this service's answer to its key change"
            );
            return update(ctx.store, did, &change.change_id, settle).await;
        }
        warn!(
            did = %did,
            change = %change.change_id,
            code,
            "the VTA refused the answer to its key change"
        );
        match code.strip_prefix("vta/contexts/secrets/adopted:") {
            // The bundle or the challenges have moved on: load what the VTA
            // gives now, and answer that.
            Some("bundleMismatch" | "proofFailed") => {
                update(ctx.store, did, &change.change_id, |c| {
                    c.release = None;
                    c.back_off(now);
                })
                .await?;
                if change.attempts < 5 {
                    self.fetch_soon();
                }
                Ok(())
            }
            Some("unknownChange" | "phaseOutOfOrder" | "notHolderOfRecord" | "notReady") => {
                update(ctx.store, did, &change.change_id, settle).await
            }
            _ => update(ctx.store, did, &change.change_id, |c| c.back_off(now)).await,
        }
    }

    /// Keep this node's row fresh while no change is open. The first time, take
    /// the rows of stopped nodes away: nothing else reads them until then.
    async fn show_itself(&self, store: &Store, now: u64) -> Result<(), String> {
        let last = self.changes().reported_at.load(Ordering::SeqCst);
        if !store.is_shared() || (last != 0 && now < last.saturating_add(NODE_ROW_SECS)) {
            return Ok(());
        }
        if last == 0 {
            for (key, node) in node_rows(store).await? {
                if !node.is_some_and(|n| n.is_fresh(now)) {
                    remove_row(store, key).await?;
                }
            }
        }
        self.report(store, None, None, now).await
    }

    /// Say in the store what this node holds of `change`, for the node that
    /// answers: the step it has done.
    async fn report(
        &self,
        store: &Store,
        change: Option<&OpenChange>,
        step: Option<&str>,
        now: u64,
    ) -> Result<(), String> {
        if !store.is_shared() {
            return Ok(());
        }
        let row = NodeRow {
            at: now,
            change_id: change.map(|c| c.change_id.clone()),
            step: step.map(Into::into),
        };
        let key = format!("{NODE_PREFIX}{}", self.changes().node).into_bytes();
        rows(store)?
            .insert(key, &row)
            .await
            .map_err(|e| e.to_string())?;
        self.changes().reported_at.store(now, Ordering::SeqCst);
        Ok(())
    }

    /// What the answer waits for among the nodes that share the store: time
    /// for one that is starting to show itself, then every one that has not
    /// done `step`.
    async fn waits_for(
        &self,
        store: &Store,
        change: &OpenChange,
        step: &str,
        now: u64,
    ) -> Result<Option<String>, String> {
        if !store.is_shared() {
            return Ok(None);
        }
        if now < change.noted_at.saturating_add(NODES_SETTLE_SECS) {
            return Ok(Some(
                "the other nodes have not all seen the change yet".into(),
            ));
        }
        for (key, row) in node_rows(store).await? {
            let node = String::from_utf8_lossy(&key).into_owned();
            let Some(row) = row else {
                // A running node writes it anew before the next look.
                remove_row(store, key).await?;
                return Ok(Some(format!("{node} could not be read")));
            };
            if !row.is_fresh(now) {
                remove_row(store, key).await?;
            } else if row.change_id.as_deref() != Some(&change.change_id)
                || row.step.as_deref() != Some(step)
            {
                return Ok(Some(format!("{node} has not done it")));
            }
        }
        Ok(None)
    }
}

/// What a change of signing keys would leave the service with.
#[derive(Debug, PartialEq, Eq)]
enum Outlook {
    /// It can go on, whichever keys go.
    Good,
    /// It cannot if the last key of one of the algorithms `lost` goes. That is
    /// unlikely in an `ordinary` change, whose new keys are each of the
    /// algorithm of one that is there.
    Unclear {
        lost: Vec<&'static str>,
        ordinary: bool,
    },
    /// It cannot, whichever keys go.
    Bad { lost: Vec<&'static str> },
}

/// What is left to sign with once the keys `new` have taken the place of as many
/// of those `listed`, by their algorithms (`None` for one not known here). The
/// notice that delivers keys does not say which ones go, so this looks at every
/// choice. That is the rule of `vta/contexts/secrets/changed/0.4`, "Agents that
/// do not implement 0.4", with one difference: the rule allows for fewer keys
/// going than come. Here as many go, because the VTA makes one new key for each
/// it replaces. The service needs an Ed25519 key, and an ML-DSA-65 key where the
/// document lists one; a choice that takes the last of them, and brings none,
/// stops it.
fn outlook(listed: &[Option<KeyType>], new: &[Option<KeyType>]) -> Outlook {
    let count = |keys: &[Option<KeyType>], of: &KeyType| {
        keys.iter().filter(|k| k.as_ref() == Some(of)).count()
    };
    let needed = [
        (KeyType::Ed25519, "Ed25519"),
        (KeyType::MlDsa65, "ML-DSA-65"),
    ];
    let [ed25519, ml_dsa_65] = needed.each_ref().map(|(of, _)| count(listed, of));
    let others = listed.len() - ed25519 - ml_dsa_65;
    let going = new.len().min(listed.len());
    let (mut lost, mut can_go_on, mut choices) = ([false; 2], false, 0);
    for first in 0..=ed25519.min(going) {
        for second in 0..=ml_dsa_65.min(going - first) {
            if going - first - second > others {
                continue;
            }
            choices += 1;
            let stops = [(first, ed25519), (second, ml_dsa_65)];
            let mut fine = true;
            for (i, (gone, had)) in stops.into_iter().enumerate() {
                if had > 0 && gone == had && count(new, &needed[i].0) == 0 {
                    lost[i] = true;
                    fine = false;
                }
            }
            can_go_on |= fine;
        }
    }
    let lost: Vec<_> = needed
        .iter()
        .zip(lost)
        .filter_map(|((_, name), lost)| lost.then_some(*name))
        .collect();
    if choices == 0 || lost.is_empty() {
        Outlook::Good
    } else if can_go_on {
        let ordinary = new.iter().all(|k| {
            k.as_ref()
                .is_some_and(|k| count(new, k) <= count(listed, k))
        });
        Outlook::Unclear { lost, ordinary }
    } else {
        Outlook::Bad { lost }
    }
}

/// How far a node is with a step of a change.
enum Done {
    Yes,
    /// A reload or a later look may show it.
    NotYet(String),
    /// Not with this release, as things stand.
    Cannot(String),
}

/// Whether the messaging client sends with the X25519 key `kid`: it takes the
/// first of the published document that it holds.
async fn sends_with(ctx: &PullContext<'_>, kid: &str) -> Result<bool, String> {
    let identity = ctx.identity;
    let (document, _) = own_document_as_published(ctx.store, &identity.did, &identity.did_resolver)
        .await
        .ok_or("the service's own DID document cannot be read")?;
    for method in listed_in_order(&identity.did, &document, "keyAgreement") {
        let held = identity.secrets_resolver.get_secret(&method.kid).await;
        if held.is_some_and(|k| k.get_key_type() == SecretKeyType::X25519) {
            return Ok(method.kid == kid);
        }
    }
    Ok(false)
}

/// A public key known under an id, and whether it signs.
struct KnownKey {
    kid: String,
    public: String,
    signs: bool,
    /// Known only as the old pair of a retired entry. That one is filed under
    /// the id in use when it left its slot, which need not be its own.
    filed: bool,
}

/// The public keys `identity` and `held` know, from what is recorded under the
/// id itself. Never from the two slots of the secret store, which say no id: a
/// slot can hold the next key while this process still runs on the last one.
fn known_keys(identity: &ServiceIdentity, held: Option<&ServerSecrets>) -> Vec<KnownKey> {
    let mut out = Vec::new();
    let mut secret = |kid: &str, key: Option<Secret>, filed: bool| {
        out.extend(key.and_then(|key| {
            Some(KnownKey {
                kid: kid.to_string(),
                public: key.get_public_keymultibase().ok()?,
                signs: is_signing(&key),
                filed,
            })
        }));
    };
    for key in identity.secrets() {
        secret(&key.id.clone(), Some(key), false);
    }
    // Under a suspension the list above lacks the signing keys.
    for kid in identity.signing_kids() {
        secret(&kid, identity.secret(&kid), false);
    }
    if let Some(held) = held {
        for key in held
            .operating_keys
            .iter()
            .chain(held.retired.iter().flat_map(|r| r.operating_keys.iter()))
        {
            secret(&key.kid, key.to_secret().ok(), false);
        }
        for old in &held.retired {
            for (kid, private) in [
                (&old.signing_kid, &old.signing_key),
                (&old.ka_kid, &old.key_agreement_key),
            ] {
                secret(kid, Secret::from_multibase(private, None).ok(), true);
            }
        }
    }
    for generation in identity.generations() {
        let mut recorded = |kid: &str, public: Option<&String>, signs: bool| {
            out.extend(public.map(|public| KnownKey {
                kid: kid.to_string(),
                public: public.clone(),
                signs,
                filed: false,
            }));
        };
        let (signing, ka) = (&generation.signing_kid, &generation.ka_kid);
        recorded(signing, generation.signing_public_multibase.as_ref(), true);
        recorded(ka, generation.ka_public_multibase.as_ref(), false);
        for method in &generation.pq_signing_set {
            recorded(&method.kid, method.public_multibase.as_ref(), true);
        }
        for method in &generation.key_agreement_set {
            recorded(&method.kid, method.public_multibase.as_ref(), false);
        }
    }
    out
}

/// Those of [`known_keys`] under `kid`.
fn keys_under(
    identity: &ServiceIdentity,
    held: Option<&ServerSecrets>,
    kid: &str,
) -> Vec<KnownKey> {
    let mut keys = known_keys(identity, held);
    keys.retain(|key| key.kid == kid);
    keys
}

/// The held public keys that are under no known id, and that `release` does not
/// give either.
fn unnamed_keys(
    identity: &ServiceIdentity,
    held: &ServerSecrets,
    release: &LoadedRelease,
) -> Vec<String> {
    let known = known_keys(identity, Some(held));
    let named = |public: &str| {
        let mut own = known.iter().filter(|key| !key.filed);
        own.any(|key| revocation::same_multikey(&key.public, public))
    };
    let given = |public: &str| {
        let mut keys = release.keys.values();
        keys.any(|(key, _)| revocation::same_multikey(key, public))
    };
    let mut keys = revocation::held_keys(held).keys().to_vec();
    keys.retain(|public| !given(public) && !named(public));
    keys
}

/// The public keys the service's DID document gives for `kids`, to destroy them.
async fn published_under(ctx: &PullContext<'_>, kids: &[String]) -> Vec<(String, String)> {
    let identity = ctx.identity;
    let read = own_document_as_published(ctx.store, &identity.did, &identity.did_resolver).await;
    read.map(|(document, _)| named_in(&identity.did, &document, kids))
        .unwrap_or_default()
}

/// The public keys `document` gives for `kids`: in any place, since a revoked
/// key is under no relationship any more. None for a DID whose history cannot be
/// verified (did:web): whoever serves that document could have any key destroyed.
fn named_in(did: &str, document: &Value, kids: &[String]) -> Vec<(String, String)> {
    if !revocation::history_is_validated(did) {
        return Vec::new();
    }
    [
        "verificationMethod",
        "authentication",
        "assertionMethod",
        "keyAgreement",
    ]
    .into_iter()
    .flat_map(|list| listed_in_order(did, document, list))
    .filter(|m| kids.contains(&m.kid))
    .filter_map(|m| Some((m.kid, m.public_multibase?)))
    .collect()
}

/// Whether the service signs with the key `kid`, or is reached at it.
fn in_use(identity: &ServiceIdentity, kid: &str) -> bool {
    let current = identity.current();
    current.signing_kid == kid
        || current.ka_kid == kid
        || matches!(
            identity.post_quantum_signing_key(),
            PostQuantumSigningKey::Held(key) if key.id == kid
        )
}

/// Retire the keys `change` names, those not in use any more: a signing key is
/// destroyed, a key-agreement key held at least until the notice's
/// `holdUntil`.
async fn let_go(ctx: &PullContext<'_>, change: &OpenChange) -> Result<(), String> {
    let _rotation = ctx.identity.rotation_guard().await;
    let mut kids = change.remove.clone();
    kids.retain(|kid| !in_use(ctx.identity, kid));
    let held = ctx.secret_store.get().await;
    let Some(mut secrets) = held.map_err(|e| format!("the held secrets cannot be read: {e}"))?
    else {
        return Ok(());
    };
    let signing: Vec<String> = kids
        .iter()
        .flat_map(|kid| keys_under(ctx.identity, Some(&secrets), kid))
        .filter(|key| key.signs)
        .map(|key| key.public)
        .collect();
    let gone = RevokedSet::from_keys(signing);
    let mut changed = revocation::purge(&mut secrets, &gone).changed();
    if let Some(until) = change.hold_until {
        for old in secrets.retired.iter_mut().filter(|r| {
            kids.contains(&r.ka_kid) || r.operating_keys.iter().any(|k| kids.contains(&k.kid))
        }) {
            // Without an end it is held longer still.
            if old.expires_at.is_some_and(|at| at < until) {
                old.expires_at = Some(until);
                changed = true;
            }
        }
    }
    if changed {
        ctx.secret_store
            .set(&secrets)
            .await
            .map_err(|e| format!("the secret store could not be written: {e}"))?;
    }
    Ok(())
}

impl NodeRow {
    /// Whether its node still runs, as far as the store shows.
    fn is_fresh(&self, now: u64) -> bool {
        now <= self.at.saturating_add(NODE_STALE_SECS)
    }
}

/// The rows of the nodes that share `store`; `None` for one that cannot be
/// read.
async fn node_rows(store: &Store) -> Result<Vec<(Vec<u8>, Option<NodeRow>)>, String> {
    let rows = rows(store)?
        .prefix_iter_raw(NODE_PREFIX.as_bytes().to_vec())
        .await
        .map_err(|e| e.to_string())?;
    Ok(rows
        .into_iter()
        .map(|(key, raw)| (key, serde_json::from_slice(&raw).ok()))
        .collect())
}

async fn remove_row(store: &Store, key: Vec<u8>) -> Result<(), String> {
    rows(store)?.remove(key).await.map_err(|e| e.to_string())
}

/// Keep `change` as the one being followed.
async fn open(store: &Store, did: &str, change: OpenChange) -> Result<(), String> {
    rows(store)?
        .insert(change_key(did), &change)
        .await
        .map_err(|e| e.to_string())?;
    store.persist().await.map_err(|e| e.to_string())
}

/// Take or renew the lease of the listening node. Whether `node` holds it.
async fn lease(store: &Store, node: &str, now: u64) -> Result<bool, String> {
    if !store.is_shared() {
        return Ok(true);
    }
    let ks = rows(store)?;
    let key = LEASE_KEY.as_bytes().to_vec();
    let held = ks.get_raw(key.clone()).await.map_err(|e| e.to_string())?;
    let other = held
        .as_deref()
        .and_then(|raw| serde_json::from_slice::<LeaseRow>(raw).ok())
        // One that ends later than any lease can was written by a clock that
        // is wrong; it must not keep every node from listening.
        .is_some_and(|l| l.node != node && l.until > now && l.until <= now + 2 * LEASE_SECS);
    if other {
        return Ok(false);
    }
    let ours = LeaseRow {
        node: node.to_string(),
        until: now + LEASE_SECS,
    };
    let new = serde_json::to_vec(&ours).map_err(|e| e.to_string())?;
    ks.compare_and_swap_raw(key, held, new)
        .await
        .map_err(|e| e.to_string())
}

/// Hold a notice's payload to the schema the SDK has of it. A VTA newer than
/// this release may send members it does not know: such a notice is not
/// answered (CONVENTIONS §22.10, holder item 1), since what it asks is not
/// known either.
fn check_schema(payload: &Value) -> Result<(), String> {
    let schema = vta_sdk::specs::schema_index::schema_for(CHANGED)
        .ok_or("this build has no schema of the notice")?;
    trust_tasks_rs::validate::against_schema(schema, payload)
        .map_err(|e| format!("it does not match the schema this release knows: {e:?}"))
}

/// The rules the schema cannot state: keys of this DID only, one challenge
/// for each key delivered; or, for a raise that adds none, one for a key it
/// keeps.
fn check_keys(did: &str, notice: &NoticePayload) -> Result<(), String> {
    let carried = notice.carried.as_deref().unwrap_or_default();
    let ours = |kid: &String| {
        kid.strip_prefix(did)
            .is_some_and(|rest| rest.starts_with('#') && rest.len() > 1)
    };
    let lists = [&notice.add, &notice.switch, &notice.retire, &notice.revoke];
    if !lists.into_iter().flatten().chain(carried).all(ours) {
        return Err("it names a key that is not this DID's".into());
    }
    if notice.phase != Phase::Deliver {
        return Ok(());
    }
    let challenged: Vec<&str> = notice.challenges.iter().map(Challenge::key_id).collect();
    let named = |kid: &str| challenged.iter().filter(|c| **c == kid).count();
    let fits = if notice.add.is_empty() {
        challenged.len() == 1 && carried.iter().any(|k| k == challenged[0])
    } else {
        challenged.len() == notice.add.len() && notice.add.iter().all(|k| named(k) == 1)
    };
    if fits {
        Ok(())
    } else {
        Err("its challenges are not one for each new key".into())
    }
}

fn is_signing(key: &Secret) -> bool {
    use SecretKeyType::{Ed25519, MlDsa44, MlDsa65, MlDsa87, P256};
    matches!(
        key.get_key_type(),
        Ed25519 | P256 | MlDsa44 | MlDsa65 | MlDsa87
    )
}

/// The keys of `change`, by id, as the secret store holds them. An error
/// unless the release gave every one in a state that fits, and every one is
/// held: read back, not taken from what was fetched.
fn held_keys(
    change: &OpenChange,
    release: &LoadedRelease,
    held: &ServerSecrets,
) -> Result<BTreeMap<String, Secret>, String> {
    let pair = [&held.signing_key, &held.key_agreement_key]
        .into_iter()
        .filter_map(|key| Secret::from_multibase(key, None).ok());
    let operating = held
        .operating_keys
        .iter()
        .filter_map(|k| k.to_secret().ok());
    let all: Vec<(String, Secret)> = pair
        .chain(operating)
        .filter_map(|s| Some((s.get_public_keymultibase().ok()?, s)))
        .collect();
    change
        .keys()
        .map(|(kid, states)| {
            let (public, _) = release
                .keys
                .get(kid)
                .filter(|(_, state)| states.contains(state))
                .ok_or_else(|| format!("the VTA's bundle does not give {kid} for this change"))?;
            let (_, key) = all
                .iter()
                .find(|(held, _)| held == public)
                .ok_or_else(|| format!("{kid} is not in the secret store"))?;
            Ok((kid.to_string(), key.clone()))
        })
        .collect()
}

/// A proof for every challenge of `change`, with the keys the secret store
/// holds; never with one the service refuses.
async fn prove(
    did: &str,
    change: &OpenChange,
    keys: &BTreeMap<String, Secret>,
    refused: &RevokedSet,
) -> Result<Vec<Value>, String> {
    let mut proofs = Vec::with_capacity(change.challenges.len());
    for challenge in &change.challenges {
        let kid = challenge.key_id();
        let key = keys
            .get(kid)
            .ok_or_else(|| format!("{kid} is no key of this change"))?;
        if refused.contains_secret(key) {
            return Err(format!("{kid} is a key this service refuses"));
        }
        proofs.push(match challenge {
            Challenge::Sign { nonce, .. } if is_signing(key) => {
                let message = possession::signing_input(&change.change_id, did, kid, nonce)
                    .map_err(|e| e.to_string())?;
                let signature = key
                    .sign(&message)
                    .await
                    .map_err(|e| format!("{kid} does not sign: {e}"))?;
                json!({
                    "keyId": kid,
                    "signature": multibase::encode(multibase::Base::Base58Btc, signature),
                })
            }
            Challenge::Sealed {
                suite,
                enc,
                ciphertext,
                ..
            } if !is_signing(key) => {
                let value = open_value(key, &change.change_id, suite, enc, ciphertext)
                    .map_err(|e| format!("{kid}: {e}"))?;
                json!({ "keyId": kid, "value": BASE64.encode(value.as_slice()) })
            }
            _ => return Err(format!("{kid} is challenged as a key of another kind")),
        });
    }
    Ok(proofs)
}

/// Open a value the VTA sealed to `key`.
fn open_value(
    key: &Secret,
    change_id: &str,
    suite: &str,
    enc: &str,
    ciphertext: &str,
) -> Result<Zeroizing<[u8; possession::VALUE_LEN]>, String> {
    let bytes = key.get_private_bytes();
    let open = |key: OpeningKey<'_>| {
        possession::open_value(&key, change_id, suite, enc, ciphertext).map_err(|e| e.to_string())
    };
    let wrong = |_| "the key has an unexpected length".to_string();
    match key.get_key_type() {
        SecretKeyType::X25519 => {
            let key = Zeroizing::new(<[u8; 32]>::try_from(bytes).map_err(wrong)?);
            open(OpeningKey::X25519(&key))
        }
        SecretKeyType::MlKem768X25519 => {
            let key = Zeroizing::new(<[u8; 32]>::try_from(bytes).map_err(wrong)?);
            open(OpeningKey::XWing(&XWingSecret::from_bytes(*key)))
        }
        SecretKeyType::MlKem1024 => {
            // A bundle carries the expanded key, which this SDK cannot open a
            // challenge with.
            let seed = Zeroizing::new(<[u8; 64]>::try_from(bytes).map_err(|_| {
                "this release cannot prove an ML-KEM-1024 key in its expanded form".to_string()
            })?);
            open(OpeningKey::MlKem1024(&MlKem1024Secret::from_bytes(*seed)))
        }
        _ => Err("a key of this type opens nothing".into()),
    }
}

/// The answer to a notice. To the `deliver` of a raise it says that this release is
/// ready for one: it picks its keys by role, signs operational messages for
/// `authentication`, and signs with an added key beside the one it has.
fn payload_of(
    did: &str,
    change: &OpenChange,
    release: &LoadedRelease,
    proofs: Vec<Value>,
) -> Value {
    let mut payload = json!({
        "changeId": change.change_id,
        "did": did,
        "phase": change.phase.answer(),
        "bundleDigest": release.digest,
    });
    if change.phase != Phase::Deliver {
        return payload;
    }
    payload["proofs"] = proofs.into();
    if change.carried.is_some() {
        payload["raiseReady"] = true.into();
    }
    payload
}

#[cfg(test)]
mod tests {
    use super::*;

    const DID: &str = "did:webvh:QmSvc:example.com:svc";

    fn kid(fragment: &str) -> String {
        format!("{DID}#{fragment}")
    }

    fn change(add: &[&str], carried: Option<&[&str]>, challenges: Vec<Challenge>) -> OpenChange {
        OpenChange {
            change_id: "urn:change".into(),
            phase: Phase::Deliver,
            add: add.iter().map(|k| kid(k)).collect(),
            remove: Vec::new(),
            replaces: None,
            revoked: BTreeMap::new(),
            hold_until: None,
            carried: carried.map(|c| c.iter().map(|k| kid(k)).collect()),
            challenges,
            issued_at: 0,
            noted_at: 0,
            adopt_before: 100,
            release: None,
            settled: false,
            attempts: 0,
            not_before: 0,
            objected_at: None,
            look_again_at: None,
        }
    }

    /// Only keys being delivered, and not in a raise, are weighed against the
    /// document, and only where it can be read.
    #[test]
    fn a_raise_or_an_unread_document_is_nothing_to_object_to() {
        let did = "did:web:svc.example";
        let old = Secret::generate_ed25519(None, None);
        let document = serde_json::json!({
            "id": did,
            "authentication": [{
                "id": format!("{did}#key-0"), "type": "Multikey", "controller": did,
                "publicKeyMultibase": old.get_public_keymultibase().unwrap(),
            }],
        });
        let new = Secret::generate_ml_dsa_87(None, None);
        let keys = BTreeMap::from([(kid("new"), new)]);
        let leaves = |change: &OpenChange, document| change.leaves(did, document, &keys);

        let mut delivered = change(&["new"], None, Vec::new());
        let bad = Outlook::Bad {
            lost: vec!["Ed25519"],
        };
        assert_eq!(leaves(&delivered, Some(&document)), bad);
        assert_eq!(leaves(&delivered, None), Outlook::Good);
        let raise = change(&["new"], Some(&["key-0"]), Vec::new());
        assert_eq!(leaves(&raise, Some(&document)), Outlook::Good);
        delivered.phase = Phase::Switch;
        assert_eq!(leaves(&delivered, Some(&document)), Outlook::Good);
    }

    /// What is left to sign with, by the number of keys of each algorithm that
    /// the document lists and that are new. Beside the cases of
    /// `key_change_tests`.
    #[test]
    fn every_choice_of_replaced_keys_is_looked_at() {
        let (ed, pq, other) = (KeyType::Ed25519, KeyType::MlDsa65, KeyType::MlDsa87);
        let bad = |lost: &[&'static str]| Outlook::Bad { lost: lost.into() };
        let unclear = |lost: &[&'static str], ordinary| Outlook::Unclear {
            lost: lost.into(),
            ordinary,
        };
        for (listed, new, expected) in [
            // Only key-agreement keys are new.
            (vec![&ed, &pq], vec![], Outlook::Good),
            (vec![&ed], vec![&ed], Outlook::Good),
            (vec![&ed, &pq], vec![&ed, &pq], Outlook::Good),
            (vec![&ed, &pq, &pq], vec![&ed], Outlook::Good),
            // One more than there are to replace: every one goes.
            (vec![&ed], vec![&other, &other], bad(&["Ed25519"])),
            (
                vec![&ed, &pq],
                vec![&other, &other],
                bad(&["Ed25519", "ML-DSA-65"]),
            ),
            (vec![&ed, &other], vec![&other], unclear(&["Ed25519"], true)),
            (vec![&ed, &other], vec![&pq], unclear(&["Ed25519"], false)),
            (
                vec![&ed, &ed, &pq],
                vec![&other],
                unclear(&["ML-DSA-65"], false),
            ),
            // Nothing is known to be lost where nothing is listed.
            (vec![], vec![&other], Outlook::Good),
        ] {
            let of =
                |keys: &[&KeyType]| keys.iter().map(|k| Some((*k).clone())).collect::<Vec<_>>();
            assert_eq!(
                outlook(&of(&listed), &of(&new)),
                expected,
                "{listed:?} {new:?}"
            );
        }
        // An algorithm not known here does not do for one that is needed.
        assert_eq!(outlook(&[Some(ed)], &[None]), bad(&["Ed25519"]));
    }

    /// Only a document whose history can be verified says which key to destroy,
    /// also when it lists the key under no relationship.
    #[test]
    fn an_unverified_document_names_no_key_to_destroy() {
        for (did, named) in [(DID, true), ("did:web:example.com", false)] {
            let kid = format!("{did}#old");
            let document = json!({ "id": did, "verificationMethod": [
                { "id": "#old", "type": "Multikey", "controller": did,
                  "publicKeyMultibase": "z6MkOld" }] });
            let found = named_in(did, &document, std::slice::from_ref(&kid));
            let expected = named.then(|| (kid, "z6MkOld".to_string()));
            assert_eq!(found, Vec::from_iter(expected), "{did}");
        }
    }

    fn sign(fragment: &str) -> Challenge {
        Challenge::Sign {
            key_id: kid(fragment),
            nonce: possession::fresh_nonce(),
        }
    }

    /// A raise is answered for the keys it adds and the keys it carries, and
    /// says that this release is ready for one. Any other change has no
    /// `raiseReady`: its schema has no such member.
    #[tokio::test]
    async fn a_raise_says_it_is_ready_and_needs_the_carried_keys() {
        let new = Secret::generate_ml_dsa_65(None, None);
        let kept = Secret::generate_ed25519(None, None);
        let public = |k: &Secret| k.get_public_keymultibase().unwrap();
        let raise = change(&["new"], Some(&["kept"]), vec![sign("new")]);
        let mut release = LoadedRelease {
            digest: "d".into(),
            version: 2,
            keys: [
                (kid("new"), (public(&new), KeyState::Staged)),
                (kid("kept"), (public(&kept), KeyState::Active)),
            ]
            .into(),
        };
        let mut held = ServerSecrets {
            signing_key: kept.get_private_keymultibase().unwrap(),
            key_agreement_key: String::new(),
            jwt_signing_key: String::new(),
            vta_credential: None,
            retired: Vec::new(),
            operating_keys: vec![super::super::secret_store::OperatingKey {
                kid: kid("new"),
                role: super::super::secret_store::OperatingKeyRole::of_key_type(
                    &vta_sdk::keys::KeyType::MlDsa65,
                ),
                key_type: vta_sdk::keys::KeyType::MlDsa65,
                private: new.get_private_keymultibase().unwrap(),
            }]
            .into(),
        };
        let keys = held_keys(&raise, &release, &held).unwrap();
        let proofs = prove(DID, &raise, &keys, &RevokedSet::default())
            .await
            .unwrap();
        assert_eq!(proofs.len(), 1);
        let payload = payload_of(DID, &raise, &release, proofs);
        assert_eq!(payload["raiseReady"], true);
        let plain = change(&["new"], None, vec![]);
        assert!(
            payload_of(DID, &plain, &release, vec![])
                .get("raiseReady")
                .is_none()
        );

        // A raise that adds no key is proved with one it keeps.
        let none_added = change(&[], Some(&["kept"]), vec![sign("kept")]);
        let keys = held_keys(&none_added, &release, &held).unwrap();
        prove(DID, &none_added, &keys, &RevokedSet::default())
            .await
            .unwrap();

        // The kept key is gone from the store, or no longer active.
        held.signing_key = String::new();
        assert!(held_keys(&raise, &release, &held).is_err());
        held.signing_key = kept.get_private_keymultibase().unwrap();
        release.keys.get_mut(&kid("kept")).unwrap().1 = KeyState::Staged;
        assert!(held_keys(&raise, &release, &held).is_err());
    }

    /// Every kind of key-agreement key opens the challenge sealed to it, and
    /// an ML-KEM-1024 key in its expanded form is said to be out of reach.
    #[test]
    fn each_kind_of_key_agreement_key_opens_its_challenge() {
        use vta_sdk::keys::KeyType;
        let opens = |kind: KeyType, key: &Secret| {
            let value = possession::fresh_value();
            let public = key.get_public_keymultibase().unwrap();
            let s = possession::seal_value(&kind, &public, "urn:change", &value).unwrap();
            let opened = open_value(key, "urn:change", s.suite, &s.enc, &s.ciphertext)?;
            assert_eq!(*opened, *value);
            assert!(open_value(key, "urn:other", s.suite, &s.enc, &s.ciphertext).is_err());
            Ok::<(), String>(())
        };
        let x = Secret::generate_x25519(None, None).unwrap();
        opens(KeyType::X25519, &x).unwrap();
        let xwing = Secret::generate_mlkem768_x25519(None, Some(&[7; 32]));
        opens(KeyType::MlKem768X25519, &xwing).unwrap();
        let kem = Secret::generate_ml_kem_1024(None, None);
        let why = opens(KeyType::MlKem1024, &kem).unwrap_err();
        assert!(why.contains("expanded form"), "{why}");
    }

    /// A key the service refuses is not proved, whoever released it.
    #[tokio::test]
    async fn a_refused_key_is_not_proved() {
        let key = Secret::generate_ed25519(None, None);
        let refused = RevokedSet::from_keys([key.get_public_keymultibase().unwrap()]);
        let change = change(&["new"], None, vec![sign("new")]);
        let keys = [(kid("new"), key)].into();
        prove(DID, &change, &keys, &RevokedSet::default())
            .await
            .unwrap();
        assert!(prove(DID, &change, &keys, &refused).await.is_err());
    }

    /// One challenge for each new key, all of this DID.
    #[test]
    fn the_challenges_must_cover_the_new_keys() {
        let check = |add: &[&str], challenges: Vec<Challenge>| {
            check_keys(
                DID,
                &NoticePayload {
                    change_id: "urn:change".into(),
                    phase: Phase::Deliver,
                    add: add.iter().map(|k| k.to_string()).collect(),
                    switch: Vec::new(),
                    retire: Vec::new(),
                    revoke: Vec::new(),
                    hold_until: None,
                    carried: None,
                    challenges,
                    adopt_before: String::new(),
                },
            )
        };
        let (a, b) = (kid("a"), kid("b"));
        check(&[&a, &b], vec![sign("a"), sign("b")]).unwrap();
        assert!(check(&[&a, &b], vec![sign("a")]).is_err());
        assert!(check(&[&a], vec![sign("a"), sign("b")]).is_err());
        assert!(check(&[&a, &b], vec![sign("a"), sign("a")]).is_err());
        assert!(check(&[], vec![]).is_err());
        let other = "did:webvh:QmSvc:example.com:svc2#a";
        let theirs = Challenge::Sign {
            key_id: other.into(),
            nonce: String::new(),
        };
        assert!(check(&[other], vec![theirs]).is_err());
    }

    /// An answer that waits for another node is a warning after five minutes,
    /// said again every half hour.
    #[test]
    fn a_long_wait_is_a_warning_now_and_then() {
        let mut waiting = change(&[], None, vec![]);
        waiting.noted_at = 1000;
        let changes = Changes::default();
        let warned: Vec<u64> = (1000..5000)
            .step_by(15)
            .filter(|now| changes.warns_of_wait(&waiting, *now))
            .collect();
        assert_eq!(warned, [1300, 3100, 4900]);
    }

    /// A key the change takes away may come to be held only when it retires;
    /// what a node says it has done is of one phase and one release.
    #[test]
    fn a_release_that_still_gives_the_old_key_does_not_fit() {
        let release = |state| LoadedRelease {
            digest: "d".into(),
            version: 2,
            keys: [(kid("old"), ("z".into(), state))].into(),
        };
        let mut change = change(&[], None, vec![]);
        change.remove = vec![kid("old")];
        let mut steps = Vec::new();
        for (phase, fits) in [(Phase::Retire, true), (Phase::Revoke, false)] {
            change.phase = phase;
            let retiring = change.still_given(&release(KeyState::Retiring));
            assert_eq!(retiring.is_none(), fits, "{phase:?}");
            assert!(change.still_given(&release(KeyState::Active)).is_some());
            steps.push(change.step(&release(KeyState::Active)));
        }
        assert_eq!(steps, ["retired d", "revoked d"]);
    }

    /// The waits grow, to an hour at most.
    #[test]
    fn a_failed_answer_waits_longer_each_time() {
        let mut change = change(&[], None, vec![]);
        let mut waits = Vec::new();
        for _ in 0..70 {
            change.back_off(1000);
            waits.push(change.not_before - 1000);
        }
        assert_eq!(waits[..4], [30, 60, 120, 240]);
        assert!(waits[8..].iter().all(|w| *w == RETRY_MAX_SECS));
    }
}
