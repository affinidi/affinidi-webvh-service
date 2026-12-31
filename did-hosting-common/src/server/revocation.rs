//! The one owner of key revocation.
//!
//! A key the service's DID log marks `revoked` (CID 1.0; the VTA marks a key
//! revoked for compromise) is refused at every use, decryption included, and
//! never given a grace period. Checking that at each door separately is how
//! doors get missed, so every door goes through this module.
//!
//! A key is **deleted** only on verified evidence: the DID's own history,
//! validated in this process ([`history_is_validated`]), or its owner's
//! authenticated instruction (the VTA's signed withdrawal, an operator's
//! command). A document with neither history nor signature (did:web) says
//! only what whoever serves it says, so a key it marks revoked is
//! **suspended**: refused at every door like a revoked one, remembered apart
//! ([`SUSPENDED_PREFIX`]), never destroyed, and lifted only by an operator
//! ([`lift_suspension`]). Verified evidence arriving later makes it revoked.
//!
//! - [`RevokedSet::load`] / [`RevokedSet::load_for`]: what is known revoked —
//!   every revocation and suspension remembered in the identity store, what
//!   the current document states, and what any entry of the hosted log
//!   states. An
//!   unreadable remembered set, or a hosted log that does not validate, is
//!   an error, never an empty set.
//! - [`remember`]: one row per revoked key (`identity:revoked:<multikey>`)
//!   or suspended one (`identity:suspended:<multikey>`), so the set only grows whoever writes it, and a restore — which writes
//!   rows and deletes none — unions rather than overwrites.
//! - [`purge`]: deletes every revoked key from every place a secret lives in
//!   the secret store: the current signing and key-agreement keys, the
//!   retired set (held-over keys included) and the operating keys. A deleted
//!   current key is reported, and the service suspends signing until a new
//!   identity is imported ([`alert`] names the fix).
//! - [`refuse_if_revoked`] / [`refuse_private_if_revoked`]: for the doors
//!   that use a held key (sign, export, mint).
//!
//! `tests/revocation_door_census.rs` lists every function that reads the
//! secret store's keys and fails on one that does not come through here.
//!
//! A revoked method's key is read from every form it is published in and
//! compared by key material (`published_key`); a method's id neither
//! revokes nor clears anything. A method whose key cannot be read is never
//! taken for one that revokes nothing. In a validated history it revokes some
//! key, and which is unknown, so only a key the latest entry **clears** is
//! used: one it publishes, readable, on a method that is not revoked. Any
//! other held key is suspended ([`UNCLEARED_PREFIX`]) until a later entry
//! clears it: an entry appended to the log is the way back, never a new DID.
//! In an unverified document, where anyone serving it could put such a
//! method, it is reported with a security alert and changes nothing.

use affinidi_tdk::secrets_resolver::secrets::Secret;
use didwebvh_rs::log_entry::LogEntryMethods;
use tracing::{error, warn};

use super::error::AppError;
use super::secret_store::{OperatingKeys, ServerSecrets};
use super::store::{KS_DIDS, KS_IDENTITY, KeyspaceHandle, RawKvPair, Store};

/// Prefix of the remembered rows: `identity:revoked:<canonical multikey>`.
pub const REVOKED_PREFIX: &str = "identity:revoked:";

/// The value of a revoked row: revoked on evidence, for good.
const REVOKED: &[u8] = b"revoked";

/// How the value of a revoked row begins that rests on the operator's word
/// alone ([`remember_confirmed`]), before the key's id. Only such a row is ever
/// deleted ([`forget_confirmed`]). Any other ground replaces the value, so that
/// the row stays for good.
const CONFIRMED: &str = "confirmed ";

/// A key a halt ([`crate::server::key_pull`]) refused: refused at every door
/// like a revoked key. The row is never deleted (clearing the halt leaves
/// it). No purge destroys the key (a retired entry holding one still expires
/// as usual at the end of its grace period): the operator's
/// `identity-clear-withdrawal` does, as the act that recovers from the halt
/// ([`crate::server::key_pull::clear_withdrawal`]), and so would a later
/// verified withdrawal.
pub const HALTED_PREFIX: &str = "identity:halted:";

/// Prefix of the rows of keys suspended because a document this service
/// cannot verify ([`history_is_validated`]) marks them revoked:
/// `identity:suspended:<canonical multikey>`. Refused at every door like a
/// revoked key, never destroyed for it. Only [`lift_suspension`] deletes a
/// row; a key later revoked on verified evidence keeps it, and its revoked
/// row decides.
pub const SUSPENDED_PREFIX: &str = "identity:suspended:";

/// Prefix of the rows of held keys that a validated history does not clear,
/// while it revokes a method whose key cannot be read:
/// `identity:uncleared:<canonical multikey>`. Refused and kept like a
/// suspended key. No operator lifts it: an entry of the history that clears
/// the key does (`settle_uncleared`). The row holds the suspension when the
/// history cannot be read in full later (a resolved document is only its
/// latest entry).
pub const UNCLEARED_PREFIX: &str = "identity:uncleared:";

/// Whether a DID document of `did` comes with a history this process
/// validated, so that a key it marks revoked is revoked by the DID's own
/// controller, for good. The one classification of DID methods for this; one
/// that is not listed is not verified, so it suspends and never destroys.
///
/// - `did:webvh`: the log's proofs, hashes and pre-rotation, by
///   `didwebvh-rs`, whether the log is hosted here or resolved.
/// - `did:scid:vh`: the same log under its other name.
/// - `did:webs` and `did:scid:ke`: the resolver derives the document from
///   the verified KERI event log, and refuses a published `did.json` that
///   disagrees with it.
/// - Not `did:web`: a file on a web server, with no history and no
///   signature.
///
/// This holds because every document comes from this store or the in-process
/// resolver: no setting selects the resolver SDK's network mode, and
/// `tests/revocation_door_census.rs` fails if code does. (Even there the SDK
/// takes no unverified document of these methods from the server: it verifies
/// a did:webvh log itself, and resolves the others locally.)
pub fn history_is_validated(did: &str) -> bool {
    ["did:webvh:", "did:scid:vh:", "did:webs:", "did:scid:ke:"]
        .iter()
        .any(|method| did.starts_with(method))
}

/// The single row an earlier build kept the whole set in, migrated to
/// per-key rows on first read ([`remembered`]).
const LEGACY_KEY: &str = "identity:revoked";

/// Every public key known revoked, canonical encoding, no duplicates; and,
/// apart, every key a halt refused and every key suspended on unverified
/// evidence, which are refused the same ([`Self::contains`]) but not
/// destroyed by a purge ([`purge`] reads only [`Self::destroyable`]) nor
/// remembered as revoked ([`remember`] writes [`Self::suspended`] under
/// their own prefix, and halted ones not at all).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RevokedSet {
    keys: Vec<String>,
    halted: Vec<String>,
    suspended: Vec<String>,
    /// The methods a validated history revokes whose key cannot be read, and
    /// why: a key is revoked, and which is unknown.
    unreadable: Vec<String>,
    /// The keys the latest validated entry publishes, readable, on a method
    /// that is not revoked.
    cleared: Vec<String>,
    /// The held keys remembered as not cleared ([`UNCLEARED_PREFIX`]).
    uncleared: Vec<String>,
    /// Those of `keys` that are revoked on the operator's word alone.
    confirmed: Vec<String>,
}

impl RevokedSet {
    /// A set of the given public multikeys.
    pub fn from_keys<I, S>(keys: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        let mut set = Self::default();
        set.add(keys);
        set
    }

    /// What `document`, the DID document of `did`, states revoked: revoked
    /// when `did`'s history is validated ([`history_is_validated`]), else
    /// (an unverified method, or no `did` to tell by) suspended.
    ///
    /// A revoked method whose key cannot be read suspends every key the
    /// document does not clear when the history is validated
    /// ([`Self::is_uncleared`]). In any other document it raises a security
    /// alert and is left out: suspending on it would let anyone serving the
    /// document stop the service.
    pub fn in_document(did: Option<&str>, document: Option<&serde_json::Value>) -> Self {
        let Some(document) = document else {
            return Self::default();
        };
        let (keys, unreadable) = revoked_in(document);
        if did.is_some_and(history_is_validated) {
            let mut set = Self::from_keys(keys);
            set.add_unreadable(unreadable);
            set.cleared = published_in(document);
            return set;
        }
        alert_unreadable(did, &unreadable);
        let mut set = Self::default();
        set.add_suspended(keys);
        set
    }

    /// What every entry of a did:webvh log states revoked: a key once revoked
    /// stays revoked, though a later entry drops its method. An error when
    /// the log does not validate: what it revokes is unknown, never
    /// "nothing". The last entry says which keys are cleared
    /// ([`Self::is_uncleared`]).
    pub fn in_log(log: &str) -> Result<Self, AppError> {
        let state = super::identity_rotate::load_validated_state(log).map_err(|e| {
            AppError::Config(format!(
                "the hosted DID log does not validate, so the keys it revokes cannot be read: {e}"
            ))
        })?;
        Ok(Self::in_validated_log(&state))
    }

    /// [`Self::in_log`] of a log already validated.
    pub(crate) fn in_validated_log(state: &didwebvh_rs::DIDWebVHState) -> Self {
        let mut set = Self::default();
        for entry in state.log_entries() {
            let (keys, unreadable) = revoked_in(entry.log_entry.get_state());
            set.add(keys);
            set.add_unreadable(unreadable);
        }
        if let Some(last) = state.log_entries().last() {
            set.cleared = published_in(last.log_entry.get_state());
        }
        set
    }

    /// Add what the DID's own validated log states. Its last entry alone says
    /// which keys are cleared: a document of the same DID read elsewhere may
    /// be older.
    pub(crate) fn add_own_log(&mut self, in_log: &RevokedSet) {
        self.cleared.clear();
        self.union(in_log);
    }

    /// What `document` (of `did`) and `hosted_log` state, without the
    /// remembered set: for a caller with no store, or as the first step
    /// before reading it. What a hosted log states is revoked: it is
    /// validated here. One that does not validate is an error: what it
    /// states cannot be known, and is never read as "nothing".
    pub fn stated(
        did: Option<&str>,
        document: Option<&serde_json::Value>,
        hosted_log: Option<&str>,
    ) -> Result<Self, AppError> {
        let mut set = Self::in_document(did, document);
        if let Some(log) = hosted_log {
            set.add_own_log(&Self::in_log(log)?);
        }
        set.alert_unreadable(did);
        Ok(set)
    }

    /// Everything known revoked or suspended: the remembered set, and what
    /// `document` (of `did`) and every entry of `hosted_log` state. An error if the remembered set
    /// cannot be read or the hosted log does not validate.
    pub async fn load(
        store: &Store,
        did: Option<&str>,
        document: Option<&serde_json::Value>,
        hosted_log: Option<&str>,
    ) -> Result<Self, AppError> {
        let mut set = remembered(&store.keyspace(KS_IDENTITY)?).await?;
        set.union(&Self::stated(did, document, hosted_log)?);
        Ok(set)
    }

    /// [`Self::load`], reading the hosted log of `did` from `store` itself
    /// when this store hosts it. A log that is present but unreadable is an
    /// error: what it states cannot be known.
    pub async fn load_for(
        store: &Store,
        did: Option<&str>,
        document: Option<&serde_json::Value>,
    ) -> Result<Self, AppError> {
        let log = match did {
            Some(did) => hosted_log(store, did).await?,
            None => None,
        };
        Self::load(store, did, document, log.as_deref()).await
    }

    /// [`Self::load_for`] `did`, with what its current DID document states.
    /// For the CLI doors of a service that holds `did`'s keys.
    ///
    /// When this store hosts `did`'s log, that log is enough: every entry,
    /// the current one included, is read (and one that does not validate is
    /// an error). Otherwise the document is resolved, within ten seconds,
    /// and a resolution that fails or times out refuses
    /// ([`require_resolved`]) — a revocation published since the service
    /// last saw the document would otherwise pass unseen — unless `offline`
    /// (the command's `--offline`) accepts the remembered set alone, with a
    /// warning.
    pub async fn load_current(store: &Store, did: &str, offline: bool) -> Result<Self, AppError> {
        let document = current_document(store, did, offline).await?;
        Self::load_for(store, Some(did), document.as_ref()).await
    }

    /// What an import of keys for `imported` (the DID the bundle is for) is
    /// checked against: everything [`Self::load_for`] reads for `imported`
    /// with its current `document` (read by the caller under
    /// [`current_document`]'s rule; `None` when this store hosts its log or
    /// `--offline` accepted none), and, when the configured `server_did`
    /// names another DID, everything [`Self::load_current`] reads for that
    /// one too. A first import, with no `server_did` yet, is still checked
    /// against the imported identity's own log.
    pub async fn load_for_import(
        store: &Store,
        imported: &str,
        document: Option<&serde_json::Value>,
        configured: Option<&str>,
        offline: bool,
    ) -> Result<Self, AppError> {
        let mut set = Self::load_for(store, Some(imported), document).await?;
        if let Some(configured) = configured.filter(|c| *c != imported) {
            set.union(&Self::load_current(store, configured, offline).await?);
        }
        Ok(set)
    }

    /// Add `keys` (any encoding).
    pub fn add<I, S>(&mut self, keys: I)
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        for key in keys {
            let canonical = canonical(key.as_ref());
            self.confirmed.retain(|key| *key != canonical);
            if !self.keys.contains(&canonical) {
                self.keys.push(canonical);
            }
        }
    }

    /// Add `keys` (any encoding) as keys a halt refused.
    pub fn add_halted<I, S>(&mut self, keys: I)
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        for key in keys {
            let canonical = canonical(key.as_ref());
            if !self.halted.contains(&canonical) {
                self.halted.push(canonical);
            }
        }
    }

    /// Add `keys` (any encoding) as keys suspended on unverified evidence.
    pub fn add_suspended<I, S>(&mut self, keys: I)
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        for key in keys {
            let canonical = canonical(key.as_ref());
            if !self.suspended.contains(&canonical) {
                self.suspended.push(canonical);
            }
        }
    }

    fn add_uncleared(&mut self, key: &str) {
        let canonical = canonical(key);
        if !self.uncleared.contains(&canonical) {
            self.uncleared.push(canonical);
        }
    }

    fn add_unreadable(&mut self, methods: Vec<String>) {
        for method in methods {
            if !self.unreadable.contains(&method) {
                self.unreadable.push(method);
            }
        }
    }

    /// Add everything in `other`, each kind as its own. A key either clears
    /// is cleared: the two may be of different DIDs, and a key is cleared by
    /// the history of the DID that publishes it.
    pub fn union(&mut self, other: &RevokedSet) {
        for key in &other.keys {
            if !other.confirmed.contains(key) {
                self.add([key]);
            } else if !self.keys.contains(key) {
                self.add([key]);
                self.confirmed.push(key.clone());
            }
        }
        self.add_halted(other.halted.iter());
        self.add_suspended(other.suspended.iter());
        self.add_unreadable(other.unreadable.clone());
        for (mine, theirs) in [
            (&mut self.cleared, &other.cleared),
            (&mut self.uncleared, &other.uncleared),
        ] {
            for key in theirs {
                if !mine.contains(key) {
                    mine.push(key.clone());
                }
            }
        }
    }

    /// Whether `public` (any encoding) may be the key a validated history
    /// revokes in a form that cannot be read: the history has such a method,
    /// or `public` was suspended for one before, and its latest entry does
    /// not clear `public`.
    pub fn is_uncleared(&self, public: &str) -> bool {
        let canonical = canonical(public);
        !self.cleared.contains(&canonical)
            && (!self.unreadable.is_empty() || self.uncleared.contains(&canonical))
    }

    /// Whether `public` is refused only as uncleared ([`Self::is_uncleared`]):
    /// a later entry of the DID log makes it usable.
    pub fn is_uncleared_only(&self, public: &str) -> bool {
        let canonical = canonical(public);
        self.is_uncleared(&canonical)
            && !self.keys.contains(&canonical)
            && !self.halted.contains(&canonical)
            && !self.suspended.contains(&canonical)
    }

    /// The keys remembered as uncleared, canonical encoding, those since
    /// cleared, revoked or refused by a halt left out.
    pub fn uncleared(&self) -> Vec<&String> {
        self.uncleared
            .iter()
            .filter(|key| self.is_uncleared_only(key))
            .collect()
    }

    /// Raise a security alert naming the methods a validated history of `did`
    /// revokes whose key cannot be read, and what to do about it. Once, until
    /// they change.
    pub(crate) fn alert_unreadable(&self, did: Option<&str>) {
        if self.unreadable.is_empty() {
            return;
        }
        let did = did.unwrap_or("(this service's DID)");
        let methods = listed(&self.unreadable);
        if !first_said(format!("{did} {methods}")) {
            return;
        }
        error!(
            security_alert = true,
            did = did,
            "UNREADABLE REVOCATION: the DID's own history marks a verification method revoked \
             whose public key cannot be read, so which key is revoked is unknown: {methods}. Only \
             keys the latest entry publishes on a method that is not revoked are used; any other \
             held key is suspended. {RECOVERY}"
        );
    }

    pub fn is_empty(&self) -> bool {
        self.keys.is_empty()
            && self.halted.is_empty()
            && self.suspended.is_empty()
            && self.unreadable.is_empty()
            && self.uncleared.is_empty()
    }

    pub fn len(&self) -> usize {
        self.keys.len() + self.halted.len() + self.suspended.len() + self.uncleared.len()
    }

    /// The revoked keys, canonical encoding — not the halted or suspended
    /// ones.
    pub fn keys(&self) -> &[String] {
        &self.keys
    }

    /// The keys a halt refused, canonical encoding.
    pub fn halted(&self) -> &[String] {
        &self.halted
    }

    /// The keys suspended on unverified evidence, canonical encoding, those
    /// since revoked included ([`Self::is_suspended_only`]).
    pub fn suspended(&self) -> &[String] {
        &self.suspended
    }

    /// The revoked keys alone: what may be destroyed. A halted or suspended
    /// key is refused but kept.
    pub fn destroyable(&self) -> RevokedSet {
        Self::from_keys(&self.keys)
    }

    /// Whether the public multikey `public` (any encoding) is refused:
    /// revoked, refused by a halt, suspended, or uncleared.
    pub fn contains(&self, public: &str) -> bool {
        let canonical = canonical(public);
        self.keys.contains(&canonical)
            || self.halted.contains(&canonical)
            || self.suspended.contains(&canonical)
            || self.is_uncleared(&canonical)
    }

    /// Whether `public` (any encoding) is suspended, and neither revoked nor
    /// refused by a halt: refused until an operator lifts it, or, when it is
    /// uncleared, until an entry clears it, and its private half kept
    /// meanwhile.
    pub fn is_suspended_only(&self, public: &str) -> bool {
        let canonical = canonical(public);
        (self.suspended.contains(&canonical) || self.is_uncleared(&canonical))
            && !self.keys.contains(&canonical)
            && !self.halted.contains(&canonical)
    }

    /// Whether `secret` may stay in the secret store: not refused at all, or
    /// only suspended, which an operator may lift.
    pub fn may_keep(&self, secret: &Secret) -> bool {
        secret
            .get_public_keymultibase()
            .is_ok_and(|public| !self.contains(&public) || self.is_suspended_only(&public))
    }

    /// Whether `public` (any encoding) was refused by a halt and is not
    /// also revoked.
    pub fn is_halted_only(&self, public: &str) -> bool {
        let canonical = canonical(public);
        self.halted.contains(&canonical) && !self.keys.contains(&canonical)
    }

    /// Whether `secret`'s public key is refused ([`Self::contains`]).
    pub fn contains_secret(&self, secret: &Secret) -> bool {
        secret
            .get_public_keymultibase()
            .is_ok_and(|public| self.contains(&public))
    }

    /// Whether the private multikey `private` is the half of a revoked key.
    /// A key that cannot be read is not reported revoked; nothing loads it.
    pub fn contains_private(&self, private: &str) -> bool {
        !private.is_empty()
            && Secret::from_multibase(private, None)
                .is_ok_and(|secret| self.contains_secret(&secret))
    }
}

/// The canonical encoding of a public multikey: the one did:key requires
/// (base64url for a post-quantum key, base58btc otherwise), with an elliptic
/// curve point compressed. A string that does not decode is its own canonical
/// form.
pub fn canonical(multikey: &str) -> String {
    match affinidi_encoding::decode_multikey_with_codec(multikey) {
        Ok((codec, bytes)) => affinidi_encoding::encode_multikey_canonical(
            codec,
            &super::published_key::compressed(codec, bytes),
        ),
        Err(_) => multikey.to_string(),
    }
}

/// Whether `key` decodes as a multikey, and so can name a key at all.
fn is_multikey(key: &str) -> bool {
    affinidi_encoding::decode_multikey_with_codec(key).is_ok()
}

/// Whether `store` holds a log for `did` (readable or not: an unreadable one
/// is an error from [`RevokedSet::load_for`], never a reason to resolve). A
/// log at `did`'s path that names another DID is not `did`'s
/// ([`super::identity::is_another_dids_log`]).
pub async fn hosts_log(store: &Store, did: &str) -> Result<bool, AppError> {
    Ok(match stored_log(store, did).await? {
        None => false,
        Some(bytes) => match std::str::from_utf8(&bytes) {
            Ok(log) => !super::identity::is_another_dids_log(log, did),
            Err(_) => true,
        },
    })
}

/// `did`'s current DID document for a CLI door that checks revocations
/// against it. `None` when this store hosts `did`'s log (which
/// [`RevokedSet::load_for`] reads, every entry, and refuses if it does not
/// validate), or when `offline` accepts the remembered revocations alone
/// ([`require_resolved`]). Otherwise resolved within ten seconds, and a
/// failure refuses.
pub async fn current_document(
    store: &Store,
    did: &str,
    offline: bool,
) -> Result<Option<serde_json::Value>, AppError> {
    if hosts_log(store, did).await? {
        return Ok(None);
    }
    match resolve_document(did).await {
        Ok(document) => Ok(Some(document)),
        Err(why) => {
            require_resolved(did, &why, offline)?;
            Ok(None)
        }
    }
}

/// [`current_document`] for a door that takes nothing on trust: one that cannot
/// be read always refuses.
pub async fn readable_document(
    store: &Store,
    did: &str,
) -> Result<Option<serde_json::Value>, AppError> {
    if hosts_log(store, did).await? {
        return Ok(None);
    }
    let document = resolve_document(did).await.map_err(|why| {
        AppError::Config(format!(
            "{did}'s current DID document cannot be read ({why}), and it may revoke the key. \
             Nothing is changed: try again once it can be read"
        ))
    })?;
    Ok(Some(document))
}

/// `did`'s DID document, resolved within ten seconds, or why it was not.
async fn resolve_document(did: &str) -> Result<serde_json::Value, String> {
    use affinidi_did_resolver_cache_sdk::{DIDCacheClient, config::DIDCacheConfigBuilder};
    let client = DIDCacheClient::new(DIDCacheConfigBuilder::default().build())
        .await
        .map_err(|e| format!("no DID resolver: {e}"))?;
    let resolved = tokio::time::timeout(std::time::Duration::from_secs(10), client.resolve(did))
        .await
        .map_err(|_| "timed out after 10 s".to_string())?
        .map_err(|e| e.to_string())?;
    serde_json::to_value(&resolved.doc).map_err(|e| e.to_string())
}

/// The rule for a CLI door whose identity's current DID document could not
/// be read (`why`) from a log this store hosts nor by resolving it: refuse,
/// naming `--offline`, unless `offline` — then warn that only the
/// revocations this service remembers are checked.
pub fn require_resolved(did: &str, why: &str, offline: bool) -> Result<(), AppError> {
    if offline {
        eprintln!(
            "  WARNING: --offline: {did}'s current DID document could not be read ({why}); only \
             the revocations this service remembers are checked. A key revoked since it last \
             read its DID log is not refused."
        );
        warn!(
            did = did,
            security_alert = true,
            "--offline: the current DID document could not be read ({why}); checking only the \
             remembered revocations"
        );
        return Ok(());
    }
    Err(AppError::Config(format!(
        "{did}'s current DID document could not be read ({why}), and this store hosts no log \
         for it: the keys it revokes cannot be known, so nothing was done. Retry when it \
         resolves, or pass --offline to check only the revocations this service remembers"
    )))
}

/// The log this store hosts for `did`: `None` when it hosts none (or the log
/// at `did`'s path names another DID), an error when one is present but
/// cannot be read.
async fn hosted_log(store: &Store, did: &str) -> Result<Option<String>, AppError> {
    match stored_log(store, did).await? {
        None => Ok(None),
        Some(bytes) => match String::from_utf8(bytes) {
            Ok(log) if super::identity::is_another_dids_log(&log, did) => Ok(None),
            Ok(log) => Ok(Some(log)),
            Err(_) => Err(AppError::Config("the hosted DID log is not UTF-8".into())),
        },
    }
}

/// The bytes stored at `did`'s log path, whoever's log they are.
async fn stored_log(store: &Store, did: &str) -> Result<Option<Vec<u8>>, AppError> {
    let Some(mnemonic) = super::identity::mnemonic_from_did(did) else {
        return Ok(None);
    };
    store
        .keyspace(KS_DIDS)?
        .get_raw(crate::did_ops::content_log_key(&mnemonic))
        .await
}

// ---------------------------------------------------------------------------
// Remembered
// ---------------------------------------------------------------------------

/// Every revocation and suspension this service has seen, from the identity
/// store. An earlier build's single row is migrated to per-key rows first,
/// then deleted. An unreadable store is an error, and so is a suspended row
/// that names no key: which key it refuses cannot be known.
pub async fn remembered(identity_ks: &KeyspaceHandle) -> Result<RevokedSet, AppError> {
    if let Some(legacy) = identity_ks
        .get::<Vec<String>>(LEGACY_KEY.as_bytes().to_vec())
        .await?
    {
        write_rows(identity_ks, &RevokedSet::from_keys(&legacy)).await?;
        identity_ks.remove(LEGACY_KEY.as_bytes().to_vec()).await?;
    }
    let mut set = RevokedSet::default();
    for (key, value) in identity_ks
        .prefix_iter_raw(REVOKED_PREFIX.as_bytes().to_vec())
        .await?
    {
        let key = String::from_utf8(key)
            .map_err(|_| AppError::Config("a remembered revocation is not UTF-8".into()))?;
        if let Some(public) = key.strip_prefix(REVOKED_PREFIX) {
            set.add([public]);
            if confirmed_kid(&value).is_some() {
                set.confirmed.push(canonical(public));
            }
        }
    }
    // The keys a halt refused: refused at every door that reads this set,
    // and kept apart so nothing destroys them.
    for (key, _) in identity_ks
        .prefix_iter_raw(HALTED_PREFIX.as_bytes().to_vec())
        .await?
    {
        let key = String::from_utf8(key)
            .map_err(|_| AppError::Config("a halted key's row is not UTF-8".into()))?;
        if let Some(public) = key.strip_prefix(HALTED_PREFIX) {
            set.add_halted([public]);
        }
    }
    for (key, _) in identity_ks
        .prefix_iter_raw(SUSPENDED_PREFIX.as_bytes().to_vec())
        .await?
    {
        set.add_suspended([suspended_key_of(&key, SUSPENDED_PREFIX)?]);
    }
    for (key, _) in identity_ks
        .prefix_iter_raw(UNCLEARED_PREFIX.as_bytes().to_vec())
        .await?
    {
        set.add_uncleared(suspended_key_of(&key, UNCLEARED_PREFIX)?);
    }
    Ok(set)
}

/// The public key a suspended or uncleared row (one under `prefix`) names.
fn suspended_key_of<'a>(row: &'a [u8], prefix: &str) -> Result<&'a str, AppError> {
    std::str::from_utf8(row)
        .ok()
        .and_then(|row| row.strip_prefix(prefix))
        .filter(|key| is_multikey(key))
        .ok_or_else(|| {
            AppError::Config(
                "a suspended key's row names no key, so which key is suspended is unknown".into(),
            )
        })
}

/// Remember every key in `set` (revoked and halted alike) as refused by a
/// halt: one row each, written if absent and never deleted — a cleared halt
/// leaves them, so those keys stay refused for good. No automatic purge
/// destroys a key these rows name; the operator's clear of the halt does.
pub async fn remember_halted(
    identity_ks: &KeyspaceHandle,
    set: &RevokedSet,
) -> Result<(), AppError> {
    for key in set.keys().iter().chain(set.halted()) {
        let row = format!("{HALTED_PREFIX}{key}");
        if identity_ks
            .get_raw(row.as_bytes().to_vec())
            .await?
            .is_none()
        {
            identity_ks
                .insert_raw(row.into_bytes(), b"halted".to_vec())
                .await?;
        }
    }
    Ok(())
}

/// Remember every revoked key in `set` as revoked and every suspended one as
/// suspended: one row each, written if absent and never deleted here, so
/// concurrent writers and restores only add. A key that was revoked on the
/// operator's word alone is revoked for good from here on. A key suspended for
/// the first time raises a security alert.
pub async fn remember(identity_ks: &KeyspaceHandle, set: &RevokedSet) -> Result<(), AppError> {
    // Migrate any earlier single row first, so nothing it held is lost.
    remembered(identity_ks).await?;
    write_rows(identity_ks, set).await?;
    for key in &set.suspended {
        let row = format!("{SUSPENDED_PREFIX}{key}");
        if identity_ks
            .get_raw(row.as_bytes().to_vec())
            .await?
            .is_some()
        {
            continue;
        }
        identity_ks
            .insert_raw(row.into_bytes(), b"suspended".to_vec())
            .await?;
        if set.is_suspended_only(key) {
            error!(
                security_alert = true,
                key = %key,
                "KEY SUSPENDED: a DID document this service cannot verify (a did:web document \
                 has no history and no signature) marks this key revoked. Every use of it is \
                 refused, and it is kept, until an operator decides. If the report is false, \
                 correct the document and run `identity-lift-suspension` with the service \
                 stopped; if it is true, import a new key set"
            );
        }
    }
    Ok(())
}

/// Bring the uncleared rows ([`UNCLEARED_PREFIX`]) in line with `known`: one
/// for each key of `held` (every key the service holds) that is not cleared,
/// with a security alert when it is new, and none for a key the latest entry
/// clears.
pub(crate) async fn settle_uncleared(
    identity_ks: &KeyspaceHandle,
    known: &RevokedSet,
    held: &RevokedSet,
) -> Result<(), AppError> {
    for key in known.uncleared.iter().filter(|k| !known.is_uncleared(k)) {
        identity_ks
            .remove(format!("{UNCLEARED_PREFIX}{key}").into_bytes())
            .await?;
        warn!(
            security_alert = true,
            key = %key,
            "the DID log's latest entry publishes this suspended key again: its suspension ends"
        );
    }
    for key in held.keys().iter().filter(|k| known.is_uncleared_only(k)) {
        if known.uncleared.contains(key) {
            continue;
        }
        identity_ks
            .insert_raw(
                format!("{UNCLEARED_PREFIX}{key}").into_bytes(),
                b"uncleared".to_vec(),
            )
            .await?;
        error!(
            security_alert = true,
            key = %key,
            "KEY SUSPENDED: the DID's own history revokes a key that cannot be read, and its \
             latest entry does not publish this one, so it may be the one revoked. It is refused \
             and kept. {RECOVERY}"
        );
    }
    Ok(())
}

/// The id of the key in a revoked row's `value` that rests on the operator's
/// word alone.
fn confirmed_kid(value: &[u8]) -> Option<&str> {
    std::str::from_utf8(value).ok()?.strip_prefix(CONFIRMED)
}

/// Whether a backup's row says that a key is revoked on the operator's word
/// alone. It is never written over a row the store has.
pub(crate) fn is_confirmed_row(key: &[u8], value: &[u8]) -> bool {
    key.starts_with(REVOKED_PREFIX.as_bytes()) && confirmed_kid(value).is_some()
}

/// Remember `public`, the key `kid`, as revoked on the operator's word. A key
/// that is remembered as revoked already stays as it is.
pub(super) async fn remember_confirmed(
    identity_ks: &KeyspaceHandle,
    kid: &str,
    public: &str,
) -> Result<(), AppError> {
    remembered(identity_ks).await?;
    let row = format!("{REVOKED_PREFIX}{}", canonical(public)).into_bytes();
    if identity_ks.get_raw(row.clone()).await?.is_none() {
        let value = format!("{CONFIRMED}{kid}").into_bytes();
        identity_ks.insert_raw(row, value).await?;
    }
    Ok(())
}

/// The VTA revokes the keys `kids`: one that rested on the operator's word is
/// revoked for good, also when no public key is known for its id any more.
pub(super) async fn revoke_confirmed(
    identity_ks: &KeyspaceHandle,
    kids: &[String],
) -> Result<(), AppError> {
    let mut confirmed = confirmed(identity_ks).await?;
    confirmed.retain(|(_, kid)| kids.contains(kid));
    let keys = confirmed.iter().map(|(public, _)| public);
    write_rows(identity_ks, &RevokedSet::from_keys(keys)).await
}

/// The keys revoked on the operator's word alone: each public key, and its id.
pub(super) async fn confirmed(
    identity_ks: &KeyspaceHandle,
) -> Result<Vec<(String, String)>, AppError> {
    let rows = identity_ks
        .prefix_iter_raw(REVOKED_PREFIX.as_bytes().to_vec())
        .await?;
    let key = |(row, value): (Vec<u8>, Vec<u8>)| {
        let public = std::str::from_utf8(&row).ok()?;
        let public = public.strip_prefix(REVOKED_PREFIX)?;
        Some((public.to_string(), confirmed_kid(&value)?.to_string()))
    };
    Ok(rows.into_iter().filter_map(key).collect())
}

/// Forget that `key` (any encoding) is revoked, for an operator who takes back
/// their word. Durable. Refused for a key revoked on any other ground, which
/// includes what `document` or the hosted log states now, and for one that is
/// halted or suspended. `document` is `did`'s current one, `None` only when its
/// log is hosted here. Returns the key's id.
pub(super) async fn forget_confirmed(
    store: &Store,
    did: &str,
    document: Option<&serde_json::Value>,
    key: &str,
) -> Result<String, AppError> {
    let identity_ks = store.keyspace(KS_IDENTITY)?;
    let refuse = |why: &str| {
        Err(AppError::Config(format!(
            "{key}: {why}. Nothing is changed"
        )))
    };
    let canonical_key = canonical(key);
    let confirmed = confirmed(&identity_ks).await?;
    let Some((_, kid)) = confirmed.into_iter().find(|(k, _)| *k == canonical_key) else {
        return refuse(
            "this key is not refused on an operator's word alone (run the command without --undo \
             to list those that are)",
        );
    };
    let log = hosted_log(store, did).await?;
    if document.is_none() && log.is_none() {
        return refuse("the DID document cannot be read, so it may revoke this key");
    }
    let known = remembered(&identity_ks).await?;
    let stated = RevokedSet::stated(Some(did), document, log.as_deref())?;
    if stated.contains(&canonical_key)
        || known.halted.contains(&canonical_key)
        || known.suspended.contains(&canonical_key)
        || known.is_uncleared(&canonical_key)
    {
        return refuse(
            "the service refuses this key on other grounds too (its DID revokes it, or it was \
             halted or suspended)",
        );
    }
    identity_ks
        .remove(format!("{REVOKED_PREFIX}{canonical_key}").into_bytes())
        .await?;
    warn!(
        did = did,
        security_alert = true,
        key = %canonical_key,
        "an operator took back that this key is withdrawn: the service takes it again when the \
         VTA releases it"
    );
    store.persist().await?;
    Ok(kid)
}

/// Lift the suspension of `key` (any encoding), on an operator's word. The
/// caller makes the removal durable.
///
/// `document` is `did`'s current DID document when it is not hosted here
/// ([`current_document`]). Refused when the key is not suspended; when it is
/// revoked on verified evidence or refused by a halt, which lifting would not
/// change; when that document still marks it revoked, as the service would
/// suspend it again on reading it; and when any of that cannot be read.
pub async fn lift_suspension(
    store: &Store,
    did: &str,
    document: Option<&serde_json::Value>,
    key: &str,
) -> Result<(), AppError> {
    let refuse = |why: &str| {
        Err(AppError::Config(format!(
            "{key}: {why}. Nothing was lifted"
        )))
    };
    let identity_ks = store.keyspace(KS_IDENTITY)?;
    let remembered = remembered(&identity_ks).await?;
    let canonical_key = canonical(key);
    if remembered.is_uncleared_only(&canonical_key) {
        return refuse(&format!(
            "the DID's own history revokes a key that cannot be read, and this may be it; an \
             operator cannot lift that. {RECOVERY}"
        ));
    }
    if !remembered.suspended.contains(&canonical_key) {
        return refuse("this key is not suspended (run the command without --key to list them)");
    }
    let log = hosted_log(store, did).await?;
    let stated = RevokedSet::stated(Some(did), document, log.as_deref())?;
    let mut known = stated.clone();
    known.union(&remembered);
    if known.keys.contains(&canonical_key) {
        return refuse("this key is revoked on verified evidence; a revoked key is never used");
    }
    if known.halted.contains(&canonical_key) {
        return refuse(
            "this key was refused for good when the service halted (its VTA context refused its \
             keys)",
        );
    }
    if stated.contains(&canonical_key) {
        return refuse(
            "the current DID document still marks this key revoked, so the service would \
             suspend it again. Correct the document first",
        );
    }
    identity_ks
        .remove(format!("{SUSPENDED_PREFIX}{canonical_key}").into_bytes())
        .await?;
    warn!(
        did = did,
        security_alert = true,
        key = %canonical_key,
        "an operator lifted this key's suspension: it is used again from the next start"
    );
    Ok(())
}

/// The remembered rows as stored, for a backup to carry: the revoked rows,
/// the rows of keys a halt refused and those of suspended and uncleared keys,
/// so a restore refuses them all.
pub async fn rows(identity_ks: &KeyspaceHandle) -> Result<Vec<RawKvPair>, AppError> {
    remembered(identity_ks).await?;
    let mut rows = identity_ks
        .prefix_iter_raw(REVOKED_PREFIX.as_bytes().to_vec())
        .await?;
    rows.extend(
        identity_ks
            .prefix_iter_raw(HALTED_PREFIX.as_bytes().to_vec())
            .await?,
    );
    rows.extend(
        identity_ks
            .prefix_iter_raw(SUSPENDED_PREFIX.as_bytes().to_vec())
            .await?,
    );
    rows.extend(
        identity_ks
            .prefix_iter_raw(UNCLEARED_PREFIX.as_bytes().to_vec())
            .await?,
    );
    Ok(rows)
}

/// Check the rows a restore would write before anything is written: a
/// suspended row that names no key would leave the store unreadable.
pub fn check_rows(pairs: &[RawKvPair]) -> Result<(), AppError> {
    for (key, _) in pairs {
        for prefix in [SUSPENDED_PREFIX, UNCLEARED_PREFIX] {
            if key.starts_with(prefix.as_bytes()) {
                suspended_key_of(key, prefix)?;
            }
        }
    }
    Ok(())
}

/// Restore the remembered rows a backup carries: rows under
/// [`REVOKED_PREFIX`] are written as revoked, rows under [`HALTED_PREFIX`]
/// as halted, rows under [`SUSPENDED_PREFIX`] as suspended and rows under
/// [`UNCLEARED_PREFIX`] as uncleared (never as revoked, so nothing destroys
/// them), anything else is ignored, and no row
/// is ever deleted, so a restore unions with what this store already
/// remembers. A row that names no key refuses them all ([`check_rows`]).
/// Returns how many.
pub async fn restore_rows(
    identity_ks: &KeyspaceHandle,
    pairs: &[RawKvPair],
) -> Result<usize, AppError> {
    check_rows(pairs)?;
    let mut revoked = RevokedSet::default();
    let mut halted = RevokedSet::default();
    let mut confirmed = 0;
    for (row, value) in pairs {
        let Ok(key) = std::str::from_utf8(row) else {
            continue;
        };
        if is_confirmed_row(row, value) {
            // What the store knows of the key already stands.
            if identity_ks.get_raw(row.clone()).await?.is_none() {
                identity_ks.insert_raw(row.clone(), value.clone()).await?;
            }
            confirmed += 1;
        } else if let Some(public) = key.strip_prefix(REVOKED_PREFIX) {
            revoked.add([public]);
        } else if let Some(public) = key.strip_prefix(HALTED_PREFIX) {
            halted.add([public]);
        } else if key.starts_with(SUSPENDED_PREFIX) {
            revoked.add_suspended([suspended_key_of(key.as_bytes(), SUSPENDED_PREFIX)?]);
        } else if key.starts_with(UNCLEARED_PREFIX) {
            revoked.add_uncleared(suspended_key_of(key.as_bytes(), UNCLEARED_PREFIX)?);
        }
    }
    remember(identity_ks, &revoked).await?;
    for key in &revoked.uncleared {
        identity_ks
            .insert_raw(
                format!("{UNCLEARED_PREFIX}{key}").into_bytes(),
                b"uncleared".to_vec(),
            )
            .await?;
    }
    remember_halted(identity_ks, &halted).await?;
    Ok(revoked.len() + halted.len() + confirmed)
}

async fn write_rows(identity_ks: &KeyspaceHandle, set: &RevokedSet) -> Result<(), AppError> {
    for key in set.keys() {
        let row = format!("{REVOKED_PREFIX}{key}");
        let held = identity_ks.get_raw(row.as_bytes().to_vec()).await?;
        let evidence = !set.confirmed.contains(key);
        if held.is_none_or(|value| evidence && confirmed_kid(&value).is_some()) {
            identity_ks
                .insert_raw(row.into_bytes(), REVOKED.to_vec())
                .await?;
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// What a document states
// ---------------------------------------------------------------------------

/// The key of every verification method `document` marks `revoked` (a
/// `revoked` property present and not null), whether listed under
/// `verificationMethod` or embedded in a relationship, whichever form it is
/// published in; and the methods whose key cannot be read, each with why.
fn revoked_in(document: &serde_json::Value) -> (Vec<String>, Vec<String>) {
    let mut keys: Vec<String> = Vec::new();
    let mut unreadable: Vec<String> = Vec::new();
    for method in methods_of(document).filter(|method| is_revoked(method)) {
        let (read, why) = super::published_key::published_keys(method);
        keys.extend(read);
        if !why.is_empty() {
            // The id is the document's: bounded, and escaped by `{:?}`.
            let id: String = method
                .get("id")
                .and_then(|v| v.as_str())
                .unwrap_or("(no id)")
                .chars()
                .take(200)
                .collect();
            unreadable.push(format!("{id:?}: {}", why.join("; ")));
        }
    }
    (keys, unreadable)
}

fn is_revoked(method: &serde_json::Map<String, serde_json::Value>) -> bool {
    method.get("revoked").is_some_and(|r| !r.is_null())
}

/// Every verification method of `document`, listed under `verificationMethod`
/// or embedded in a relationship.
fn methods_of(
    document: &serde_json::Value,
) -> impl Iterator<Item = &serde_json::Map<String, serde_json::Value>> {
    [
        "verificationMethod",
        "authentication",
        "assertionMethod",
        "keyAgreement",
        "capabilityInvocation",
        "capabilityDelegation",
    ]
    .into_iter()
    .filter_map(|list| document.get(list))
    .flat_map(|entries| match entries {
        serde_json::Value::Array(entries) => entries.as_slice(),
        // One method, not in a list.
        entry => std::slice::from_ref(entry),
    })
    .filter_map(|entry| entry.as_object())
}

/// The public keys `document` publishes on methods that are not revoked, in
/// any form that can be read, canonical.
pub(crate) fn published_in(document: &serde_json::Value) -> Vec<String> {
    methods_of(document)
        .filter(|method| !is_revoked(method))
        .flat_map(|method| super::published_key::published_keys(method).0)
        .collect()
}

/// The first few of `methods`, for a message, and how many more there are.
fn listed(methods: &[String]) -> String {
    const SHOWN: usize = 3;
    let mut out = methods[..methods.len().min(SHOWN)].join(", ");
    if methods.len() > SHOWN {
        out.push_str(&format!(" and {} more", methods.len() - SHOWN));
    }
    out
}

/// How an operator ends the suspension of an uncleared key.
pub(crate) const RECOVERY: &str = "To recover, append an entry to the DID log that publishes the \
     key on a method that is not revoked, in a form this service reads (`publicKeyMultibase`): \
     have the DID's VTA write it, and, where this service hosts the log, run \
     `identity-import-log` with the service stopped. The \
     unreadable method can stay in the older entries. Or import the keys the latest entry \
     publishes (`import-secrets`)";

/// Whether an alert saying `said` is new: the history or document behind it is
/// read several times by one reload, and again by the next.
fn first_said(said: String) -> bool {
    static SAID: std::sync::Mutex<std::collections::BTreeSet<String>> =
        std::sync::Mutex::new(std::collections::BTreeSet::new());
    let mut held = SAID.lock().unwrap_or_else(|e| e.into_inner());
    // Whoever serves a document could keep changing it.
    if held.len() >= 64 {
        held.clear();
    }
    held.insert(said)
}

/// Report the methods an unverified document of `did` marks revoked whose key
/// cannot be read. Not repeated while the document says the same.
fn alert_unreadable(did: Option<&str>, unreadable: &[String]) {
    if unreadable.is_empty() {
        return;
    }
    let did = did.unwrap_or("(unknown DID)");
    let methods = listed(unreadable);
    if !first_said(format!("{did} {methods}")) {
        return;
    }
    error!(
        security_alert = true,
        did = did,
        "UNREADABLE REVOCATION: a DID document this service cannot verify marks a verification \
         method revoked whose public key cannot be read, so no key is refused for it: {methods}. \
         Check the served document; if one of this service's keys is meant, import a new key set"
    );
}

/// The keys every entry of a did:webvh log revokes ([`RevokedSet::in_log`]).
/// An error when the log does not validate. A revoked method whose key cannot
/// be read is not in the list: check keys against the [`RevokedSet`].
pub fn revoked_keys_in_log(log: &str) -> Result<Vec<String>, AppError> {
    Ok(RevokedSet::in_log(log)?.keys)
}

/// Every string a did:webvh update key or hashed next key may hold for
/// `multikey`: a post-quantum signature key has a base64url (`u`) and a
/// base58btc (`z`) encoding, and either names it. Mirrors didwebvh-rs's
/// crate-private `did_key::key_string_forms`. A string that does not decode
/// is returned alone.
pub fn multikey_forms(multikey: &str) -> Vec<String> {
    match affinidi_encoding::decode_multikey_with_codec(multikey) {
        Ok((codec, bytes))
            if affinidi_encoding::did_key::uses_vm_fragment(
                affinidi_encoding::Codec::from_u64(codec),
            ) =>
        {
            vec![
                affinidi_encoding::encode_multikey_canonical(codec, &bytes),
                affinidi_encoding::encode_multikey(codec, &bytes),
            ]
        }
        _ => vec![multikey.to_string()],
    }
}

/// Whether two multikeys name the same key, whatever their encoding.
pub fn same_multikey(a: &str, b: &str) -> bool {
    a == b || canonical(a) == canonical(b)
}

// ---------------------------------------------------------------------------
// Purge
// ---------------------------------------------------------------------------

/// What [`purge`] did.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct PurgeReport {
    /// Revoked keys deleted: retired, held-over and operating keys, and the
    /// current keys in `current_revoked`.
    pub stripped: usize,
    /// The top-level keys (`signing_key`, `key_agreement_key`) found revoked
    /// and deleted (`"signing"`, `"key agreement"`). When the identity's
    /// current generation uses one, the service suspends signing until a new
    /// identity is imported ([`super::identity::ServiceIdentity::suspend_for_revocation`]).
    pub current_revoked: Vec<&'static str>,
    /// Keys that cannot be decoded and give no public key to check: kept, as
    /// unknown, and logged.
    pub unverifiable: usize,
}

impl PurgeReport {
    /// Whether `secrets` changed and must be written back.
    pub fn changed(&self) -> bool {
        self.stripped > 0
    }
}

/// Delete every revoked key from `secrets`, wherever it lives: the current
/// signing and key-agreement keys, the retired set (each entry's
/// key-agreement, signing and operating keys; an entry left with nothing to
/// decrypt with is removed; held-over keys are retired entries) and the
/// operating keys, those this build cannot read included.
///
/// A key that cannot be decoded is deleted when the public key stored beside
/// it is revoked, and otherwise kept and counted as unverifiable.
pub fn purge(secrets: &mut ServerSecrets, set: &RevokedSet) -> PurgeReport {
    use zeroize::Zeroize;
    // A key a halt refused, or one suspended, is never destroyed.
    let set = &set.destroyable();
    let mut report = PurgeReport::default();
    if set.is_empty() {
        return report;
    }
    for (what, key) in [
        ("signing", &mut secrets.signing_key),
        ("key agreement", &mut secrets.key_agreement_key),
    ] {
        if set.contains_private(key) {
            key.zeroize();
            key.clear();
            report.stripped += 1;
            report.current_revoked.push(what);
        } else if !key.is_empty() && Secret::from_multibase(key, None).is_err() {
            report.unverifiable += 1;
        }
    }
    for entry in &mut secrets.retired {
        for key in [&mut entry.key_agreement_key, &mut entry.signing_key] {
            if set.contains_private(key) {
                key.zeroize();
                key.clear();
                report.stripped += 1;
            } else if !key.is_empty() && Secret::from_multibase(key, None).is_err() {
                report.unverifiable += 1;
            }
        }
        purge_operating(&mut entry.operating_keys, set, &mut report);
    }
    secrets
        .retired
        .retain(|r| !r.key_agreement_key.is_empty() || !r.operating_keys.is_empty());
    purge_operating(&mut secrets.operating_keys, set, &mut report);
    report
}

/// The public key of every readable key `secrets` holds — the current pair,
/// every retired entry's keys and every operating key — as a set: what a
/// withdrawal ([`crate::server::key_pull`]) remembers as revoked and
/// [`purge`]s, so none of them is ever used or stored again. A key that
/// cannot be decoded names no public key and is left out; nothing loads it.
pub fn held_keys(secrets: &ServerSecrets) -> RevokedSet {
    let public_of = |private: &str| {
        Secret::from_multibase(private, None).and_then(|s| s.get_public_keymultibase())
    };
    let mut set = RevokedSet::default();
    let privates = [
        secrets.signing_key.as_str(),
        secrets.key_agreement_key.as_str(),
    ]
    .into_iter()
    .chain(
        secrets
            .retired
            .iter()
            .flat_map(|r| [r.signing_key.as_str(), r.key_agreement_key.as_str()]),
    );
    for private in privates.filter(|p| !p.is_empty()) {
        if let Ok(public) = public_of(private) {
            set.add([public]);
        }
    }
    for key in secrets
        .operating_keys
        .iter()
        .chain(secrets.retired.iter().flat_map(|r| r.operating_keys.iter()))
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

/// [`purge`] over a set of operating keys, the unreadable ones included.
fn purge_operating(keys: &mut OperatingKeys, set: &RevokedSet, report: &mut PurgeReport) {
    let before = keys.len();
    keys.retain(|k| match k.to_secret() {
        Ok(secret) => !set.contains_secret(&secret),
        Err(_) => {
            report.unverifiable += 1;
            true
        }
    });
    report.stripped += before - keys.len();
    let (deleted, unverifiable) = keys.purge_unreadable(|public| set.contains(public));
    report.stripped += deleted;
    report.unverifiable += unverifiable;
}

/// Log what [`purge`] found as security alerts: each revoked current key,
/// deleted, and any key that could not be checked.
pub fn alert(report: &PurgeReport) {
    for what in &report.current_revoked {
        warn!(
            security_alert = true,
            key = what,
            "the DID log revokes the secret store's {what} key: it is deleted. If it is the \
             identity's current key, signing is suspended: import a new identity \
             (`import-secrets` with a bundle for keys the DID log lists), then restart"
        );
    }
    if report.unverifiable > 0 {
        warn!(
            security_alert = true,
            unverifiable = report.unverifiable,
            "the secret store holds key(s) that cannot be decoded and name no public key, so \
             whether they are revoked cannot be checked; they are never loaded"
        );
    }
}

// ---------------------------------------------------------------------------
// Doors that use a held key
// ---------------------------------------------------------------------------

/// Refuse when the public multikey `public` is revoked, halted or suspended.
pub fn refuse_if_revoked(what: &str, public: &str, set: &RevokedSet) -> Result<(), AppError> {
    if set.is_halted_only(public) {
        warn!(
            security_alert = true,
            key = what,
            "refused a key a halt refused"
        );
        return Err(AppError::Config(format!(
            "the {what} was refused for good when this service halted (its VTA context refused \
             its keys); a refused key is never used"
        )));
    }
    if set.is_uncleared_only(public) {
        warn!(security_alert = true, key = what, "refused a suspended key");
        return Err(AppError::Config(format!(
            "the {what} is suspended: the DID's own history revokes a key that cannot be read, \
             and its latest entry does not publish this one. {RECOVERY}"
        )));
    }
    if set.is_suspended_only(public) {
        warn!(security_alert = true, key = what, "refused a suspended key");
        return Err(AppError::Config(format!(
            "the {what} is suspended: a DID document this service cannot verify marks it \
             revoked. If that is false, correct the document and run `identity-lift-suspension`"
        )));
    }
    if set.contains(public) {
        warn!(security_alert = true, key = what, "refused a revoked key");
        return Err(AppError::Config(format!(
            "the {what} is revoked in this service's DID log; a revoked key is never used"
        )));
    }
    Ok(())
}

/// Refuse when `secret` is a revoked key.
pub fn refuse_secret_if_revoked(
    what: &str,
    secret: &Secret,
    set: &RevokedSet,
) -> Result<(), AppError> {
    match secret.get_public_keymultibase() {
        Ok(public) => refuse_if_revoked(what, &public, set),
        Err(e) => Err(AppError::Config(format!("the {what} cannot be read: {e}"))),
    }
}

/// [`refuse_secret_if_revoked`] for a key coming in, to be published by an
/// entry of the DID log not written yet (a rotation's new key, an import ahead
/// of `identity-import-log`): one that is only uncleared passes. No entry could
/// clear it before it is held, and until one does it is held suspended.
pub fn refuse_incoming_if_revoked(
    what: &str,
    secret: &Secret,
    set: &RevokedSet,
) -> Result<(), AppError> {
    match secret.get_public_keymultibase() {
        Ok(public) if set.is_uncleared_only(&public) => Ok(()),
        _ => refuse_secret_if_revoked(what, secret, set),
    }
}

/// Refuse when the private multikey `private` is the half of a revoked key.
pub fn refuse_private_if_revoked(
    what: &str,
    private: &str,
    set: &RevokedSet,
) -> Result<(), AppError> {
    let secret = Secret::from_multibase(private, None)
        .map_err(|e| AppError::Config(format!("the {what} cannot be read: {e}")))?;
    refuse_secret_if_revoked(what, &secret, set)
}

#[cfg(test)]
#[path = "revocation_tests.rs"]
mod tests;
