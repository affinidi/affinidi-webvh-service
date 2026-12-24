//! The one owner of key revocation.
//!
//! A key the service's DID log marks `revoked` (CID 1.0; the VTA marks a key
//! revoked for compromise) is refused at every use, decryption included, and
//! never given a grace period. Checking that at each door separately is how
//! doors get missed, so every door goes through this module:
//!
//! - [`RevokedSet::load`] / [`RevokedSet::load_for`]: what is known revoked —
//!   every revocation remembered in the identity store, what the current
//!   document states, and what any entry of the hosted log states. An
//!   unreadable remembered set is an error, never an empty set.
//! - [`remember`]: one row per revoked key (`identity:revoked:<multikey>`),
//!   so the set only grows whoever writes it, and a restore — which writes
//!   rows and deletes none — unions rather than overwrites.
//! - [`purge`] / [`purge_store`]: removes every revoked key from every place
//!   a secret lives in the secret store (the retired set, held-over keys
//!   included, and the operating keys). A revoked *current* key (the
//!   top-level signing or key-agreement key) is never silently kept or
//!   silently dropped: it is reported, logged as a security alert, and every
//!   door that would use it refuses ([`refuse_if_revoked`]).
//! - [`refuse_if_revoked`] / [`refuse_private_if_revoked`]: for the doors
//!   that use a held key (sign, export, mint).
//!
//! `door_census` (in the tests) lists every function that reads the secret
//! store's keys and fails on one that does not come through here.
//!
//! Only `publicKeyMultibase` is read from a revoked method: the service holds
//! only multikeys, so a method giving only `publicKeyJwk` names no key it
//! holds.

use affinidi_tdk::secrets_resolver::secrets::Secret;
use didwebvh_rs::log_entry::LogEntryMethods;
use tracing::warn;

use super::error::AppError;
use super::secret_store::{SecretStore, ServerSecrets};
use super::store::{KS_DIDS, KS_IDENTITY, KeyspaceHandle, RawKvPair, Store};

/// Prefix of the remembered rows: `identity:revoked:<canonical multikey>`.
pub const REVOKED_PREFIX: &str = "identity:revoked:";

/// The single row an earlier build kept the whole set in, migrated to
/// per-key rows on first read ([`remembered`]).
const LEGACY_KEY: &str = "identity:revoked";

/// Every public key known revoked, canonical encoding, no duplicates.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RevokedSet {
    keys: Vec<String>,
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

    /// What `document` and `hosted_log` state, without the remembered set:
    /// for a caller with no store, or as the first step before reading it.
    pub fn stated(document: Option<&serde_json::Value>, hosted_log: Option<&str>) -> Self {
        let mut set = Self::default();
        if let Some(document) = document {
            set.add(revoked_keys(document));
        }
        if let Some(log) = hosted_log
            && let Some(in_log) = revoked_keys_in_log(log)
        {
            set.add(in_log);
        }
        set
    }

    /// Everything known revoked: the remembered set (an error if it cannot
    /// be read), and what `document` and every entry of `hosted_log` state.
    pub async fn load(
        store: &Store,
        document: Option<&serde_json::Value>,
        hosted_log: Option<&str>,
    ) -> Result<Self, AppError> {
        let mut set = remembered(&store.keyspace(KS_IDENTITY)?).await?;
        set.union(&Self::stated(document, hosted_log));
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
        Self::load(store, document, log.as_deref()).await
    }

    /// Add `keys` (any encoding).
    pub fn add<I, S>(&mut self, keys: I)
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        for key in keys {
            let canonical = canonical(key.as_ref());
            if !self.keys.contains(&canonical) {
                self.keys.push(canonical);
            }
        }
    }

    /// Add everything in `other`.
    pub fn union(&mut self, other: &RevokedSet) {
        self.add(other.keys.iter());
    }

    pub fn is_empty(&self) -> bool {
        self.keys.is_empty()
    }

    pub fn len(&self) -> usize {
        self.keys.len()
    }

    /// The keys, canonical encoding.
    pub fn keys(&self) -> &[String] {
        &self.keys
    }

    /// Whether the public multikey `public` (any encoding) is revoked.
    pub fn contains(&self, public: &str) -> bool {
        self.keys.contains(&canonical(public))
    }

    /// Whether `secret`'s public key is revoked.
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
/// (base64url for a post-quantum key, base58btc otherwise). A string that
/// does not decode is its own canonical form.
pub fn canonical(multikey: &str) -> String {
    match affinidi_encoding::decode_multikey_with_codec(multikey) {
        Ok((codec, bytes)) => affinidi_encoding::encode_multikey_canonical(codec, &bytes),
        Err(_) => multikey.to_string(),
    }
}

/// The log this store hosts for `did`: `None` when it hosts none, an error
/// when one is present but cannot be read.
async fn hosted_log(store: &Store, did: &str) -> Result<Option<String>, AppError> {
    let Some(mnemonic) = super::identity::mnemonic_from_did(did) else {
        return Ok(None);
    };
    match store
        .keyspace(KS_DIDS)?
        .get_raw(crate::did_ops::content_log_key(&mnemonic))
        .await?
    {
        None => Ok(None),
        Some(bytes) => String::from_utf8(bytes)
            .map(Some)
            .map_err(|_| AppError::Config("the hosted DID log is not UTF-8".into())),
    }
}

// ---------------------------------------------------------------------------
// Remembered
// ---------------------------------------------------------------------------

/// Every revocation this service has seen, from the identity store. An
/// earlier build's single row is migrated to per-key rows first, then
/// deleted. An unreadable store is an error.
pub async fn remembered(identity_ks: &KeyspaceHandle) -> Result<RevokedSet, AppError> {
    if let Some(legacy) = identity_ks
        .get::<Vec<String>>(LEGACY_KEY.as_bytes().to_vec())
        .await?
    {
        write_rows(identity_ks, &RevokedSet::from_keys(&legacy)).await?;
        identity_ks.remove(LEGACY_KEY.as_bytes().to_vec()).await?;
    }
    let mut set = RevokedSet::default();
    for (key, _) in identity_ks
        .prefix_iter_raw(REVOKED_PREFIX.as_bytes().to_vec())
        .await?
    {
        let key = String::from_utf8(key)
            .map_err(|_| AppError::Config("a remembered revocation is not UTF-8".into()))?;
        if let Some(public) = key.strip_prefix(REVOKED_PREFIX) {
            set.add([public]);
        }
    }
    Ok(set)
}

/// Remember every key in `set` as revoked: one row each, written if absent
/// and never deleted, so concurrent writers and restores only add.
pub async fn remember(identity_ks: &KeyspaceHandle, set: &RevokedSet) -> Result<(), AppError> {
    // Migrate any earlier single row first, so nothing it held is lost.
    remembered(identity_ks).await?;
    write_rows(identity_ks, set).await
}

/// The remembered rows as stored, for a backup to carry.
pub async fn rows(identity_ks: &KeyspaceHandle) -> Result<Vec<RawKvPair>, AppError> {
    remembered(identity_ks).await?;
    identity_ks
        .prefix_iter_raw(REVOKED_PREFIX.as_bytes().to_vec())
        .await
}

/// Restore the remembered rows a backup carries: only rows under
/// [`REVOKED_PREFIX`] are written, and none is ever deleted, so a restore
/// unions with what this store already remembers. Returns how many.
pub async fn restore_rows(
    identity_ks: &KeyspaceHandle,
    pairs: &[RawKvPair],
) -> Result<usize, AppError> {
    let mut set = RevokedSet::default();
    for (key, _) in pairs {
        if let Some(public) = std::str::from_utf8(key)
            .ok()
            .and_then(|k| k.strip_prefix(REVOKED_PREFIX))
        {
            set.add([public]);
        }
    }
    remember(identity_ks, &set).await?;
    Ok(set.len())
}

async fn write_rows(identity_ks: &KeyspaceHandle, set: &RevokedSet) -> Result<(), AppError> {
    for key in set.keys() {
        let row = format!("{REVOKED_PREFIX}{key}");
        if identity_ks
            .get_raw(row.as_bytes().to_vec())
            .await?
            .is_none()
        {
            identity_ks
                .insert_raw(row.into_bytes(), b"revoked".to_vec())
                .await?;
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// What a document states
// ---------------------------------------------------------------------------

/// The `publicKeyMultibase` of every verification method `document` marks
/// `revoked` (a `revoked` property present and not null), whether listed
/// under `verificationMethod` or embedded in a relationship.
pub fn revoked_keys(document: &serde_json::Value) -> Vec<String> {
    const LISTS: [&str; 6] = [
        "verificationMethod",
        "authentication",
        "assertionMethod",
        "keyAgreement",
        "capabilityInvocation",
        "capabilityDelegation",
    ];
    let mut out: Vec<String> = Vec::new();
    for list in LISTS {
        let Some(entries) = document.get(list).and_then(|v| v.as_array()) else {
            continue;
        };
        for method in entries.iter().filter_map(|e| e.as_object()) {
            if method.get("revoked").is_none_or(|r| r.is_null()) {
                continue;
            }
            if let Some(public) = method.get("publicKeyMultibase").and_then(|v| v.as_str())
                && !out.iter().any(|k| k == public)
            {
                out.push(public.to_string());
            }
        }
    }
    out
}

/// [`revoked_keys`] over every entry of a did:webvh log: a key once revoked
/// stays revoked, though a later entry drops its method. `None` when the log
/// does not validate.
pub fn revoked_keys_in_log(log: &str) -> Option<Vec<String>> {
    let state = super::identity_rotate::load_validated_state(log).ok()?;
    let mut out: Vec<String> = Vec::new();
    for entry in state.log_entries() {
        for public in revoked_keys(entry.log_entry.get_state()) {
            if !out.contains(&public) {
                out.push(public);
            }
        }
    }
    Some(out)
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
    /// Revoked keys removed (retired and operating keys).
    pub stripped: usize,
    /// The current keys found revoked (`"signing"`, `"key agreement"`):
    /// kept in place — removing one would leave the store unloadable — and
    /// refused by every door that uses it.
    pub current_revoked: Vec<&'static str>,
}

/// Remove every revoked key from `secrets`: the retired set (each entry's
/// key-agreement and signing keys and operating keys; an entry left with
/// nothing to decrypt with is removed; held-over keys are retired entries)
/// and the operating keys. The current signing and key-agreement keys are
/// reported, never silently changed.
pub fn purge(secrets: &mut ServerSecrets, set: &RevokedSet) -> PurgeReport {
    use zeroize::Zeroize;
    let mut report = PurgeReport::default();
    if set.is_empty() {
        return report;
    }
    for entry in &mut secrets.retired {
        if set.contains_private(&entry.key_agreement_key) {
            entry.key_agreement_key.zeroize();
            report.stripped += 1;
        }
        if set.contains_private(&entry.signing_key) {
            entry.signing_key.zeroize();
            report.stripped += 1;
        }
        let before = entry.operating_keys.len();
        entry
            .operating_keys
            .retain(|k| !k.to_secret().is_ok_and(|s| set.contains_secret(&s)));
        report.stripped += before - entry.operating_keys.len();
    }
    secrets
        .retired
        .retain(|r| !r.key_agreement_key.is_empty() || !r.operating_keys.is_empty());
    let before = secrets.operating_keys.len();
    secrets
        .operating_keys
        .retain(|k| !k.to_secret().is_ok_and(|s| set.contains_secret(&s)));
    report.stripped += before - secrets.operating_keys.len();
    if set.contains_private(&secrets.signing_key) {
        report.current_revoked.push("signing");
    }
    if set.contains_private(&secrets.key_agreement_key) {
        report.current_revoked.push("key agreement");
    }
    report
}

/// [`purge`] the secret store: read, purge, and write back only when a key
/// was removed. A revoked current key is logged as a security alert.
pub async fn purge_store(
    secret_store: &dyn SecretStore,
    set: &RevokedSet,
) -> Result<PurgeReport, AppError> {
    if set.is_empty() {
        return Ok(PurgeReport::default());
    }
    let Some(mut secrets) = secret_store.get().await? else {
        return Ok(PurgeReport::default());
    };
    let report = purge(&mut secrets, set);
    if report.stripped > 0 {
        secret_store.set(&secrets).await?;
        warn!(
            security_alert = true,
            stripped = report.stripped,
            "deleted revoked key(s) from the secret store"
        );
    }
    alert_current(&report);
    Ok(report)
}

/// Log a revoked current key as a security alert.
pub fn alert_current(report: &PurgeReport) {
    for what in &report.current_revoked {
        warn!(
            security_alert = true,
            key = what,
            "the secret store's current {what} key is revoked: it is refused at every use; \
             import a new key (`import-secrets`)"
        );
    }
}

// ---------------------------------------------------------------------------
// Doors that use a held key
// ---------------------------------------------------------------------------

/// Refuse when the public multikey `public` is revoked.
pub fn refuse_if_revoked(what: &str, public: &str, set: &RevokedSet) -> Result<(), AppError> {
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
