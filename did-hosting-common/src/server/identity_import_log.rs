//! `identity-import-log` — store a later version of the service's own DID
//! log that someone else signed, offline.
//!
//! At key assurance level 2 or 3 the service never signs its own log: the
//! VTA holds its `update` key (VTI-KEY-072, `own_did_entry`). A raise to
//! level 2 (`pnm did-mgmt dids upgrade`) therefore comes back from the VTA
//! as a signed log for the service to publish itself (`selfPublish`), and
//! this is how it does: the file is checked to be a valid log that extends
//! the one this store holds for the same DID, newer than any version the
//! service has seen, and naming keys the secret store already holds — then
//! written where `bootstrap-did` put the first one.
//!
//! **Keys first.** A document naming an operational key the secret store
//! does not hold would suspend signing the moment the service read it (a
//! key the document no longer lists is retired, VTI-KEY-081), so the log is
//! refused until `import-secrets` has stored the identity's new keys.
//!
//! **Edges.** On a control plane or a daemon the import also records that
//! the new version is still to be sent: the next start queues it to every
//! registered server and watcher (`did-hosting-control`'s
//! `push_own_log_if_pending`), in the same transaction that clears the
//! record. A standalone server serves its own DID itself.
//!
//! **History.** A store that keeps high-water marks (a server's, a
//! daemon's) holds the new log to the history it has served and records the
//! mark in the same write ([`OwnLogHistory`]), so a later sync or restore
//! carrying the older log is refused like any rollback.
//!
//! Like `identity-scid-alias`, this opens the store directly, so the service
//! must be **stopped**. A local store is locked while the service runs; a
//! remote one (Redis, DynamoDB, Firestore, Cosmos DB) is not, so stop every
//! process using it first. The service reads the new log on its next start,
//! as boot reads its own log.

use didwebvh_rs::log_entry::LogEntryMethods;

use crate::did_ops::{DidRecord, content_log_key, content_witness_key, did_key};
use crate::server::auth::session::now_epoch;
use crate::server::identity::{
    kids_from_document_checked, load_generations_strict, mnemonic_from_did, separates_keys_by_role,
    signing_secret_matches, version_number,
};
use crate::server::secret_store::{BoxFuture, SecretStore, ServerSecrets};
use crate::server::store::{KS_DIDS, KS_IDENTITY, KeyspaceHandle, Store, WriteBatch};

/// The key, in the identity keyspace, recording that the service's own log
/// changed offline and is still to be queued to the servers: its value is
/// the slot (mnemonic). Written by [`import_own_log`]; consumed by the
/// control plane at start.
pub const OWN_LOG_SYNC_PENDING_KEY: &str = "own_log_sync_pending";

/// Record, in `batch`, that the service's own log in `mnemonic`'s slot is
/// still to be queued to the servers ([`OWN_LOG_SYNC_PENDING_KEY`]).
pub fn stage_own_log_sync(batch: &mut WriteBatch, identity_ks: &KeyspaceHandle, mnemonic: &str) {
    batch.insert_raw(
        identity_ks,
        OWN_LOG_SYNC_PENDING_KEY,
        mnemonic.as_bytes().to_vec(),
    );
}

/// The history a store has served for each DID it holds — a server's (or a
/// daemon's) high-water marks — applied to the service's own log as to any
/// replacement of a hosted log. Implemented by `did-hosting-server`, which
/// owns the marks; a control plane keeps none.
pub trait OwnLogHistory: Send + Sync {
    /// Whether `log` (verified) extends every history served for `did_id`
    /// in `mnemonic`'s slot. Returns the identity the mark is kept under.
    fn verify<'a>(
        &'a self,
        dids_ks: &'a KeyspaceHandle,
        mnemonic: &'a str,
        did_id: &'a str,
        log: &'a str,
    ) -> BoxFuture<'a, Result<String, String>>;

    /// Record the marks for `log` in `batch`, beside the log itself.
    fn stage(
        &self,
        batch: &mut WriteBatch,
        dids_ks: &KeyspaceHandle,
        identity: &str,
        mnemonic: &str,
        did_id: &str,
        log: &str,
    ) -> Result<(), String>;
}

/// Where an import goes beyond the log itself.
#[derive(Clone, Copy, Default)]
pub struct ImportTargets<'a> {
    /// The store's high-water marks, when it keeps them.
    pub history: Option<&'a dyn OwnLogHistory>,
    /// Record that the new version is still to be queued to the servers (a
    /// control plane or a daemon).
    pub queue_sync: bool,
}

/// The keys a did:webvh log's last entry authorises for the next one — the
/// `updateKeys` it declares, or the ones it inherits when it commits no
/// `nextKeyHashes` — and the hashes of the keys pre-rotation commits to
/// (`nextKeyHashes`). A service holding either at key assurance level 2 or 3
/// holds an `update` key (VTI-KEY-114).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct UpdateKeyMaterial {
    /// The public keys any entry of the log marks `revoked`
    /// ([`crate::server::revocation::revoked_keys_in_log`]): keys an import
    /// never holds over.
    pub revoked_keys: Vec<String>,
    pub update_keys: Vec<String>,
    pub next_key_hashes: Vec<String>,
}

impl UpdateKeyMaterial {
    /// The update-key material of `log`'s last entry, from its validated
    /// parameters. `Err` for a log that does not validate: its update keys
    /// are unknown, never "none".
    pub fn of_log(log: &str) -> Result<Self, String> {
        let state = crate::server::identity_rotate::load_validated_state(log)
            .map_err(|e| format!("the DID log does not validate: {e}"))?;
        let last = state
            .log_entries()
            .last()
            .ok_or_else(|| "the DID log is empty".to_string())?;
        let params = &last.validated_parameters;
        let next_key_hashes: Vec<String> = params
            .next_key_hashes
            .as_deref()
            .map(|h| h.iter().map(|k| k.as_str().to_string()).collect())
            .unwrap_or_default();
        // The keys the last entry declares itself, read off the entry as
        // written: the validated parameters do not say whether a value was
        // declared or inherited.
        let declared: Option<Vec<String>> = log
            .lines()
            .rfind(|l| !l.trim().is_empty())
            .and_then(|l| serde_json::from_str::<serde_json::Value>(l).ok())
            .and_then(|entry| entry.get("parameters")?.get("updateKeys").cloned())
            .and_then(|keys| {
                keys.as_array().map(|a| {
                    a.iter()
                        .filter_map(|k| k.as_str().map(str::to_string))
                        .collect()
                })
            });
        // As didwebvh-rs verifies the next entry: without a commitment, the
        // keys in force (`active_update_keys`, which an empty or absent
        // `updateKeys` inherits) sign it; with one, the next entry must reveal
        // a committed key, and only keys this entry declares are listed.
        // This is the raise the VTA emits from a level-1 head without
        // pre-rotation: inherited keys, powerless under its commitment.
        let update_keys = if next_key_hashes.is_empty() {
            params
                .active_update_keys
                .iter()
                .map(|k| k.as_str().to_string())
                .collect()
        } else {
            declared.unwrap_or_default()
        };
        Ok(Self {
            update_keys,
            next_key_hashes,
            revoked_keys: crate::server::revocation::revoked_keys_in_log(log)
                .map_err(|e| e.to_string())?,
        })
    }

    /// Whether `public` is one of the active update keys, in any encoding
    /// didwebvh-rs accepts for it (a post-quantum key's `u` and `z` forms).
    pub fn lists(&self, public: &str) -> bool {
        self.update_keys
            .iter()
            .any(|k| crate::server::revocation::same_multikey(k, public))
    }

    /// Whether a next-key hash commits to `public`, under any encoding
    /// didwebvh-rs hashes for it (a post-quantum key's `u` and `z` forms).
    pub fn commits_to(&self, public: &str) -> bool {
        crate::server::revocation::multikey_forms(public)
            .iter()
            .filter_map(|form| {
                affinidi_tdk::secrets_resolver::secrets::Secret::base58_hash_string(form).ok()
            })
            .any(|hash| self.next_key_hashes.contains(&hash))
    }

    /// Whether the key with public multikey `public` is one of these: an
    /// update key, or committed to by a next-key hash.
    pub fn names(&self, public: &str) -> bool {
        self.lists(public) || self.commits_to(public)
    }
}

/// What [`import_own_log`] stored.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImportedLog {
    pub did: String,
    /// The version the store held before.
    pub previous_version: u64,
    /// The version it holds now.
    pub version: u64,
    /// The key the new document has the service sign with.
    pub signing_kid: String,
    /// The key it has the service decrypt with.
    pub ka_kid: String,
    /// Whether the new document separates keys by role (level 2 or 3).
    pub key_roles: bool,
    /// Whether the new version was recorded to be queued to the servers at
    /// the next start ([`ImportTargets::queue_sync`]).
    pub sync_queued: bool,
    /// How many retired keys were dropped from the secret store because the
    /// new log marks them `revoked`: a revoked key never decrypts, grace
    /// period or not.
    pub revoked_dropped: usize,
}

/// Why [`import_own_log`] refused. Nothing was written.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum ImportLogError {
    /// The service has no DID this store could host.
    #[error("{0}")]
    NoIdentity(String),
    /// This store holds no log (or no record) for the service's DID: there
    /// is nothing to extend (`bootstrap-did` or setup publishes the first one).
    #[error(
        "this store holds no DID log for {0}; there is nothing to extend (setup or \
         `bootstrap-did` publishes the first version)"
    )]
    NotHosted(String),
    /// The log held, the file, or the secret store cannot be read.
    #[error("{0}")]
    Unreadable(String),
    /// The file is not a valid did:webvh log (or its witness proofs fail).
    #[error("the DID log does not verify: {0}")]
    Invalid(String),
    /// The file's document is another DID's.
    #[error("the DID log is for {found}, not this service's DID {expected}")]
    OtherDid { expected: String, found: String },
    /// The file is not newer than what this service already holds or saw.
    #[error(
        "the DID log is at version {version}, not newer than version {held} this service \
         already holds or has seen; nothing to import"
    )]
    NotNewer { version: u64, held: u64 },
    /// The file does not extend the held log: a fork or a rewrite.
    #[error("{0}")]
    Fork(String),
    /// The new document names no key this service may sign with.
    #[error("the new DID document names no key this service may sign with: {0}")]
    NoSigningKey(String),
    /// The new log deactivates the DID.
    #[error(
        "the DID log deactivates {0}; a deactivated DID is not imported as this service's \
         identity"
    )]
    Deactivated(String),
    /// The store's high-water marks refuse the log: a rollback or a fork of
    /// a history this store has served.
    #[error(
        "this store has served a history of the DID that the log does not extend; refusing a \
         rollback or fork: {0}"
    )]
    HistoryRewrite(String),
    /// The new document names a key this service holds in a role whose keys
    /// never leave the VTA (VTI-KEY-114, VTI-VTA-033).
    #[error(
        "the secret store holds {kid}, which the new DID log makes {what}: a service never \
         holds such a key (VTI-KEY-114). Ask the VTA for the identity's operational and \
         messaging keys only, and import those"
    )]
    HoldsVtaKey { kid: String, what: &'static str },
    /// The secret store does not hold a key the new document names.
    #[error(
        "the secret store does not hold {kid}, which the new DID document names as this \
         service's {purpose} key ({reason}). Publishing it first would suspend signing: store \
         the identity's keys first, then import the log"
    )]
    KeyNotHeld {
        kid: String,
        purpose: &'static str,
        reason: String,
    },
    /// Writing to the store failed.
    #[error("{0}")]
    Store(String),
}

/// Store `new_log` (and its witness proofs, `witness`, when it has any) as
/// the service's own DID log, after the checks in the module documentation.
pub async fn import_own_log(
    store: &Store,
    secret_store: &dyn SecretStore,
    server_did: &str,
    new_log: &str,
    witness: Option<&str>,
    targets: ImportTargets<'_>,
) -> Result<ImportedLog, ImportLogError> {
    let mnemonic = mnemonic_from_did(server_did).ok_or_else(|| {
        ImportLogError::NoIdentity(format!(
            "`{server_did}` is not a did:webvh identifier this service hosts"
        ))
    })?;
    let dids_ks = store
        .keyspace(KS_DIDS)
        .map_err(|e| ImportLogError::Unreadable(format!("the DID keyspace: {e}")))?;
    let identity_ks = store
        .keyspace(KS_IDENTITY)
        .map_err(|e| ImportLogError::Unreadable(format!("the identity keyspace: {e}")))?;
    let held = match dids_ks.get_raw(content_log_key(&mnemonic)).await {
        Ok(Some(bytes)) => String::from_utf8(bytes)
            .map_err(|_| ImportLogError::Unreadable("the held DID log is not UTF-8".into()))?,
        Ok(None) => return Err(ImportLogError::NotHosted(server_did.to_string())),
        Err(e) => return Err(ImportLogError::Unreadable(format!("the held DID log: {e}"))),
    };
    // The record `bootstrap-did` wrote beside the log: without it the slot is
    // not a published DID this store serves.
    let record: DidRecord = dids_ks
        .get(did_key(&mnemonic))
        .await
        .map_err(|e| ImportLogError::Unreadable(format!("the DID record: {e}")))?
        .ok_or_else(|| ImportLogError::NotHosted(server_did.to_string()))?;

    // A valid log, witnessed if it names witnesses.
    crate::did_ops::verify_did_log_and_witness_proofs(new_log, witness)
        .map_err(ImportLogError::Invalid)?;
    let state = crate::server::identity_rotate::load_validated_state(new_log)
        .map_err(|e| ImportLogError::Invalid(e.to_string()))?;
    let last = state
        .log_entries()
        .last()
        .ok_or_else(|| ImportLogError::Invalid("the DID log is empty".into()))?;
    let document = last.log_entry.get_state().clone();
    let found = document
        .get("id")
        .and_then(|v| v.as_str())
        .unwrap_or_default()
        .to_string();
    if found != server_did {
        return Err(ImportLogError::OtherDid {
            expected: server_did.to_string(),
            found,
        });
    }
    if last.validated_parameters.deactivated == Some(true) {
        return Err(ImportLogError::Deactivated(server_did.to_string()));
    }

    // Newer than the log held and than the version mark the service keeps
    // for this DID (boot and every reload refuse an older one).
    let version = version_number(last.log_entry.get_version_id())
        .ok_or_else(|| ImportLogError::Invalid("the last entry has no version number".into()))?;
    let held_version = crate::server::identity_rotate::load_validated_state(&held)
        .ok()
        .and_then(|s| {
            s.log_entries()
                .last()
                .and_then(|e| version_number(e.log_entry.get_version_id()))
        })
        .ok_or_else(|| {
            ImportLogError::Unreadable(
                "the held DID log does not validate; refusing to extend it (see \
                 docs/identity-rotation-runbook.md)"
                    .into(),
            )
        })?;
    let mark = load_generations_strict(&identity_ks, now_epoch())
        .await
        .map_err(|e| ImportLogError::Unreadable(format!("the identity generations: {e}")))?
        .into_iter()
        .next()
        .filter(|g| g.did == server_did)
        .and_then(|g| g.doc_version);
    let newest_seen = mark.unwrap_or(0).max(held_version);
    if version <= newest_seen {
        return Err(ImportLogError::NotNewer {
            version,
            held: newest_seen,
        });
    }

    // Every entry held, unchanged: an extension, never a fork.
    crate::did_ops::verify_log_extends(Some(&held), new_log)
        .map_err(|e| ImportLogError::Fork(e.to_string()))?;
    // And every history this store has served for the DID, where it keeps
    // them (a server's or a daemon's high-water marks).
    let history_identity = match targets.history {
        Some(history) => Some(
            history
                .verify(&dids_ks, &mnemonic, server_did, new_log)
                .await
                .map_err(ImportLogError::HistoryRewrite)?,
        ),
        None => None,
    };

    // The keys the new document names must already be held.
    let doc = match kids_from_document_checked(server_did, &document) {
        Ok(Some(doc)) => doc,
        Ok(None) => {
            return Err(ImportLogError::NoSigningKey(
                "the document lists neither authentication nor keyAgreement".into(),
            ));
        }
        Err(reason) => return Err(ImportLogError::NoSigningKey(reason)),
    };
    let secrets = secret_store
        .get()
        .await
        .map_err(|e| ImportLogError::Unreadable(format!("the secret store: {e}")))?
        .ok_or_else(|| ImportLogError::KeyNotHeld {
            kid: doc.signing_kid.clone(),
            purpose: "signing",
            reason: "the secret store holds no server secrets".into(),
        })?;
    signing_secret_matches(
        secrets.signing_key_for(&doc.signing_kid),
        &doc.signing_kid,
        doc.signing_public_multibase.as_deref(),
    )
    .map_err(|reason| ImportLogError::KeyNotHeld {
        kid: doc.signing_kid.clone(),
        purpose: "signing (operational)",
        reason,
    })?;
    let ka_public =
        doc.ka_public_multibase
            .as_deref()
            .ok_or_else(|| ImportLogError::KeyNotHeld {
                kid: doc.ka_kid.clone(),
                purpose: "key-agreement (messaging)",
                reason: "the document gives no public key for it under keyAgreement, so the held \
                     key cannot be checked"
                    .into(),
            })?;
    check_held_public(
        &doc.ka_kid,
        "key-agreement (messaging)",
        ka_public,
        held_public(&secrets, &doc.ka_kid),
    )?;
    // Every key the document names as `messaging`, ML-KEM included: inbound
    // messages are decrypted by kid, so each one the document publishes must
    // be one this service holds.
    for kid in crate::server::identity::role_members(server_did, &document, "messaging") {
        let advertised =
            crate::server::identity::method_public_multibase(server_did, &document, &kid)
                .ok_or_else(|| ImportLogError::KeyNotHeld {
                    kid: kid.clone(),
                    purpose: "messaging",
                    reason: "the document gives no publicKeyMultibase for it".into(),
                })?;
        check_held_public(&kid, "messaging", &advertised, held_public(&secrets, &kid))?;
    }
    check_no_vta_keys(server_did, &document, new_log, &secrets)?;

    // A key the new log marks revoked, in any entry, or any seen revoked
    // before, is never held over: remembered, then purged from the secret
    // store before anything else is written, so a failure after it leaves
    // the revoked keys gone, never kept.
    use crate::server::revocation::{self, RevokedSet};
    let stated = RevokedSet::stated(None, None, Some(new_log))
        .map_err(|e| ImportLogError::Unreadable(format!("the revoked keys: {e}")))?;
    revocation::remember(&identity_ks, &stated)
        .await
        .map_err(|e| ImportLogError::Store(format!("the revoked keys seen: {e}")))?;
    let revoked = RevokedSet::load(store, Some(server_did), Some(&document), Some(new_log))
        .await
        .map_err(|e| ImportLogError::Unreadable(format!("the revoked keys seen: {e}")))?;
    // Nor is a document followed that names a revoked key as the one to
    // sign or decrypt with.
    for (kid, purpose, public) in [
        (
            &doc.signing_kid,
            "signing",
            doc.signing_public_multibase.as_deref(),
        ),
        (
            &doc.ka_kid,
            "key agreement",
            doc.ka_public_multibase.as_deref(),
        ),
    ] {
        if public.is_some_and(|p| revoked.contains(p)) {
            return Err(ImportLogError::KeyNotHeld {
                kid: kid.clone(),
                purpose,
                reason: "the DID log marks it revoked, and a revoked key is never used".into(),
            });
        }
    }
    let mut purged = secrets.clone();
    let report = revocation::purge(&mut purged, &revoked);
    revocation::alert(&report);
    let revoked_dropped = report.stripped;
    if report.changed() {
        secret_store
            .set(&purged)
            .await
            .map_err(|e| ImportLogError::Store(format!("the secret store: {e}")))?;
    }

    // Where `bootstrap-did` put the first version: the log under the slot,
    // its witness proofs beside it (or none, when the new log names no
    // witnesses), the record's counters, and the high-water marks.
    let mut batch = store.batch();
    let previous = record.clone();
    let mut record = record;
    record.version_count = state.log_entries().len() as u64;
    record.content_size = new_log.len() as u64;
    record.updated_at = now_epoch();
    if let Some(services) = crate::did_ops::extract_service_types(new_log) {
        record.services = Some(services);
    }
    batch
        .insert(&dids_ks, did_key(&mnemonic), &record)
        .map_err(|e| ImportLogError::Store(e.to_string()))?;
    // The service is stopped (see above): nothing else writes the counters.
    super::did_index::stage_record_change(
        &mut batch,
        &dids_ks,
        None,
        Some(&previous),
        Some(&record),
    )
    .await
    .map_err(|e| ImportLogError::Store(e.to_string()))?;
    batch.insert_raw(
        &dids_ks,
        content_log_key(&mnemonic),
        new_log.as_bytes().to_vec(),
    );
    match witness.filter(|w| !w.trim().is_empty()) {
        Some(witness) => batch.insert_raw(
            &dids_ks,
            content_witness_key(&mnemonic),
            witness.as_bytes().to_vec(),
        ),
        // Proofs for the old log would be served beside a log they do not
        // witness.
        None => batch.remove(&dids_ks, content_witness_key(&mnemonic)),
    }
    if let (Some(history), Some(identity)) = (targets.history, history_identity.as_deref()) {
        history
            .stage(
                &mut batch, &dids_ks, identity, &mnemonic, server_did, new_log,
            )
            .map_err(ImportLogError::Store)?;
    }
    if targets.queue_sync {
        stage_own_log_sync(&mut batch, &identity_ks, &mnemonic);
    }
    batch
        .commit()
        .await
        .map_err(|e| ImportLogError::Store(e.to_string()))?;
    store
        .persist()
        .await
        .map_err(|e| ImportLogError::Store(e.to_string()))?;

    Ok(ImportedLog {
        did: server_did.to_string(),
        previous_version: held_version,
        version,
        signing_kid: doc.signing_kid,
        ka_kid: doc.ka_kid,
        key_roles: separates_keys_by_role(&document),
        sync_queued: targets.queue_sync,
        revoked_dropped,
    })
}

/// The public multikey of the key the secret store holds under `kid`: an
/// operating key by kid, else the legacy key-agreement key (the fallback
/// `key_agreement_key_for` reads). `Err` when what is held cannot be read.
fn held_public(secrets: &ServerSecrets, kid: &str) -> Result<String, String> {
    match secrets.operating_keys.iter().find(|k| k.kid == kid) {
        Some(key) => key
            .to_secret()
            .and_then(|s| s.get_public_keymultibase().map_err(|e| e.to_string())),
        None => affinidi_tdk::secrets_resolver::secrets::Secret::from_multibase(
            secrets.key_agreement_key_for(kid),
            Some(kid),
        )
        .and_then(|s| s.get_public_keymultibase())
        .map_err(|e| e.to_string()),
    }
}

/// Refuse unless the held key under `kid` is the one the document publishes.
fn check_held_public(
    kid: &str,
    purpose: &'static str,
    advertised: &str,
    held: Result<String, String>,
) -> Result<(), ImportLogError> {
    match held {
        Ok(derived) if derived == advertised => Ok(()),
        Ok(_) => Err(ImportLogError::KeyNotHeld {
            kid: kid.to_string(),
            purpose,
            reason: "the key held under it is a different key".into(),
        }),
        Err(e) => Err(ImportLogError::KeyNotHeld {
            kid: kid.to_string(),
            purpose,
            reason: format!("the held key cannot be read: {e}"),
        }),
    }
}

/// VTI-KEY-114: no key this service holds — an operating key, the legacy
/// signing and key-agreement keys, or any retired key — is one the new log
/// makes an `attestation` or
/// `update` key: bound to either role, an active `updateKeys` entry, or
/// committed to by `nextKeyHashes`. Checked at key assurance level 2 or 3,
/// where the VTA holds those keys; at level 1 the service's own signing key
/// is its update key by design.
fn check_no_vta_keys(
    did: &str,
    document: &serde_json::Value,
    log: &str,
    secrets: &ServerSecrets,
) -> Result<(), ImportLogError> {
    use crate::server::identity::{method_public_multibase, role_members};
    if !separates_keys_by_role(document) {
        return Ok(());
    }
    let update = UpdateKeyMaterial::of_log(log).map_err(ImportLogError::Invalid)?;
    let mut bound: Vec<(String, &'static str)> = Vec::new();
    for (role, what) in [
        ("attestation", "an attestation key"),
        ("update", "an update key"),
    ] {
        for kid in role_members(did, document, role) {
            if let Some(public) = method_public_multibase(did, document, &kid) {
                bound.push((public, what));
            }
            bound.push((kid, what));
        }
    }
    // Everything the secret store holds, wherever: the operating keys (by
    // kid and by key), the legacy pair (a same-kid operating key can hide it
    // from a lookup by kid) and every retired key — retired material is
    // still held, and a raise staged on a level-1 document may have filed a
    // key there before its role was known.
    let mut held: Vec<(String, String, bool)> = Vec::new();
    let public_of = |private: &str| {
        affinidi_tdk::secrets_resolver::secrets::Secret::from_multibase(private, None)
            .and_then(|s| s.get_public_keymultibase())
            .ok()
    };
    let operating_public = |key: &crate::server::secret_store::OperatingKey| {
        key.to_secret()
            .and_then(|s| s.get_public_keymultibase().map_err(|e| e.to_string()))
            .ok()
    };
    for key in secrets.operating_keys.iter() {
        if let Some(public) = operating_public(key) {
            held.push((key.kid.clone(), public, true));
        }
    }
    for (label, private) in [
        ("the held signing key", secrets.signing_key.as_str()),
        (
            "the held key-agreement key",
            secrets.key_agreement_key.as_str(),
        ),
    ] {
        if let Some(public) = public_of(private) {
            held.push((label.to_string(), public, false));
        }
    }
    for retired in &secrets.retired {
        for private in [&retired.key_agreement_key, &retired.signing_key] {
            if let Some(public) = (!private.is_empty()).then(|| public_of(private)).flatten() {
                held.push((
                    format!("a retired key under {}", retired.ka_kid),
                    public,
                    false,
                ));
            }
        }
        for key in retired.operating_keys.iter() {
            if let Some(public) = operating_public(key) {
                held.push((format!("{} (retired)", key.kid), public, false));
            }
        }
    }
    for (kid, public, by_kid) in held {
        if let Some((_, what)) = bound
            .iter()
            .find(|(b, _)| *b == public || (by_kid && *b == kid))
        {
            return Err(ImportLogError::HoldsVtaKey { kid, what });
        }
        if update.names(&public) {
            return Err(ImportLogError::HoldsVtaKey {
                kid,
                what: "an update key (its updateKeys or nextKeyHashes)",
            });
        }
    }
    Ok(())
}

// Tests: `identity_tests.rs` (`identity_import_log_*`), beside the own-log
// fixtures they share.
