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
//! Like `identity-scid-alias`, this opens the store directly, so the service
//! must be **stopped**. It reads the new log on its next start, as boot
//! reads its own log.

use didwebvh_rs::log_entry::LogEntryMethods;

use crate::did_ops::{DidRecord, content_log_key, content_witness_key, did_key};
use crate::server::auth::session::now_epoch;
use crate::server::identity::{
    kids_from_document, load_generations_strict, mnemonic_from_did, separates_keys_by_role,
    signing_secret_matches, version_number,
};
use crate::server::secret_store::SecretStore;
use crate::server::store::{KS_DIDS, KS_IDENTITY, Store};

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
}

/// Why [`import_own_log`] refused. Nothing was written.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum ImportLogError {
    /// The service has no DID this store could host.
    #[error("{0}")]
    NoIdentity(String),
    /// This store holds no log for the service's DID: there is nothing to
    /// extend (`bootstrap-did` or setup publishes the first one).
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
) -> Result<ImportedLog, ImportLogError> {
    let mnemonic = mnemonic_from_did(server_did).ok_or_else(|| {
        ImportLogError::NoIdentity(format!(
            "`{server_did}` is not a did:webvh identifier this service hosts"
        ))
    })?;
    let dids_ks = store
        .keyspace(KS_DIDS)
        .map_err(|e| ImportLogError::Unreadable(format!("the DID keyspace: {e}")))?;
    let held = match dids_ks.get_raw(content_log_key(&mnemonic)).await {
        Ok(Some(bytes)) => String::from_utf8(bytes)
            .map_err(|_| ImportLogError::Unreadable("the held DID log is not UTF-8".into()))?,
        Ok(None) => return Err(ImportLogError::NotHosted(server_did.to_string())),
        Err(e) => return Err(ImportLogError::Unreadable(format!("the held DID log: {e}"))),
    };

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
    let mark = match store.keyspace(KS_IDENTITY) {
        Ok(ks) => load_generations_strict(&ks, now_epoch())
            .await
            .map_err(|e| ImportLogError::Unreadable(format!("the identity generations: {e}")))?
            .into_iter()
            .next()
            .filter(|g| g.did == server_did)
            .and_then(|g| g.doc_version),
        Err(e) => {
            return Err(ImportLogError::Unreadable(format!(
                "the identity keyspace: {e}"
            )));
        }
    };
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

    // The keys the new document names must already be held.
    let doc = kids_from_document(server_did, &document)
        .ok_or_else(|| ImportLogError::NoSigningKey("key roles with no operational key".into()))?;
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
    if let Some(advertised) = doc.ka_public_multibase.as_deref() {
        let held_ka = affinidi_tdk::secrets_resolver::secrets::Secret::from_multibase(
            secrets.key_agreement_key_for(&doc.ka_kid),
            Some(&doc.ka_kid),
        )
        .and_then(|s| s.get_public_keymultibase());
        match held_ka {
            Ok(derived) if derived == advertised => {}
            Ok(_) => {
                return Err(ImportLogError::KeyNotHeld {
                    kid: doc.ka_kid.clone(),
                    purpose: "key-agreement (messaging)",
                    reason: "the key held under it is a different key".into(),
                });
            }
            Err(e) => {
                return Err(ImportLogError::KeyNotHeld {
                    kid: doc.ka_kid.clone(),
                    purpose: "key-agreement (messaging)",
                    reason: format!("the held key cannot be read: {e}"),
                });
            }
        }
    }

    // Where `bootstrap-did` put the first version: the log under the slot,
    // its witness proofs beside it, and the record's counters.
    let record: Option<DidRecord> = dids_ks
        .get(did_key(&mnemonic))
        .await
        .map_err(|e| ImportLogError::Store(e.to_string()))?;
    let mut batch = store.batch();
    if let Some(mut record) = record {
        let previous = record.clone();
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
    }
    batch.insert_raw(
        &dids_ks,
        content_log_key(&mnemonic),
        new_log.as_bytes().to_vec(),
    );
    if let Some(witness) = witness.filter(|w| !w.trim().is_empty()) {
        batch.insert_raw(
            &dids_ks,
            content_witness_key(&mnemonic),
            witness.as_bytes().to_vec(),
        );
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
    })
}

// Tests: `identity_tests.rs` (`identity_import_log_*`), beside the own-log
// fixtures they share.
