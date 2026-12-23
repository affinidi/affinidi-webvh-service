//! Appending a document change to the service's **own** did:webvh log, signed
//! with the service's current update key.
//!
//! The service's own DID is the only log this service may sign; every other
//! hosted DID is signed by its owner. Two callers change only the document
//! and carry the parameters over: `identity-scid-alias` (offline) and the
//! wallet sign-in services a self-managed daemon adds to a DID minted before
//! they existed (`did-hosting-control`'s `sign_in_readiness`, live). Key
//! rotation changes the parameters too and has its own path
//! ([`crate::server::identity_rotate`]).

use affinidi_tdk::secrets_resolver::secrets::Secret;
use didwebvh_rs::log_entry::LogEntryMethods;
use serde_json::Value;

use crate::server::error::AppError;
use crate::server::identity_rotate::load_validated_state;

/// Why the service cannot sign the next entry of its own log itself.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum OwnEntryRefusal {
    #[error("the DID log is empty")]
    Empty,
    #[error("the DID is deactivated — its log takes no further entries")]
    Deactivated,
    #[error(
        "the DID log commits to pre-rotation, so its next entry must reveal a \
         pre-committed update key — the service signs with its current key only"
    )]
    PreRotation,
    #[error("the DID's updateKeys do not include this service's signing key")]
    NotUpdateKey,
    #[error(
        "the DID log names witnesses, so a new entry is not served until they \
         witness it — the service does not request that itself"
    )]
    Witnessed,
    #[error(
        "the DID separates its keys by role (key assurance level 2 or 3), so its \
         log is signed by its update key, which the VTA holds, never by this \
         service: make the change through the VTA (`pnm did-mgmt dids edit`)"
    )]
    KeyRoles,
}

/// What the last entry of a verified log says about who may sign the next.
pub struct OwnLogHead {
    /// The current DID document.
    pub document: Value,
    /// Whether the log names witnesses for its next entry.
    pub witnessed: bool,
}

/// The current document of `content` (a did:webvh log, verified here), if
/// `signer` may append to it with the parameters carried over: not
/// deactivated, no pre-rotation, and `signer`'s public key among the current
/// `updateKeys`.
pub fn own_log_head(content: &str, signer: &Secret) -> Result<OwnLogHead, AppError> {
    let state = load_validated_state(content)?;
    let last = state
        .log_entries()
        .last()
        .ok_or_else(|| AppError::Config(OwnEntryRefusal::Empty.to_string()))?;
    let params = &last.validated_parameters;
    check_params(params, signer).map_err(|r| AppError::Config(r.to_string()))?;
    check_roles(last.log_entry.get_state())?;
    // Either the configuration the next entry inherits or the set in force.
    let witnessed = [params.witness.as_deref(), params.active_witness.as_deref()]
        .into_iter()
        .flatten()
        .any(|w| w.witnesses().is_some_and(|ws| !ws.is_empty()));
    Ok(OwnLogHead {
        document: last.log_entry.get_state().clone(),
        witnessed,
    })
}

/// A key-role identity's log is signed by its `update` key, which is no
/// verification method and which the VTA holds (VTI-KEY-072); the service
/// signs nothing of it.
fn check_roles(document: &Value) -> Result<(), AppError> {
    if crate::server::identity::separates_keys_by_role(document) {
        return Err(AppError::Config(OwnEntryRefusal::KeyRoles.to_string()));
    }
    Ok(())
}

fn check_params(
    params: &didwebvh_rs::parameters::Parameters,
    signer: &Secret,
) -> Result<(), OwnEntryRefusal> {
    if params.deactivated == Some(true) {
        return Err(OwnEntryRefusal::Deactivated);
    }
    if params.pre_rotation_active
        || params
            .next_key_hashes
            .as_ref()
            .is_some_and(|h| !h.is_empty())
    {
        return Err(OwnEntryRefusal::PreRotation);
    }
    let public = signer
        .get_public_keymultibase()
        .map_err(|_| OwnEntryRefusal::NotUpdateKey)?;
    // The keys that authorise the *next* entry: the validated, carried-over
    // `updateKeys`.
    let holds = params
        .update_keys
        .as_deref()
        .unwrap_or(&params.active_update_keys)
        .iter()
        .any(|k| k.as_str() == public);
    if !holds {
        return Err(OwnEntryRefusal::NotUpdateKey);
    }
    Ok(())
}

/// Append an entry to `content` (a verified did:webvh log) whose document is
/// `new_doc`, signed by `signer` — which must be the log's current update key.
///
/// Parameters are carried over unchanged, so the update key does not rotate.
/// A log with pre-rotation active is refused: its next entry has to reveal a
/// pre-committed key, which this does not hold. The result is verified before
/// it is returned. Returns the new log and its number of entries.
pub async fn append_own_document_entry(
    content: &str,
    signer: &Secret,
    new_doc: &Value,
) -> Result<(String, usize), AppError> {
    let mut state = load_validated_state(content)?;
    let last = state
        .log_entries()
        .last()
        .ok_or_else(|| AppError::Config(OwnEntryRefusal::Empty.to_string()))?;
    let params = last.validated_parameters.clone();
    check_params(&params, signer).map_err(|r| AppError::Config(r.to_string()))?;
    check_roles(last.log_entry.get_state())?;

    // versionTime must strictly increase at one-second resolution and may not
    // be in the future, so an entry appended within the second of the last one
    // waits out the rest of that second.
    let not_before = last.log_entry.get_version_time() + std::time::Duration::from_secs(1);
    if let Ok(wait) = not_before.duration_since(affinidi_time::now()) {
        tokio::time::sleep(wait).await;
    }

    // didwebvh-rs requires the signer's verification method to be the
    // `did:key` form embedding its own multibase key, whatever kid the
    // service's resolver gave the secret (`did:webvh:…#key-0`). Mirrors
    // `did::create_log_entry`.
    let multibase = signer
        .get_public_keymultibase()
        .map_err(|e| AppError::Config(format!("failed to derive the signing public key: {e}")))?;
    let mut signer = signer.clone();
    signer.id = format!("did:key:{multibase}#{multibase}");

    state
        .create_log_entry(None, new_doc, &params, &signer)
        .await
        .map_err(|e| AppError::Config(format!("failed to sign the new log entry: {e}")))?;

    let new_line = serde_json::to_string(
        &state
            .log_entries()
            .last()
            .expect("just appended an entry")
            .log_entry,
    )?;
    let version_count = state.log_entries().len();

    let mut new_log = content.trim_end().to_string();
    new_log.push('\n');
    new_log.push_str(&new_line);
    new_log.push('\n');

    // Verify what we are about to publish, before we publish it.
    crate::did_ops::verify_did_log_proofs(&new_log)
        .map_err(|e| AppError::Config(format!("the new DID log does not verify: {e}")))?;

    Ok((new_log, version_count))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::did::{DidDocumentOptions, build_did_document, create_log_entry};
    use serde_json::json;

    async fn log() -> (Secret, String) {
        let secret = Secret::generate_ed25519(None, None);
        let pk = secret.get_public_keymultibase().unwrap();
        let doc = build_did_document("example.com", "svc", &pk, &DidDocumentOptions::default());
        let (_scid, jsonl) = create_log_entry(&doc, &secret).await.unwrap();
        (secret, jsonl)
    }

    #[tokio::test]
    async fn appends_the_new_document_with_the_same_update_key() {
        let (secret, v1) = log().await;
        let head = own_log_head(&v1, &secret).unwrap();
        assert!(!head.witnessed);
        let mut doc = head.document.clone();
        doc["service"] = json!([{"id": format!("{}#x", doc["id"].as_str().unwrap()),
                                  "type": "X", "serviceEndpoint": "https://example.com"}]);
        let (v2, count) = append_own_document_entry(&v1, &secret, &doc).await.unwrap();
        assert_eq!(count, 2);
        assert!(v2.starts_with(v1.trim_end()), "v1 is kept byte for byte");
        let last: Value = serde_json::from_str(v2.lines().last().unwrap()).unwrap();
        assert_eq!(last["state"], doc);
        assert!(last["parameters"].get("updateKeys").is_none(), "{last}");
    }

    #[tokio::test]
    async fn a_key_that_is_not_the_update_key_is_refused_before_signing() {
        let (_secret, v1) = log().await;
        let stranger = Secret::generate_ed25519(None, None);
        let err = own_log_head(&v1, &stranger).err().expect("refused");
        assert!(err.to_string().contains("updateKeys"), "{err}");
        let doc = json!({});
        assert!(
            append_own_document_entry(&v1, &stranger, &doc)
                .await
                .is_err()
        );
    }

    /// SHOULD 6: a key-role identity's log is signed by the VTA's update key,
    /// never by this service — the head and the append are both refused, and
    /// the refusal says so.
    #[tokio::test]
    async fn a_key_role_identity_log_is_never_signed_by_the_service() {
        let secret = Secret::generate_ed25519(None, None);
        let pk = secret.get_public_keymultibase().unwrap();
        let mut doc = build_did_document("example.com", "svc", &pk, &DidDocumentOptions::default());
        doc["keyRoles"] = json!({ "operational": ["{DID}#key-0"] });
        doc["keyAssurance"] = json!({ "level": 2 });
        let (_scid, v1) = create_log_entry(&doc, &secret).await.unwrap();
        let err = own_log_head(&v1, &secret).err().expect("refused");
        assert!(err.to_string().contains("the VTA holds"), "{err}");
        let err = append_own_document_entry(&v1, &secret, &doc)
            .await
            .expect_err("refused");
        assert!(err.to_string().contains("key assurance level 2"), "{err}");
    }
}
