//! The runtime key pull: the service fetches its own keys from its VTA with
//! `vta/contexts/secrets/1.0` when its DID document lists keys it does not
//! hold, instead of waiting for an operator's `import-secrets --vta-bundle`
//! or `import-sealed`.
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
//! keys; a reload that finds a different set missing starts again. With
//! `interval_secs` set it also fetches on that interval. At boot it asks
//! once whatever is wanted, so a withdrawal the VTA still asserts is learnt
//! again after a restart.
//!
//! **Never while the document lists a post-quantum key.** Version 1.0
//! releases every active key of the context, in the clear, so before any
//! request the service reads its own DID document and refuses locally if it
//! lists any method that is not Ed25519, X25519 or P-256 — the boot check
//! included (read fresh, never from the resolver's cache). A hybrid key set
//! is imported offline (`import-sealed`) until `vta/contexts/secrets/2.0`.
//!
//! What this cannot see: a post-quantum key the context holds and the
//! document does not publish yet (one minted ahead of a rotation). 1.0
//! releases it too, so it crosses the wire before the install refuses the
//! bundle, with a security alert. Only `vta/contexts/secrets/2.0`, which
//! seals the bundle, closes that.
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
//! have the two sessions evict each other. Give each node its own credential.
//!
//! # What is believed
//!
//! A reply is believed only when all of these hold ([`read_reply`]):
//!
//! - its Data Integrity proof verifies and its signer **is** the VTA's DID.
//!   The SDK checks this already — its client requires a signed reply
//!   (`require_signed_replies` is on unless `trusting_unsigned_replies` is
//!   called, which this module never does) and binds the proven signer to
//!   the credential's `vtaDid` in `verify_reply` — and this module checks it
//!   again over the document as received, so the decision to destroy keys
//!   rests on a check in this repository;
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
//! service reloads. Version 1.0 carries keys in the clear inside the
//! authenticated channel, so it is for classical keys only: a bundle with
//! **any** post-quantum private key (ML-DSA, ML-KEM, X-Wing) installs
//! nothing, and a security alert names the fix. Raising to a hybrid key set
//! at runtime waits for `vta/contexts/secrets/2.0`, which seals the bundle.
//! The copies of private keys this module holds — the reply document's
//! strings, the fetched keys, the bundle handed to the install — are
//! zeroized when dropped. Copies made before they reach it (by the SDK, the
//! transport or the JSON parser) are not, nor what the secret store and the
//! resolver keep once a key is installed.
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
//! - **Never seen**: most likely `[vta] context_id` names the wrong context,
//!   or no DID is recorded on it. The refusal is still believed, so the
//!   service stops as for a withdrawal — every live key out of memory,
//!   signing suspended, the listener stopped, with a security alert — and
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

use std::collections::{BTreeSet, HashMap};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as BASE64;
use serde_json::Value;
use tracing::{debug, error, info, warn};
use vta_sdk::credentials::CredentialBundle;
use vta_sdk::did_secrets::{DidSecretsBundle, SecretEntry};
use vta_sdk::keys::KeyType;
use vta_sdk::trust_task_proof::TrustTaskVmResolver;
use zeroize::{Zeroize, Zeroizing};

use super::config::{KeyPullConfig, VtaConfig};
use super::error::AppError;
use super::identity::{ReloadOutcome, ServiceIdentity};
use super::key_import::{ImportFlags, InstallTarget};
use super::revocation::{self, RevokedSet};
use super::secret_store::SecretStore;
use super::store::{KS_IDENTITY, KeyspaceHandle, RawKvPair, Store};

/// The refusal that says the context has no DID whose keys may be used:
/// `vta/contexts/secrets` `failedPrecondition`, as the specification's
/// `errorCodes` name it.
pub const WITHDRAWN_CODE: &str = "vta/contexts/secrets:failedPrecondition";

/// The task this module speaks.
pub const TASK: &str = vta_sdk::trust_tasks::TASK_CONTEXTS_SECRETS_1_0;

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

/// What the fetcher is asked for.
pub struct FetchRequest {
    /// The VTA credential the service holds.
    pub credential: CredentialBundle,
    /// The VTA context whose DID's keys are wanted (`[vta] context_id`).
    pub context_id: String,
    /// How long the whole fetch may take.
    pub timeout: Duration,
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
    /// The reply document, which the SDK verified. [`read_reply`] checks it
    /// again before anything is believed.
    Reply(ReplyDocument),
    /// The SDK refused the reply as unsigned (`VtaError::UnsignedReply`):
    /// a result or a refusal, it is evidence of nothing.
    Unsigned(String),
}

/// Asks the VTA for the keys. [`VtaKeyFetcher`] in service; a test injects
/// its own.
#[async_trait::async_trait]
pub trait KeyFetcher: Send + Sync {
    /// One `vta/contexts/secrets/1.0` exchange. An error is a failed
    /// attempt (transport, timeout); a refusal is a reply.
    async fn fetch(&self, request: &FetchRequest) -> Result<Fetched, String>;
}

/// The fetcher that talks to the VTA: `vta-sdk`'s client over the transport
/// both DID documents advertise, authenticated as the held credential.
pub struct VtaKeyFetcher;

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
        // The SDK's transport selection holds a non-`Send` error across its
        // awaits, so the exchange runs on a runtime of its own, on a blocking
        // thread, bounded by the request's timeout there too.
        let credential = request.credential.clone();
        let context_id = request.context_id.clone();
        let timeout = request.timeout;
        tokio::task::spawn_blocking(move || {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .map_err(|e| format!("no runtime for the key fetch: {e}"))?;
            runtime.block_on(async move {
                tokio::time::timeout(timeout, fetch_over_sdk(&credential, &context_id, timeout))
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
}

/// One `vta/contexts/secrets/1.0` exchange over `vta-sdk`'s client.
async fn fetch_over_sdk(
    credential: &CredentialBundle,
    context_id: &str,
    timeout: Duration,
) -> Result<Fetched, String> {
    use vta_sdk::session::{SessionStore, TransportChoice};
    let sessions = SessionStore::with_backend(Box::new(MemorySessions::default()));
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
    let client = sessions
        .connect_with_transport(
            SESSION_KEY,
            credential.vta_url.as_deref(),
            None,
            TransportChoice::Auto,
        )
        .await
        .map_err(|e| format!("could not connect to the VTA: {e}"))?;
    let reply = client
        .dispatch_trust_task_document(
            TASK,
            serde_json::json!({ "id": context_id }),
            timeout.as_secs().max(1),
        )
        .await;
    client.shutdown().await;
    match reply {
        Ok(document) => Ok(Fetched::Reply(ReplyDocument::new(document))),
        Err(vta_sdk::error::VtaError::UnsignedReply(why)) => Ok(Fetched::Unsigned(why)),
        Err(e) => Err(format!("the key fetch failed: {e}")),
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
struct InstallBundle(DidSecretsBundle);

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
/// VTA, its `recipient` is the requester and its `issuedAt` is fresh
/// (`check_provenance`); and a response only when its payload validates
/// against the pinned response schema.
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
/// that verifies over the document as received, by the VTA's DID; the
/// requester as `recipient`; an `issuedAt` within [`MAX_REPLY_SKEW_SECS`].
async fn check_provenance(
    document: &Value,
    expect: &ReplyExpectation<'_>,
    resolver: &TrustTaskVmResolver,
) -> Result<(), String> {
    if document.get("proof").is_none_or(Value::is_null) {
        return Err("it carries no proof".into());
    }
    let signer = vta_sdk::trust_task_proof::verify_trust_task_proof_value(document, resolver)
        .await
        .map_err(|e| format!("its proof does not verify ({e})"))?;
    if signer != expect.vta_did {
        return Err(format!(
            "it is signed by {signer}, not the VTA ({})",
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
    /// A tick is running (a service runs ticks off its own loop).
    in_flight: AtomicBool,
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
        let context_id = vta.context_id.clone().filter(|c| !c.is_empty())?;
        Some(Arc::new(Self {
            config: config.clone(),
            context_id,
            fetcher,
            // One pull at boot, whatever is wanted: a withdrawal the VTA
            // still asserts is learnt again after a restart, even one this
            // service never managed to write down before it stopped. Like
            // every attempt, it is never sent while the DID document lists a
            // post-quantum key ([`Self::classical_only`]).
            state: Mutex::new(PullState {
                probe_pending: true,
                ..PullState::default()
            }),
            in_flight: AtomicBool::new(false),
        }))
    }

    /// [`Self::new`] with the fetcher that talks to the VTA.
    pub fn for_vta(config: &KeyPullConfig, vta: &VtaConfig) -> Option<Arc<Self>> {
        Self::new(config, vta, Arc::new(VtaKeyFetcher))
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
                        "the runtime key pull gave up asking the VTA for the keys the DID \
                         document lists; import them offline (`import-secrets --vta-bundle` or \
                         `import-sealed`)"
                    );
                } else {
                    error!(
                        security_alert = true,
                        attempts = state.attempts,
                        "the boot check could not reach the VTA; this service will not learn \
                         of a withdrawal of its keys until a reload finds keys missing or it \
                         restarts"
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
            if state.want.is_none() {
                return;
            }
        }
        if state.want.is_none() && !state.probe_pending {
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
        let outcome = self.attempt(ctx, now).await;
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

    /// `None` when the service's own DID document lists only classical keys
    /// (Ed25519, X25519, P-256), so `vta/contexts/secrets/1.0` may be asked;
    /// otherwise the outcome that refuses, before anything is sent. A
    /// document that cannot be read is not shown to be classical, and fails.
    async fn classical_only(&self, ctx: &PullContext<'_>) -> Option<PullOutcome> {
        let identity = ctx.identity;
        // Never a cached copy: a document that has just gained a post-quantum
        // key must be seen to have.
        identity.did_resolver.remove(&identity.did).await;
        let Some((document, _)) = super::identity::own_document_versioned(
            ctx.store,
            &identity.did,
            &identity.did_resolver,
        )
        .await
        else {
            return Some(PullOutcome::Failed {
                reason: "the service's own DID document cannot be read, so it is not known to \
                         list only classical keys; nothing is asked of the VTA"
                    .into(),
            });
        };
        let listed = non_classical_methods(&document);
        if listed.is_empty() {
            return None;
        }
        let probe_only = self.state().want.is_none();
        if probe_only {
            info!(
                keys = ?listed,
                "the DID document lists post-quantum keys: the boot check does not ask the VTA \
                 (vta/contexts/secrets/1.0 is for classical keys only)"
            );
        } else {
            error!(
                keys = ?listed,
                "the DID document lists post-quantum keys, and vta/contexts/secrets/1.0 would \
                 release them in the clear: the VTA is not asked. Import the key set offline \
                 (`import-sealed`, or `import-secrets --vta-bundle`), or wait for \
                 vta/contexts/secrets/2.0"
            );
        }
        Some(PullOutcome::Refused {
            reason: format!(
                "the DID document lists post-quantum keys ({}); vta/contexts/secrets/1.0 is not \
                 asked. Import the key set offline with `import-sealed`",
                listed.join(", ")
            ),
        })
    }

    async fn attempt(&self, ctx: &PullContext<'_>, now: u64) -> PullOutcome {
        let credential = match read_credential(ctx.secret_store).await {
            Ok(Some(credential)) => credential,
            Ok(None) => {
                debug!("no VTA credential is held: the runtime key pull does not run");
                return PullOutcome::Idle;
            }
            Err(reason) => return PullOutcome::Failed { reason },
        };
        // Version 1.0 releases every active key of the context in the clear,
        // so it is never asked while the DID document lists a post-quantum
        // key: the reply would carry that key across the wire before it
        // could be refused, and the VTA would audit a full export.
        if let Some(refused) = self.classical_only(ctx).await {
            return refused;
        }
        let timeout = Duration::from_secs(self.config.timeout_secs.max(1));
        let request = FetchRequest {
            credential,
            context_id: self.context_id.clone(),
            timeout,
        };
        let fetched = match tokio::time::timeout(timeout, self.fetcher.fetch(&request)).await {
            Ok(Ok(fetched)) => fetched,
            Ok(Err(reason)) => return PullOutcome::Failed { reason },
            Err(_) => {
                return PullOutcome::Failed {
                    reason: format!("the VTA did not answer within {} s", timeout.as_secs()),
                };
            }
        };
        let document = match fetched {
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
            }) if code == WITHDRAWN_CODE => match self.seen_holding(ctx).await {
                Ok(true) => self.begin_withdrawal(ctx, now).await,
                Ok(false) => self.halt(ctx, None, now).await,
                Err(e) => self.halt(ctx, Some(e), now).await,
            },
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

    /// A believed `failedPrecondition` from a context never seen to hold this
    /// DID (or whose record cannot be read): stop operating as in a
    /// withdrawal — every live key out of memory, signing suspended, the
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
            "the VTA answered {WITHDRAWN_CODE} for context `{}`, which has never been seen to \
             hold this service's DID{}: most likely `[vta] context_id` names the wrong context, \
             or no DID is recorded on it. The service has stopped operating as its DID and \
             stays stopped across restarts. The keys it held are refused for good, never \
             used again, but not destroyed. Correct the configuration, import a fresh key set \
             the DID's document lists, then run `identity-clear-withdrawal`",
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
            // A halt neither reads nor writes the secret store.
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
/// service's keys were withdrawn (or that it halted) and which DID each
/// context was seen to hold, so a restored service stays stopped and a later
/// withdrawal is still told apart from a halt. The keys refused are carried
/// by [`revocation::rows`].
pub async fn state_rows(identity_ks: &KeyspaceHandle) -> Result<Vec<RawKvPair>, AppError> {
    let mut rows = identity_ks
        .prefix_iter_raw(SEEN_PREFIX.as_bytes().to_vec())
        .await?;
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
        let write = if name.starts_with(SEEN_PREFIX) {
            identity_ks.get_raw(key.clone()).await?.is_none()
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
async fn read_credential(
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
             `import-sealed`, or wait for vta/contexts/secrets/2.0"
        );
        return PullOutcome::Refused {
            reason: format!(
                "post-quantum keys in a 1.0 bundle ({}); import it offline with `import-sealed`, \
                 or wait for vta/contexts/secrets/2.0",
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
    let mark = identity.current().doc_version;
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

#[cfg(test)]
#[path = "key_pull_tests.rs"]
mod tests;
