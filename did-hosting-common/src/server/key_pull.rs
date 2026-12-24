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
//! `interval_secs` set it also fetches on that interval.
//!
//! # Who asks
//!
//! The VTA credential the service already holds
//! (`ServerSecrets::vta_credential`): the context-scoped admin online setup
//! minted, whose `key-export` covers its own context (`[vta] context_id`).
//! The client is `vta-sdk`'s, on the transport both DID documents advertise,
//! TSP > DIDComm > REST ([`vta_sdk::session::TransportChoice::Auto`]); the
//! reply's proof is verified against the VTA's DID by the SDK, refusals
//! included.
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
//!
//! # Withdrawal
//!
//! A refusal `vta/contexts/secrets:failedPrecondition` whose proof verifies
//! against the VTA's DID says the context's DID has no key that may be used
//! (no DID recorded, the DID deactivated, or every key withdrawn), and that
//! the holder stops operating as the DID rather than wait for keys. The
//! service then destroys every key it holds — remembered as revoked and
//! purged from the secret store ([`super::revocation`]), dropped from memory
//! — suspends signing for good and stops its messaging listener. A refusal
//! whose proof did not verify is logged and changes nothing. The code is the
//! one `vta/contexts/secrets` declares (2.0's `errorCodes`); 1.0 declares
//! only `notFound` and `notReleasable`, so a conformant 1.0 VTA answers a
//! withdrawn key set with fewer keys, never with this code.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as BASE64;
use tracing::{debug, error, info, warn};
use vta_sdk::credentials::CredentialBundle;
use vta_sdk::did_secrets::DidSecretsBundle;
use vta_sdk::keys::KeyType;
use vta_sdk::protocols::context_management::secrets::ContextSecretsResultBody;

use super::config::{KeyPullConfig, VtaConfig};
use super::identity::{ReloadOutcome, ServiceIdentity};
use super::key_import::{ImportFlags, InstallTarget};
use super::revocation;
use super::secret_store::SecretStore;
use super::store::{KS_IDENTITY, Store};

/// The refusal that says the service's keys are withdrawn: `vta/contexts/secrets`
/// `failedPrecondition`, as the specification's `errorCodes` name it.
pub const WITHDRAWN_CODE: &str = "vta/contexts/secrets:failedPrecondition";

/// How often a service runs [`KeyPull::tick`]. Cheap when nothing is wanted:
/// it reads two numbers.
pub const TICK_INTERVAL: Duration = Duration::from_secs(15);

/// What the fetcher is asked for.
pub struct FetchRequest {
    /// The VTA credential the service holds.
    pub credential: CredentialBundle,
    /// The VTA context whose DID's keys are wanted (`[vta] context_id`).
    pub context_id: String,
    /// How long the whole fetch may take.
    pub timeout: Duration,
}

/// What the VTA answered, read off a reply the SDK verified.
#[derive(Clone)]
pub enum FetchReply {
    /// The context's DID and its keys, as the task's response carries them.
    Bundle(ContextSecretsResultBody),
    /// A `trust-task-error` refusal: its `code`, and whether it carried a
    /// proof — which the SDK verified against the VTA's DID, or it would not
    /// have returned the document at all.
    Refused { code: String, verified: bool },
}

/// Asks the VTA for the keys. [`VtaKeyFetcher`] in service; a test injects
/// its own.
#[async_trait::async_trait]
pub trait KeyFetcher: Send + Sync {
    /// One `vta/contexts/secrets/1.0` exchange. An error is a failed
    /// attempt (transport, timeout, an unreadable reply); a refusal is a
    /// reply.
    async fn fetch(&self, request: &FetchRequest) -> Result<FetchReply, String>;
}

/// The fetcher that talks to the VTA: `vta-sdk`'s client over the transport
/// both DID documents advertise, authenticated as the held credential.
pub struct VtaKeyFetcher;

/// The key the one session is held under in [`MemorySessions`].
const SESSION_KEY: &str = "key-pull";

/// A session store that lives only as long as one fetch: the credential is
/// already in the secret store, and is never written anywhere else.
#[derive(Default)]
struct MemorySessions(Mutex<HashMap<String, zeroize::Zeroizing<String>>>);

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
            .insert(key.to_string(), zeroize::Zeroizing::new(value.to_string()));
        Ok(())
    }

    fn clear(&self, key: &str) {
        self.0.lock().unwrap_or_else(|p| p.into_inner()).remove(key);
    }
}

#[async_trait::async_trait]
impl KeyFetcher for VtaKeyFetcher {
    async fn fetch(&self, request: &FetchRequest) -> Result<FetchReply, String> {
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
) -> Result<FetchReply, String> {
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
    // credential's REST URL is used only if REST is what it comes to.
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
            vta_sdk::trust_tasks::TASK_CONTEXTS_SECRETS_1_0,
            serde_json::json!({ "id": context_id }),
            timeout.as_secs().max(1),
        )
        .await;
    client.shutdown().await;
    match reply {
        Ok(document) => read_reply(document),
        // A refusal without a proof, from a VTA that ought to sign it: not
        // evidence of anything.
        Err(vta_sdk::error::VtaError::UnsignedReply(why)) => {
            warn!(reason = %why, "the VTA's answer to the key fetch was not signed");
            Ok(FetchReply::Refused {
                code: String::new(),
                verified: false,
            })
        }
        Err(e) => Err(format!("the key fetch failed: {e}")),
    }
}

/// Read a verified reply document: the task's response, or a refusal.
pub fn read_reply(document: serde_json::Value) -> Result<FetchReply, String> {
    let kind = document
        .get("type")
        .and_then(serde_json::Value::as_str)
        .unwrap_or_default();
    let error_family = trust_tasks_rs::TRUST_TASK_ERROR_TYPE_URI
        .rsplit_once('/')
        .map(|(family, _)| family)
        .unwrap_or(trust_tasks_rs::TRUST_TASK_ERROR_TYPE_URI);
    if kind
        .strip_prefix(error_family)
        .is_some_and(|rest| rest.starts_with('/'))
    {
        let code = document
            .pointer("/payload/code")
            .and_then(serde_json::Value::as_str)
            .unwrap_or_default()
            .to_string();
        let verified = document.get("proof").is_some_and(|p| !p.is_null());
        return Ok(FetchReply::Refused { code, verified });
    }
    if kind.strip_suffix("#response") == Some(vta_sdk::trust_tasks::TASK_CONTEXTS_SECRETS_1_0) {
        let payload = document
            .get("payload")
            .cloned()
            .ok_or("the VTA's response carries no payload")?;
        return serde_json::from_value(payload)
            .map(FetchReply::Bundle)
            .map_err(|e| format!("the VTA's response is not a secrets bundle: {e}"));
    }
    Err(format!(
        "the VTA answered the key fetch with a `{kind}` document"
    ))
}

/// The key ids of every entry of `body` that is not a classical key: its
/// stated type is not Ed25519, X25519 or P-256, or its private key's
/// multicodec is not one of theirs. Empty when the bundle may be installed
/// from a 1.0 answer.
pub fn non_classical_keys(body: &ContextSecretsResultBody) -> Vec<String> {
    const CLASSICAL: [u64; 3] = [
        affinidi_encoding::ED25519_PRIV,
        affinidi_encoding::X25519_PRIV,
        affinidi_encoding::P256_PRIV,
    ];
    body.secrets
        .iter()
        .filter(|entry| {
            let stated = matches!(
                entry.key_type,
                KeyType::Ed25519 | KeyType::X25519 | KeyType::P256
            );
            let encoded =
                affinidi_encoding::decode_multikey_with_codec(&entry.private_key_multibase)
                    .is_ok_and(|(codec, _)| CLASSICAL.contains(&codec));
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
    /// The bundle was refused whole; nothing was installed.
    Refused { reason: String },
    /// A verified refusal withdrew the keys: they are destroyed and signing
    /// suspended. The caller stops its messaging listener.
    Withdrawn,
    /// The attempt failed (transport, timeout, an unverified or other
    /// refusal, an install the plan refused); it is retried after a backoff.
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
    /// Why keys are wanted (what the last reload found missing), if they are.
    want: Option<String>,
    /// Failed attempts for `want`.
    attempts: u32,
    /// No attempt before this Unix second.
    not_before: u64,
    /// When the last attempt finished (for `interval_secs`).
    last_attempt: u64,
    /// Whether "attempts exhausted" was already said for `want`.
    exhausted_said: bool,
}

/// The runtime key pull of one service identity.
pub struct KeyPull {
    config: KeyPullConfig,
    context_id: String,
    fetcher: Arc<dyn KeyFetcher>,
    state: Mutex<PullState>,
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
            state: Mutex::new(PullState::default()),
        }))
    }

    /// [`Self::new`] with the fetcher that talks to the VTA.
    pub fn for_vta(config: &KeyPullConfig, vta: &VtaConfig) -> Option<Arc<Self>> {
        Self::new(config, vta, Arc::new(VtaKeyFetcher))
    }

    fn state(&self) -> std::sync::MutexGuard<'_, PullState> {
        self.state.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// After a reload: mark the keys wanted when the document lists keys the
    /// service does not hold — `outcome` refused a rotation for want of its
    /// key, coverage has gaps, the current key-agreement key is missing, or
    /// signing is suspended for a key the document lists and the service
    /// does not hold — and not wanted otherwise. Cheap and synchronous: the
    /// fetch happens on the next [`Self::tick`].
    pub fn note_reload(&self, identity: &ServiceIdentity, outcome: Option<&ReloadOutcome>) {
        let want = wanted(identity, outcome);
        let mut state = self.state();
        if state.want == want {
            return;
        }
        if let Some(why) = &want {
            info!(missing = %why, "the DID document lists keys this service does not hold; \
                   asking the VTA for them");
        }
        // A different set missing is a new question: attempts start again.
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
        if state.want.is_some() {
            if state.attempts < self.config.max_attempts.max(1) {
                return true;
            }
            if !state.exhausted_said {
                state.exhausted_said = true;
                error!(
                    security_alert = true,
                    attempts = state.attempts,
                    missing = state.want.as_deref().unwrap_or_default(),
                    "the runtime key pull gave up asking the VTA for the keys the DID document \
                     lists; import them offline (`import-secrets --vta-bundle` or `import-sealed`)"
                );
            }
        }
        self.config.interval_secs > 0
            && now >= state.last_attempt.saturating_add(self.config.interval_secs)
    }

    /// Record an attempt that finished at `now`.
    fn record(&self, outcome: &PullOutcome, now: u64) {
        let mut state = self.state();
        state.last_attempt = now;
        match outcome {
            PullOutcome::Installed { .. } | PullOutcome::NothingNew | PullOutcome::Withdrawn => {
                state.attempts = 0;
                state.not_before = 0;
            }
            PullOutcome::Refused { .. } | PullOutcome::Failed { .. } => {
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
            PullOutcome::Idle => {}
        }
    }

    /// Run an attempt if one is due: fetch (within `timeout_secs`), then
    /// install, refuse, or withdraw. The caller reloads the identity after
    /// [`PullOutcome::Installed`] and stops its listener after
    /// [`PullOutcome::Withdrawn`].
    pub async fn tick(&self, ctx: &PullContext<'_>) -> PullOutcome {
        self.tick_at(ctx, super::auth::session::now_epoch()).await
    }

    /// [`Self::tick`] at `now` (a Unix second).
    pub async fn tick_at(&self, ctx: &PullContext<'_>, now: u64) -> PullOutcome {
        if ctx.identity.withdrawn() || !self.due(now) {
            return PullOutcome::Idle;
        }
        let outcome = self.attempt(ctx).await;
        match &outcome {
            PullOutcome::Idle => return outcome,
            PullOutcome::Installed { notes } => {
                info!(notes = ?notes, "keys fetched from the VTA and installed");
            }
            PullOutcome::NothingNew => {
                debug!("the VTA's bundle holds no key this service does not hold");
            }
            PullOutcome::Refused { reason } => {
                warn!(reason = %reason, "the bundle fetched from the VTA was refused");
            }
            PullOutcome::Withdrawn => {}
            PullOutcome::Failed { reason } => {
                warn!(reason = %reason, "the runtime key pull failed; retrying after a backoff");
            }
        }
        self.record(&outcome, now);
        outcome
    }

    async fn attempt(&self, ctx: &PullContext<'_>) -> PullOutcome {
        let credential = match read_credential(ctx.secret_store).await {
            Ok(Some(credential)) => credential,
            Ok(None) => {
                debug!("no VTA credential is held: the runtime key pull does not run");
                return PullOutcome::Idle;
            }
            Err(reason) => return PullOutcome::Failed { reason },
        };
        let timeout = Duration::from_secs(self.config.timeout_secs.max(1));
        let request = FetchRequest {
            credential,
            context_id: self.context_id.clone(),
            timeout,
        };
        let reply = match tokio::time::timeout(timeout, self.fetcher.fetch(&request)).await {
            Ok(Ok(reply)) => reply,
            Ok(Err(reason)) => return PullOutcome::Failed { reason },
            Err(_) => {
                return PullOutcome::Failed {
                    reason: format!("the VTA did not answer within {} s", timeout.as_secs()),
                };
            }
        };
        match reply {
            FetchReply::Bundle(body) => install_fetched(ctx, body).await,
            FetchReply::Refused {
                code,
                verified: true,
            } if code == WITHDRAWN_CODE => match withdraw(ctx).await {
                Ok(()) => PullOutcome::Withdrawn,
                Err(reason) => PullOutcome::Failed { reason },
            },
            FetchReply::Refused {
                code,
                verified: false,
            } => {
                warn!(
                    security_alert = true,
                    claimed = %code,
                    "the VTA's refusal of the key fetch carries no verified proof; it is ignored"
                );
                PullOutcome::Failed {
                    reason: "an unverified refusal".into(),
                }
            }
            FetchReply::Refused { code, .. } => PullOutcome::Failed {
                reason: format!("the VTA refused the key fetch: {code}"),
            },
        }
    }
}

/// Attach the runtime key pull `identity` (`[identity]`, `[vta]`) is
/// configured for, talking to the VTA: not in self-managed mode (there is
/// no VTA), nor without `[vta] context_id`, nor when turned off.
pub fn attach(
    identity: &ServiceIdentity,
    identity_config: &super::config::IdentityConfig,
    vta: &VtaConfig,
) {
    if identity_config.mode != super::config::IdentityMode::Vta {
        return;
    }
    if let Some(pull) = KeyPull::for_vta(&identity_config.key_pull, vta) {
        identity.attach_key_pull(pull);
    }
}

/// Why keys are wanted after a reload, if they are.
fn wanted(identity: &ServiceIdentity, outcome: Option<&ReloadOutcome>) -> Option<String> {
    if identity.withdrawn() {
        return None;
    }
    let mut why: Vec<String> = Vec::new();
    if let Some(ReloadOutcome::Refused { reason }) = outcome {
        why.push(reason.clone());
    }
    why.extend(identity.coverage_gaps());
    if identity.key_agreement_missing() {
        why.push("the current key-agreement key is not held".into());
    }
    if let Some(reason) = identity.signing_suspension()
        && !identity.suspended_for_revocation()
    {
        why.push(reason);
    }
    (!why.is_empty()).then(|| why.join("; "))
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
    let encoded = zeroize::Zeroizing::new(encoded);
    let json = match BASE64.decode(encoded.trim().as_bytes()) {
        Ok(bytes) => zeroize::Zeroizing::new(bytes),
        Err(_) => zeroize::Zeroizing::new(encoded.as_bytes().to_vec()),
    };
    serde_json::from_slice(&json)
        .map(Some)
        .map_err(|_| "the held VTA credential cannot be read".to_string())
}

/// Install a fetched bundle through the one install path, or refuse it.
async fn install_fetched(ctx: &PullContext<'_>, body: ContextSecretsResultBody) -> PullOutcome {
    let non_classical = non_classical_keys(&body);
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
    let bundle = DidSecretsBundle::from(body);
    if bundle.did != ctx.identity.did {
        return PullOutcome::Refused {
            reason: format!(
                "the bundle is for {}, and this service is {}",
                bundle.did, ctx.identity.did
            ),
        };
    }
    match install(ctx, &bundle).await {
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

/// Destroy every key the service holds, as the VTA's verified refusal
/// requires: remembered as revoked (never stored or used again), purged from
/// the secret store, dropped from memory; then signing is suspended for good
/// ([`ServiceIdentity::withdraw`]).
async fn withdraw(ctx: &PullContext<'_>) -> Result<(), String> {
    let identity = ctx.identity;
    error!(
        did = %identity.did,
        security_alert = true,
        "the VTA says, by a refusal whose proof verifies against its DID, that this service's \
         keys are withdrawn ({WITHDRAWN_CODE}): destroying them, suspending signing and stopping \
         the messaging listener"
    );
    let _rotation = identity.rotation_guard().await;
    let held = ctx
        .secret_store
        .get()
        .await
        .map_err(|e| format!("the held secrets cannot be read: {e}"))?;
    let withdrawn = held.as_ref().map(revocation::held_keys).unwrap_or_default();
    // In memory first: whatever the store does next, nothing withdrawn stays
    // live.
    super::identity::drop_revoked_live(identity, &withdrawn).await;
    identity
        .withdraw(format!(
            "the VTA withdrew this service's keys ({WITHDRAWN_CODE}); they are destroyed. Import \
             a new identity and restart"
        ))
        .await;
    let Some(mut held) = held else {
        return Ok(());
    };
    let identity_ks = ctx
        .store
        .keyspace(KS_IDENTITY)
        .map_err(|e| format!("the identity keyspace: {e}"))?;
    revocation::remember(&identity_ks, &withdrawn)
        .await
        .map_err(|e| format!("the withdrawn keys could not be remembered: {e}"))?;
    let report = revocation::purge(&mut held, &withdrawn);
    revocation::alert(&report);
    ctx.secret_store
        .set(&held)
        .await
        .map_err(|e| format!("the secret store could not be written: {e}"))?;
    Ok(())
}

#[cfg(test)]
#[path = "key_pull_tests.rs"]
mod tests;
