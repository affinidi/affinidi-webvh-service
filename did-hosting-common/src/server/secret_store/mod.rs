//! Storage for the service's own key material.
//!
//! Every backend is [`vti_secrets`]' implementation — the same code the VTA and
//! VTC use: OS keyring, AWS Secrets Manager, GCP Secret Manager, Azure Key
//! Vault, HashiCorp Vault, Kubernetes `Secret`, and a test-only plaintext file.
//! This module adds only what is specific to a webvh service:
//!
//! - [`ServerSecrets`], the keys a service holds, and the offline-bootstrap
//!   seed, serialised together as one [`StoredSecrets`] JSON envelope that is
//!   the backend's payload. One entry means one IAM/RBAC grant, and a rotation
//!   that retires a key and installs its replacement is a single write.
//! - [`to_vti_config`], which maps the `[secrets]` config onto
//!   [`vti_secrets::SecretsConfig`] with an explicit backend.
//! - A refusal, not a fallback, when no secure store exists. The default
//!   backend is the OS keyring; a host without one (a headless Linux box with
//!   no Secret Service) is told which secure backends it can use instead.
//!   Plaintext is never chosen implicitly: it needs `backend = "plaintext"`
//!   *and* `confirm_plaintext = true`, and is for tests only.

mod witness_kek;
#[cfg(feature = "setup-wizard")]
pub mod wizard;

pub use witness_kek::{
    KekWriteFailure, WITNESS_KEK_TIMEOUT, WitnessKekStore, create_witness_kek_store,
    witness_kek_location,
};

pub use vti_secrets::SecretBackend;

use std::future::Future;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use vti_secrets::SeedStore;
use vti_secrets::seed_store::PlaintextSeedStore;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::server::vta_setup::{BootstrapSeed, SealedSuite};

use crate::server::config::SecretsConfig;
use crate::server::error::AppError;

pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Server secret key material stored in the secret store.
///
/// All keys are stored as multibase-encoded private keys (Base58BTC with
/// multicodec type prefix), matching the format used by `Secret::from_multibase()`
/// and `Secret::get_private_keymultibase()` in the affinidi-secrets-resolver.
///
/// This encoding is self-describing: the multicodec prefix identifies the key
/// type (Ed25519, X25519, etc.), so a `Secret` can be reconstructed directly
/// via `Secret::from_multibase(key, kid)`.
///
/// Every key is wiped from memory when the value is dropped
/// (`ZeroizeOnDrop`), clones included. Take a field out with `clone()` or
/// `std::mem::take`; it cannot be moved out of the struct.
#[derive(Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct ServerSecrets {
    /// Ed25519 private key for server DID signing (multibase-encoded).
    pub signing_key: String,
    /// X25519 private key for DIDComm key agreement (multibase-encoded).
    pub key_agreement_key: String,
    /// Ed25519 private key for JWT token signing (multibase-encoded).
    pub jwt_signing_key: String,
    /// VTA credential bundle (base64url-encoded) for re-authenticating with VTA.
    #[serde(default)]
    pub vta_credential: Option<String>,
    /// Key material for identity generations that have been retired but whose
    /// grace period has not yet elapsed.
    ///
    /// Peers cache DID documents, so after a key rotation they keep encrypting
    /// to the *old* key-agreement key for a while. Inbound decryption matches
    /// the JWE recipient `kid` against the secrets resolver rather than against
    /// our document, so holding the old secret is exactly what lets those
    /// messages still decrypt. See [`crate::server::identity`].
    ///
    /// **This lives in the same blob as the current keys on purpose.** A
    /// rotation must move the outgoing key here in the *same* write that
    /// installs its replacement: the secret store has no compare-and-swap, so
    /// two separate writes leave a crash window in which the old private key is
    /// gone from the store while peers are still encrypting to it — the precise
    /// failure the retirement window exists to prevent. Modelled on
    /// `vta_credential` (optional, `serde(default)`), not on the bootstrap seed,
    /// whose lifecycle is genuinely independent of these keys.
    ///
    /// Empty is the steady state; `skip_serializing_if` keeps the wire format
    /// byte-identical for deployments that have never rotated.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub retired: Vec<RetiredKeys>,
    /// Every operational and messaging key of the service's identity, each
    /// under the verification-method id its DID document gives it: what a
    /// key assurance level 2 identity holds beyond the pair above (its
    /// hybrid post-quantum keys, its pre-raise keys kept for the overlap).
    ///
    /// The signing key and the key-agreement key are found here **by kid**
    /// — the kid the current DID document names for each
    /// ([`Self::signing_key_for`], [`Self::key_agreement_key_for`]) — and
    /// fall back to `signing_key` / `key_agreement_key`, which a store
    /// written before this field (or by a level-1 setup) holds alone. So a
    /// raise to level 2 changes which key the service signs with by
    /// publishing the document, once the keys are here; and every
    /// key-agreement key here is loaded, so messaging decrypts with any of
    /// them.
    ///
    /// Empty is the level-1 steady state; `skip_serializing_if` keeps the
    /// wire format byte-identical for such a store.
    #[serde(default, skip_serializing_if = "OperatingKeys::is_empty")]
    pub operating_keys: OperatingKeys,
}

/// The role a held key serves for the service's identity (VTI-KEY-072). Only
/// the two a service process may hold (VTI-KEY-114): its `attestation` and
/// `update` keys stay in the VTA, and are never stored here.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
#[non_exhaustive]
pub enum OperatingKeyRole {
    /// Authenticates the service: Trust Tasks, sessions (`authentication`).
    Operational,
    /// Key agreement for encrypted transports (`keyAgreement`).
    Messaging,
}

impl OperatingKeyRole {
    /// The role a key of `key_type` serves when nothing names its role (a
    /// level-1 document, or a key the current document does not list yet).
    pub fn of_key_type(key_type: &vta_sdk::keys::KeyType) -> Self {
        if is_key_agreement_type(key_type) {
            Self::Messaging
        } else {
            Self::Operational
        }
    }
}

/// Whether `key_type` is a key-agreement algorithm (X25519, ML-KEM-1024,
/// the `MLKEM768-X25519` TSP key).
pub fn is_key_agreement_type(key_type: &vta_sdk::keys::KeyType) -> bool {
    use vta_sdk::keys::KeyType;
    matches!(
        key_type,
        KeyType::X25519 | KeyType::MlKem1024 | KeyType::MlKem768X25519
    )
}

/// One key of the service's identity, held under the verification-method id
/// its DID document gives it ([`ServerSecrets::operating_keys`]).
///
/// The private key is wiped from memory when dropped, clones included, and
/// `Debug` never prints it.
#[derive(Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct OperatingKey {
    /// The absolute verification-method id (`did:…#fragment`).
    #[zeroize(skip)]
    pub kid: String,
    /// The role it serves.
    #[zeroize(skip)]
    pub role: OperatingKeyRole,
    /// The algorithm, as the VTA's `keyType` vocabulary spells it: carried
    /// from the bundle, never inferred from the key.
    #[zeroize(skip)]
    pub key_type: vta_sdk::keys::KeyType,
    /// The private key as the VTA's secrets bundle carries it: multibase,
    /// except the `MLKEM768-X25519` seed (base64url, no multicodec).
    pub private: String,
}

impl std::fmt::Debug for OperatingKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OperatingKey")
            .field("kid", &self.kid)
            .field("role", &self.role)
            .field("key_type", &self.key_type)
            .field("private", &"<redacted>")
            .finish()
    }
}

impl OperatingKey {
    /// Whether this is a key-agreement key.
    pub fn is_key_agreement(&self) -> bool {
        is_key_agreement_type(&self.key_type)
    }

    /// The key as a resolver secret under its kid, decoded by its declared
    /// key type (`vta_sdk::did_key::secret_from_entry`, the one decoder every
    /// VTA-bundle consumer shares). An entry whose bytes are not the key
    /// type it declares is refused.
    pub fn to_secret(&self) -> Result<affinidi_tdk::secrets_resolver::secrets::Secret, String> {
        let entry = vta_sdk::did_secrets::SecretEntry {
            key_id: self.kid.clone(),
            key_type: self.key_type.clone(),
            private_key_multibase: self.private.clone(),
        };
        vta_sdk::did_key::secret_from_entry(&entry).map_err(|e| format!("{}: {e}", self.kid))
    }
}

/// The keys of [`ServerSecrets::operating_keys`] (and
/// [`RetiredKeys::operating_keys`]): the ones this build can read, as a
/// `Vec<OperatingKey>` (through `Deref`), and — kept verbatim — any entry it
/// cannot (a key type or role a newer release added).
///
/// An unreadable entry is never used, and never dropped either: writing the
/// secrets back (a rotation, an expiry sweep, an import that keeps the held
/// keys) writes it back as it was, after the readable ones, so a downgrade
/// followed by an upgrade loses no key. Every copy is wiped when dropped,
/// and `Debug` names only how many there are.
#[derive(Clone, Default, Zeroize, ZeroizeOnDrop)]
pub struct OperatingKeys {
    keys: Vec<OperatingKey>,
    unreadable: Vec<Zeroizing<String>>,
}

impl OperatingKeys {
    /// Whether nothing is held, readable or not.
    pub fn is_empty(&self) -> bool {
        self.keys.is_empty() && self.unreadable.is_empty()
    }

    /// How many stored entries this build could not read.
    pub fn unreadable_count(&self) -> usize {
        self.unreadable.len()
    }

    /// Delete every unreadable entry whose stored public key (a
    /// `publicKeyMultibase`, `public_key_multibase` or `public` field)
    /// `revoked` says is revoked. Returns `(deleted, unverifiable)`, the
    /// second counting the entries kept that name no public key, whose
    /// revocation cannot be checked.
    pub fn purge_unreadable(&mut self, revoked: impl Fn(&str) -> bool) -> (usize, usize) {
        let before = self.unreadable.len();
        let mut unverifiable = 0;
        self.unreadable.retain(|raw| {
            let mut value: serde_json::Value = match serde_json::from_str(raw) {
                Ok(value) => value,
                Err(_) => {
                    unverifiable += 1;
                    return true;
                }
            };
            let public = ["publicKeyMultibase", "public_key_multibase", "public"]
                .iter()
                .find_map(|field| value.get(field).and_then(|v| v.as_str()))
                .map(str::to_string);
            wipe_json(&mut value);
            match public {
                Some(public) => !revoked(&public),
                None => {
                    unverifiable += 1;
                    true
                }
            }
        });
        (before - self.unreadable.len(), unverifiable)
    }

    /// Keep `other`'s unreadable entries too (those not already kept).
    pub fn keep_unreadable_of(&mut self, other: &OperatingKeys) {
        for raw in &other.unreadable {
            if !self.unreadable.iter().any(|r| **r == **raw) {
                self.unreadable.push(raw.clone());
            }
        }
    }
}

impl From<Vec<OperatingKey>> for OperatingKeys {
    fn from(keys: Vec<OperatingKey>) -> Self {
        Self {
            keys,
            unreadable: Vec::new(),
        }
    }
}

impl std::ops::Deref for OperatingKeys {
    type Target = Vec<OperatingKey>;
    fn deref(&self) -> &Self::Target {
        &self.keys
    }
}

impl std::ops::DerefMut for OperatingKeys {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.keys
    }
}

impl<'a> IntoIterator for &'a OperatingKeys {
    type Item = &'a OperatingKey;
    type IntoIter = std::slice::Iter<'a, OperatingKey>;
    fn into_iter(self) -> Self::IntoIter {
        self.keys.iter()
    }
}

impl std::fmt::Debug for OperatingKeys {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let mut list = f.debug_list();
        list.entries(self.keys.iter());
        if !self.unreadable.is_empty() {
            list.entry(&format_args!("<{} unreadable>", self.unreadable.len()));
        }
        list.finish()
    }
}

/// Overwrite every string a JSON value holds before it is dropped:
/// `serde_json::Value` does not zeroize, and these values carry private keys.
fn wipe_json(value: &mut serde_json::Value) {
    match value {
        serde_json::Value::String(s) => s.zeroize(),
        serde_json::Value::Array(items) => items.iter_mut().for_each(wipe_json),
        serde_json::Value::Object(map) => {
            map.values_mut().for_each(wipe_json);
        }
        _ => {}
    }
}

impl Serialize for OperatingKeys {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        use serde::ser::{Error, SerializeSeq};
        let mut seq = serializer.serialize_seq(Some(self.keys.len() + self.unreadable.len()))?;
        for key in &self.keys {
            seq.serialize_element(key)?;
        }
        for raw in &self.unreadable {
            let mut value: serde_json::Value =
                serde_json::from_str(raw).map_err(|e| S::Error::custom(e.to_string()))?;
            let written = seq.serialize_element(&value);
            wipe_json(&mut value);
            written?;
        }
        seq.end()
    }
}

impl<'de> Deserialize<'de> for OperatingKeys {
    /// Reads every entry it can; an entry whose key type or role this build
    /// does not know is kept verbatim (with a warning naming the kid, never
    /// the key), not used.
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = Vec::<serde_json::Value>::deserialize(deserializer)?;
        let mut out = Self::default();
        for mut value in raw {
            match OperatingKey::deserialize(&value) {
                Ok(key) => out.keys.push(key),
                Err(e) => {
                    let kid = value
                        .get("kid")
                        .and_then(|k| k.as_str())
                        .unwrap_or("<no kid>")
                        .to_string();
                    tracing::warn!(
                        kid = %kid,
                        "a stored key this build cannot read is kept, unused: {e}"
                    );
                    out.unreadable.push(Zeroizing::new(
                        serde_json::to_string(&value).map_err(serde::de::Error::custom)?,
                    ));
                }
            }
            wipe_json(&mut value);
        }
        Ok(out)
    }
}

impl ServerSecrets {
    /// The private key (multibase) the service signs with under `kid`: the
    /// held Ed25519 key with that kid, else the legacy `signing_key`. Either
    /// is then held to the key the DID document lists under `kid`
    /// (`identity::signing_secret_matches`), so a fallback that is not that
    /// key refuses rather than signs. Only Ed25519 signs Trust Tasks.
    pub fn signing_key_for(&self, kid: &str) -> &str {
        self.operating_keys
            .iter()
            .find(|k| k.kid == kid && k.key_type == vta_sdk::keys::KeyType::Ed25519)
            .map_or(self.signing_key.as_str(), |k| k.private.as_str())
    }

    /// The private key (multibase) the service decrypts with under `kid`:
    /// the held X25519 key with that kid, else the legacy
    /// `key_agreement_key`.
    pub fn key_agreement_key_for(&self, kid: &str) -> &str {
        self.operating_keys
            .iter()
            .find(|k| k.kid == kid && k.key_type == vta_sdk::keys::KeyType::X25519)
            .map_or(self.key_agreement_key.as_str(), |k| k.private.as_str())
    }
}

/// Key material for one retired identity generation, tagged with the key IDs
/// the DID document gave it.
///
/// Keyed by `kid` rather than by generation id: the kid is what a `Secret` must
/// be tagged with to be found during unpack, it is self-describing, and it
/// avoids having to agree with a generation id that is assigned later, on a
/// different write, in a different store.
///
/// Wiped from memory when dropped, like [`ServerSecrets`].
#[derive(Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct RetiredKeys {
    /// The `keyAgreement` verification-method id this generation's DID document
    /// advertised. Inbound JWEs from peers with a stale document are addressed
    /// to this.
    pub ka_kid: String,
    /// X25519 private key for DIDComm key agreement (multibase-encoded).
    pub key_agreement_key: String,
    /// The `authentication` verification-method id. Inert for DIDComm (the
    /// outbound path does not sign), retained so a generation is fully
    /// reconstructible.
    pub signing_kid: String,
    /// Ed25519 private key for DID signing (multibase-encoded).
    pub signing_key: String,
    /// The generation's other key-agreement keys (its ML-KEM keys, say),
    /// under their own kids: decrypted with until the generation expires,
    /// like `key_agreement_key`. Empty for a generation that held none.
    #[serde(default, skip_serializing_if = "OperatingKeys::is_empty")]
    pub operating_keys: OperatingKeys,
    /// When set, the Unix second after which the entry is dropped even
    /// though no generation names it: keys an import replaced offline (its
    /// generation is reconciled in place at the next start, so no generation
    /// expires them). `None` — every entry a rotation retires — lives as long
    /// as the generation that names it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<u64>,
}

impl std::fmt::Debug for RetiredKeys {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RetiredKeys")
            .field("ka_kid", &self.ka_kid)
            .field("key_agreement_key", &"<redacted>")
            .field("signing_kid", &self.signing_kid)
            .field("signing_key", &"<redacted>")
            .field("operating_keys", &self.operating_keys)
            .field("expires_at", &self.expires_at)
            .finish()
    }
}

// `Debug` is implemented manually to redact key material — derived `Debug`
// would print private keys verbatim if a caller ever wrote `tracing::debug!(?secrets)`.
impl std::fmt::Debug for ServerSecrets {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ServerSecrets")
            .field("signing_key", &"<redacted>")
            .field("key_agreement_key", &"<redacted>")
            .field("jwt_signing_key", &"<redacted>")
            .field(
                "vta_credential",
                &self.vta_credential.as_ref().map(|_| "<redacted>"),
            )
            .field("retired", &self.retired)
            .field("operating_keys", &self.operating_keys)
            .finish()
    }
}

/// The payload every backend stores: the long-lived [`ServerSecrets`] and the
/// short-lived offline-bootstrap seed, in **one** entry.
///
/// One entry means one IAM/RBAC grant covers both, and one write moves both.
/// Both fields are optional: phase 1 of the offline-bootstrap wizard writes
/// only the seed (before any signing keys exist), and phase 2 clears it.
///
/// Wire format (the backend stores these bytes; most hex-encode them):
/// ```json
/// { "secrets": { ... } | absent, "bootstrap_seed": "base64url..." | absent,
///   "bootstrap_seed_version": 1 | 2 | absent }
/// ```
///
/// `bootstrap_seed_version` is the sealed-transfer version the seed's request
/// asked for. It is absent only beside a seed an older build wrote.
///
/// The keys and the seed are wiped from memory when the value is dropped.
#[derive(Default, Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct StoredSecrets {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub secrets: Option<ServerSecrets>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bootstrap_seed: Option<String>,
    /// The sealed-transfer version (1 or 2) the request `bootstrap_seed`
    /// belongs to asked for. Written and cleared with the seed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[zeroize(skip)]
    pub bootstrap_seed_version: Option<u8>,
    /// Members this release does not know, kept as they were so that writing
    /// the envelope (a rotation, an expiry sweep) never drops what a newer
    /// release stored in it.
    #[serde(flatten)]
    #[zeroize(skip)]
    pub other: serde_json::Map<String, serde_json::Value>,
}

// `bootstrap_seed` is base64 of a 32-byte HPKE seed used to open sealed VTA
// bundles, so it is secret material. The inner `ServerSecrets` redacts itself.
impl std::fmt::Debug for StoredSecrets {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StoredSecrets")
            .field("secrets", &self.secrets)
            .field(
                "bootstrap_seed",
                &self.bootstrap_seed.as_ref().map(|_| "<redacted>"),
            )
            .field("bootstrap_seed_version", &self.bootstrap_seed_version)
            // Unknown members may be secret too: names only.
            .field("other", &self.other.keys().collect::<Vec<_>>())
            .finish()
    }
}

impl StoredSecrets {
    fn from_bytes(bytes: &[u8]) -> Result<Self, AppError> {
        serde_json::from_slice(bytes).map_err(|e| {
            AppError::SecretStore(format!(
                "the stored secrets envelope is not valid JSON: {e}"
            ))
        })
    }

    /// The serialised envelope, wiped from memory once written.
    fn to_bytes(&self) -> Result<Zeroizing<Vec<u8>>, AppError> {
        serde_json::to_vec(self)
            .map(Zeroizing::new)
            .map_err(|e| AppError::SecretStore(format!("failed to serialise secrets: {e}")))
    }

    fn encode_seed(seed: &[u8; 32]) -> String {
        use base64::Engine;
        use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64;
        B64.encode(seed)
    }

    fn decode_seed(b64: &str) -> Result<[u8; 32], AppError> {
        use base64::Engine;
        use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64;
        let bytes = B64.decode(b64.trim().as_bytes()).map_err(|e| {
            AppError::SecretStore(format!("failed to base64-decode bootstrap seed: {e}"))
        })?;
        bytes.as_slice().try_into().map_err(|_| {
            AppError::SecretStore(format!(
                "bootstrap seed has {} bytes, expected 32",
                bytes.len()
            ))
        })
    }
}

pub trait SecretStore: Send + Sync {
    fn get(&self) -> BoxFuture<'_, Result<Option<ServerSecrets>, AppError>>;
    fn set(&self, secrets: &ServerSecrets) -> BoxFuture<'_, Result<(), AppError>>;

    /// Whether the store can be written to and gives back what it was given,
    /// without changing anything it holds. Setup asks before there are keys
    /// that only it has. A store that cannot tell answers for reading alone.
    fn check_writable(&self) -> BoxFuture<'_, Result<(), AppError>> {
        Box::pin(async move { self.get().await.map(|_| ()) })
    }

    /// Read the persisted offline-bootstrap ephemeral seed, and the suite
    /// its request asked for, if any.
    ///
    /// Returns `None` when no seed has been stored — the typical state
    /// at runtime, since the seed is short-lived (set during phase 1,
    /// consumed and cleared at phase 2). The suite is `None` only beside a
    /// seed an older build stored; a version this build does not know is
    /// an error, never a guess.
    fn get_bootstrap_seed(&self) -> BoxFuture<'_, Result<Option<BootstrapSeed>, AppError>>;

    /// Persist the offline-bootstrap ephemeral seed and the suite its
    /// request asked for, in one write.
    ///
    /// Called by phase 1 of the offline-bootstrap wizard; the seed is the
    /// receiver-side secret (X25519 for v1, X-Wing for v2) needed to open
    /// the sealed response in phase 2, which opens under `suite` only.
    fn set_bootstrap_seed(
        &self,
        seed: &[u8; 32],
        suite: SealedSuite,
    ) -> BoxFuture<'_, Result<(), AppError>>;

    /// Remove the persisted offline-bootstrap ephemeral seed.
    ///
    /// Called by phase 2 once the sealed response has been opened
    /// successfully.  No-op if no seed is stored.
    fn clear_bootstrap_seed(&self) -> BoxFuture<'_, Result<(), AppError>>;
}

/// Longest an envelope update waits for another update of the same entry in
/// this process to finish before it gives up.
pub const ENVELOPE_UPDATE_WAIT: Duration = Duration::from_secs(60);

/// Bound on one backend read or write made by an envelope update. The cloud
/// and Vault backends are network calls; an update holds its entry's write
/// slot for at most twice this.
pub const ENVELOPE_IO_TIMEOUT: Duration = Duration::from_secs(20);

/// The write slot of each envelope entry in this process, by
/// [`envelope_location`]. A store is rebuilt wherever it is needed (the
/// identity sweep does so every minute), so the slot belongs to the entry,
/// not to one store value. Holds one slot per entry a process has written,
/// which is a handful.
fn envelope_write_slot(location: &str) -> Arc<tokio::sync::Mutex<()>> {
    static SLOTS: std::sync::OnceLock<
        std::sync::Mutex<std::collections::HashMap<String, Arc<tokio::sync::Mutex<()>>>>,
    > = std::sync::OnceLock::new();
    SLOTS
        .get_or_init(Default::default)
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .entry(location.to_owned())
        .or_default()
        .clone()
}

/// Where the service envelope is kept for `secrets`: the entry an operator
/// grants access to, backs up or restores, and the key of its write slot.
pub fn envelope_location(secrets: &SecretsConfig, config_path: &Path) -> String {
    let named = |n: &Option<String>| n.as_deref().unwrap_or("").to_string();
    match resolve_backend(secrets) {
        SecretBackend::Keyring => format!(
            "OS keyring service \"{}\", account \"{KEYRING_USER}\"",
            secrets.keyring_service
        ),
        SecretBackend::Aws => format!("AWS secret \"{}\"", named(&secrets.aws_secret_name)),
        SecretBackend::Gcp => format!("GCP secret \"{}\"", named(&secrets.gcp_secret_name)),
        SecretBackend::Azure => format!(
            "Azure Key Vault secret \"{}\"",
            named(&secrets.azure_secret_name)
        ),
        SecretBackend::Vault => format!("Vault path \"{}\"", named(&secrets.vault_secret_path)),
        SecretBackend::Kubernetes => {
            format!("Kubernetes Secret \"{}\"", named(&secrets.k8s_secret_name))
        }
        SecretBackend::Plaintext => format!("file {}", plaintext_path(config_path).display()),
        other => format!("backend {other:?}"),
    }
}

/// The envelope member [`SecretStore::check_writable`] stores for a moment.
const WRITE_CHECK_MEMBER: &str = "write_check";

/// How long after its write the check still begins another read, and the pause
/// between two reads. With one read's I/O timeout, about 30 seconds in all.
const WRITE_CHECK_WAIT: Duration = Duration::from_secs(10);
const WRITE_CHECK_PAUSE: Duration = Duration::from_secs(1);

/// A [`SecretStore`] over any `vti-secrets` backend: the [`StoredSecrets`]
/// envelope is the backend's payload.
///
/// Every write is a read-modify-write of the whole envelope ([`Self::update`]).
/// Updates of one entry in this process take turns through the entry's write
/// slot, so a rotation writing `secrets` and a phase writing or clearing the
/// bootstrap seed cannot overwrite each other with a stale envelope. The
/// backends offer no compare-and-swap, so this does not order writers in
/// different processes; those are the setup CLI and the running service,
/// which an operator does not run against one entry at once.
struct EnvelopeStore {
    inner: Box<dyn SeedStore>,
    location: String,
    slot: Arc<tokio::sync::Mutex<()>>,
    wait: Duration,
    io_timeout: Duration,
}

impl EnvelopeStore {
    fn new(inner: Box<dyn SeedStore>, location: String) -> Self {
        Self {
            inner,
            slot: envelope_write_slot(&location),
            location,
            wait: ENVELOPE_UPDATE_WAIT,
            io_timeout: ENVELOPE_IO_TIMEOUT,
        }
    }

    async fn load(&self) -> Result<StoredSecrets, AppError> {
        match self.inner.get().await.map_err(from_vti)? {
            Some(bytes) => StoredSecrets::from_bytes(&Zeroizing::new(bytes)),
            None => Ok(StoredSecrets::default()),
        }
    }

    /// Read the envelope, apply `change`, and write it back if `change` says
    /// it changed anything, as one step with respect to every other update
    /// of this entry in this process.
    ///
    /// The write slot is held across the backend read and write: without a
    /// compare-and-swap on the backend, that is what makes the step atomic.
    /// Both calls are bounded by the I/O timeout, so the slot is never held
    /// for longer than twice it, and a waiter gives up after the update wait
    /// rather than queueing behind a wedged backend. Either timeout is an
    /// error; nothing is written on a failed or timed-out read.
    async fn update(
        &self,
        change: impl FnOnce(&mut StoredSecrets) -> bool + Send,
    ) -> Result<(), AppError> {
        let _turn = tokio::time::timeout(self.wait, self.slot.lock())
            .await
            .map_err(|_| self.timed_out("waiting for another update of", self.wait))?;
        let mut env = self.read_bounded().await?;
        if !change(&mut env) {
            return Ok(());
        }
        self.write_bounded(&env).await
    }

    /// [`Self::load`], for at most the I/O timeout.
    async fn read_bounded(&self) -> Result<StoredSecrets, AppError> {
        tokio::time::timeout(self.io_timeout, self.load())
            .await
            .map_err(|_| self.timed_out("reading", self.io_timeout))?
    }

    /// Write the envelope, for at most the I/O timeout.
    async fn write_bounded(&self, env: &StoredSecrets) -> Result<(), AppError> {
        let bytes = env.to_bytes()?;
        tokio::time::timeout(self.io_timeout, self.inner.set(&bytes))
            .await
            .map_err(|_| self.timed_out("writing", self.io_timeout))?
            .map_err(from_vti)
    }

    /// [`SecretStore::check_writable`]: store a mark beside what the envelope
    /// holds, read it back, and take it away again. The entry itself is
    /// tested, since a credential may be allowed to write that one only. An
    /// entry that did not exist is left as an empty envelope, which reads as
    /// no keys: not every backend can delete one.
    ///
    /// A cloud store may answer with the older version for a moment after a
    /// write, so the mark is waited for.
    async fn write_and_read_back(&self) -> Result<(), AppError> {
        let _turn = tokio::time::timeout(self.wait, self.slot.lock())
            .await
            .map_err(|_| self.timed_out("waiting for another update of", self.wait))?;
        let mut env = self.read_bounded().await?;
        let mark = serde_json::Value::String(uuid::Uuid::new_v4().to_string());
        env.other.insert(WRITE_CHECK_MEMBER.into(), mark.clone());
        self.write_bounded(&env).await?;
        let written = tokio::time::Instant::now();
        loop {
            let read = self.read_bounded().await;
            if let Ok(stored) = &read
                && stored.other.get(WRITE_CHECK_MEMBER) == Some(&mark)
            {
                // The mark comes out of what is stored now, with anything
                // another process has written meanwhile.
                env = read?;
                env.other.remove(WRITE_CHECK_MEMBER);
                return self.write_bounded(&env).await;
            }
            if written.elapsed() >= WRITE_CHECK_WAIT {
                // Nothing is written back: the mark may be missing because
                // another process has stored something else.
                read?;
                return Err(AppError::SecretStore(format!(
                    "{} did not give back what was stored there {}s before",
                    self.location,
                    written.elapsed().as_secs()
                )));
            }
            tokio::time::sleep(WRITE_CHECK_PAUSE).await;
        }
    }

    fn timed_out(&self, what: &str, after: Duration) -> AppError {
        AppError::SecretStore(format!(
            "timed out after {}s {what} the secrets envelope at {}",
            after.as_secs(),
            self.location
        ))
    }
}

impl SecretStore for EnvelopeStore {
    fn get(&self) -> BoxFuture<'_, Result<Option<ServerSecrets>, AppError>> {
        Box::pin(async move { Ok(self.load().await?.secrets.take()) })
    }

    fn check_writable(&self) -> BoxFuture<'_, Result<(), AppError>> {
        Box::pin(self.write_and_read_back())
    }

    fn set(&self, secrets: &ServerSecrets) -> BoxFuture<'_, Result<(), AppError>> {
        let secrets = secrets.clone();
        Box::pin(async move {
            self.update(|env| {
                env.secrets = Some(secrets);
                true
            })
            .await
        })
    }

    fn get_bootstrap_seed(&self) -> BoxFuture<'_, Result<Option<BootstrapSeed>, AppError>> {
        Box::pin(async move {
            let env = self.load().await?;
            let Some(encoded) = env.bootstrap_seed.as_deref() else {
                return Ok(None);
            };
            let seed = StoredSecrets::decode_seed(encoded)?;
            let suite = env
                .bootstrap_seed_version
                .map(|v| {
                    SealedSuite::from_version(v).ok_or_else(|| {
                        AppError::SecretStore(format!(
                            "bootstrap seed was stored for sealed-transfer version {v}, \
                             which this build cannot open"
                        ))
                    })
                })
                .transpose()?;
            Ok(Some(BootstrapSeed::new(seed, suite)))
        })
    }

    fn set_bootstrap_seed(
        &self,
        seed: &[u8; 32],
        suite: SealedSuite,
    ) -> BoxFuture<'_, Result<(), AppError>> {
        let encoded = StoredSecrets::encode_seed(seed);
        Box::pin(async move {
            self.update(|env| {
                env.bootstrap_seed = Some(encoded);
                env.bootstrap_seed_version = Some(suite.version());
                true
            })
            .await
        })
    }

    fn clear_bootstrap_seed(&self) -> BoxFuture<'_, Result<(), AppError>> {
        Box::pin(async move {
            self.update(|env| {
                let had_version = env.bootstrap_seed_version.take().is_some();
                env.bootstrap_seed.take().is_some() || had_version
            })
            .await
        })
    }
}

/// `vti-secrets` reports errors in `vti-common`'s `AppError`; keep the
/// config-vs-store distinction when bringing them into this crate's.
pub(crate) fn from_vti(e: vti_common::error::AppError) -> AppError {
    match e {
        vti_common::error::AppError::Config(msg) => AppError::Config(msg),
        other => AppError::SecretStore(other.to_string()),
    }
}

/// The keyring entry (`user`) that holds the envelope, under
/// `secrets.keyring_service`.
pub(crate) const KEYRING_USER: &str = "server_secrets";

/// Which backend `secrets` selects.
///
/// `secrets.backend`, when set, wins outright. Otherwise the backend is the one
/// whose selector field is set — AWS (`aws_secret_name`) → GCP
/// (`gcp_secret_name`) → Azure (`azure_secret_name`) → Vault (`vault_addr`) →
/// Kubernetes (`k8s_secret_name`) — and failing all of those, the OS keyring.
/// Plaintext is never selected implicitly.
pub fn resolve_backend(secrets: &SecretsConfig) -> SecretBackend {
    if let Some(b) = secrets.backend {
        return b;
    }
    if secrets.aws_secret_name.is_some() {
        SecretBackend::Aws
    } else if secrets.gcp_secret_name.is_some() {
        SecretBackend::Gcp
    } else if secrets.azure_secret_name.is_some() {
        SecretBackend::Azure
    } else if secrets.vault_addr.is_some() {
        SecretBackend::Vault
    } else if secrets.k8s_secret_name.is_some() {
        SecretBackend::Kubernetes
    } else {
        SecretBackend::Keyring
    }
}

/// Returns `true` when `secrets` selects the (test-only) plaintext backend.
pub fn is_plaintext_backend(secrets: &SecretsConfig) -> bool {
    resolve_backend(secrets) == SecretBackend::Plaintext
}

/// Human-readable name of the backend `secrets` selects.
pub fn backend_label(secrets: &SecretsConfig) -> &'static str {
    match resolve_backend(secrets) {
        SecretBackend::Keyring => "OS keyring",
        SecretBackend::Aws => "AWS Secrets Manager",
        SecretBackend::Gcp => "GCP Secret Manager",
        SecretBackend::Azure => "Azure Key Vault",
        SecretBackend::Vault => "HashiCorp Vault",
        SecretBackend::Kubernetes => "Kubernetes Secret",
        SecretBackend::Plaintext => "Plaintext file",
        SecretBackend::ConfigSeed => "config_seed (unsupported)",
        // `vti_secrets::SecretBackend` is `#[non_exhaustive]`; a backend added
        // there (`encrypted_file`, so far) has no `[secrets]` surface here.
        _ => "unsupported backend",
    }
}

fn required(value: &Option<String>, backend: &str, field: &str) -> Result<String, AppError> {
    value.clone().ok_or_else(|| {
        AppError::Config(format!(
            "secrets backend '{backend}' requires secrets.{field}"
        ))
    })
}

/// Map the `[secrets]` config onto [`vti_secrets::SecretsConfig`].
///
/// The result always names its backend explicitly, so a stray selector field
/// left over from another backend can never redirect the keys. Only the
/// selected backend's fields are copied. Fails when a required field is
/// missing, when plaintext is selected without `confirm_plaintext`, or when
/// `config_seed` is selected (it would put private keys in `config.toml`).
pub fn to_vti_config(secrets: &SecretsConfig) -> Result<vti_secrets::SecretsConfig, AppError> {
    let backend = resolve_backend(secrets);
    let mut out = vti_secrets::SecretsConfig::default();
    out.backend = Some(backend);
    // A store is built per operation and read once, so an in-memory cache
    // would never be hit; keep reads direct.
    out.cache_ttl_secs = 0;
    match backend {
        SecretBackend::Keyring => {
            out.keyring_service = secrets.keyring_service.clone();
        }
        SecretBackend::Aws => {
            out.aws_secret_name = Some(required(
                &secrets.aws_secret_name,
                "aws",
                "aws_secret_name",
            )?);
            out.aws_region = secrets.aws_region.clone();
        }
        SecretBackend::Gcp => {
            out.gcp_secret_name = Some(required(
                &secrets.gcp_secret_name,
                "gcp",
                "gcp_secret_name",
            )?);
            out.gcp_project = Some(required(&secrets.gcp_project, "gcp", "gcp_project")?);
        }
        SecretBackend::Azure => {
            out.azure_vault_url = Some(required(
                &secrets.azure_vault_url,
                "azure",
                "azure_vault_url",
            )?);
            out.azure_secret_name = Some(required(
                &secrets.azure_secret_name,
                "azure",
                "azure_secret_name",
            )?);
        }
        SecretBackend::Vault => {
            out.vault_addr = Some(required(&secrets.vault_addr, "vault", "vault_addr")?);
            out.vault_secret_path = Some(required(
                &secrets.vault_secret_path,
                "vault",
                "vault_secret_path",
            )?);
            out.vault_kv_mount = secrets.vault_kv_mount.clone();
            out.vault_secret_key = secrets.vault_secret_key.clone();
            out.vault_namespace = secrets.vault_namespace.clone();
            out.vault_auth_method = secrets.vault_auth_method.clone();
            out.vault_k8s_role = secrets.vault_k8s_role.clone();
            out.vault_k8s_mount = secrets.vault_k8s_mount.clone();
            out.vault_k8s_jwt_path = secrets.vault_k8s_jwt_path.clone();
            out.vault_token = secrets.vault_token.clone();
            out.vault_approle_role_id = secrets.vault_approle_role_id.clone();
            out.vault_approle_secret_id = secrets.vault_approle_secret_id.clone();
            out.vault_approle_mount = secrets.vault_approle_mount.clone();
            out.vault_skip_verify = secrets.vault_skip_verify;
        }
        SecretBackend::Kubernetes => {
            out.k8s_secret_name = Some(required(
                &secrets.k8s_secret_name,
                "kubernetes",
                "k8s_secret_name",
            )?);
            out.k8s_namespace = secrets.k8s_namespace.clone();
            out.k8s_secret_key = secrets.k8s_secret_key.clone();
        }
        SecretBackend::Plaintext => {
            if !secrets.confirm_plaintext {
                return Err(AppError::Config(
                    "secrets.backend = \"plaintext\" stores the service's private keys in a \
                     clear-text file and is for tests only. Set secrets.confirm_plaintext = true \
                     to accept that, or choose a secure backend."
                        .into(),
                ));
            }
            out.allow_plaintext = true;
        }
        SecretBackend::ConfigSeed => {
            return Err(AppError::Config(
                "secrets.backend = \"config_seed\" is not supported: it would put the \
                 service's private keys in config.toml. Choose a secure backend."
                    .into(),
            ));
        }
        // `encrypted_file`, and anything `vti_secrets` adds later: there is no
        // `[secrets]` field to configure it from, so refuse rather than hand
        // the store a backend with none of its settings.
        other => {
            return Err(AppError::Config(format!(
                "secrets.backend = {other:?} is not supported by this service. Choose one of \
                 keyring, aws, gcp, azure, vault, kubernetes."
            )));
        }
    }
    Ok(out)
}

/// The refusal a host without a secure store gets, naming what it can use.
pub(crate) fn no_secure_store(reason: &str) -> AppError {
    AppError::SecretStore(format!(
        "no secure secret store is available on this host: {reason}\n\
         \n\
         The service will not fall back to keeping its private keys in clear text. \
         Configure one of these in [secrets] (or [secrets] backend in a setup recipe):\n\
         \x20 - vault:    HashiCorp Vault KV v2 (vault_addr, vault_secret_path)\n\
         \x20 - k8s:      a Kubernetes Secret (k8s_secret_name)\n\
         \x20 - aws:      AWS Secrets Manager, KMS-encrypted (aws_secret_name)\n\
         \x20 - gcp:      GCP Secret Manager (gcp_project, gcp_secret_name)\n\
         \x20 - azure:    Azure Key Vault (azure_vault_url, azure_secret_name)\n\
         \x20 - keyring:  the OS credential store: macOS Keychain, Windows Credential \
         Manager, or on Linux a Secret Service provider (gnome-keyring, KWallet, \
         KeePassXC) on a reachable D-Bus session\n\
         Each needs its cargo feature (vault-secrets, k8s-secrets, aws-secrets, \
         gcp-secrets, azure-secrets, keyring). For tests only, backend = \"plaintext\" \
         with confirm_plaintext = true keeps the keys in a clear-text file."
    ))
}

/// Refuse unless the OS credential store can be opened, via `install` (the
/// platform-store registration). Split out so the refusal is testable on a
/// host that does have a keychain.
#[allow(dead_code)] // unused when the `keyring` feature is off
fn keyring_gate(install: impl FnOnce() -> Result<(), String>) -> Result<(), AppError> {
    install().map_err(|e| {
        no_secure_store(&format!(
            "the OS credential store (the default secrets backend) cannot be opened: {e}"
        ))
    })
}

/// Register the platform credential store once per process. A failure is not
/// cached, so a store that comes up later (D-Bus at boot) is picked up.
#[cfg(feature = "keyring")]
pub(crate) fn ensure_keyring() -> Result<(), AppError> {
    static REGISTERED: std::sync::OnceLock<()> = std::sync::OnceLock::new();
    if REGISTERED.get().is_some() {
        return Ok(());
    }
    keyring_gate(|| vta_sdk::keyring_init::install_default_store().map_err(|e| e.to_string()))?;
    let _ = REGISTERED.set(());
    Ok(())
}

/// Where the plaintext backend keeps its file: beside the config file, named
/// after it (`config.toml` → `config.secrets.plaintext`), so services sharing a
/// directory do not share keys.
pub fn plaintext_path(config_path: &Path) -> PathBuf {
    plaintext_path_named(config_path, "secrets")
}

/// `config.toml` → `config.<what>.plaintext`, beside the config.
pub(crate) fn plaintext_path_named(config_path: &Path, what: &str) -> PathBuf {
    let dir = config_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let stem = config_path
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("config");
    dir.join(format!("{stem}.{what}.plaintext"))
}

/// Whether this is the process's first plaintext store on `path`. The store is
/// rebuilt wherever it is needed (the identity sweep does so every minute), so
/// its warning is logged once per file rather than on every build.
pub(crate) fn first_plaintext_open(path: &Path) -> bool {
    static WARNED: std::sync::OnceLock<std::sync::Mutex<std::collections::HashSet<PathBuf>>> =
        std::sync::OnceLock::new();
    WARNED
        .get_or_init(Default::default)
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .insert(path.to_path_buf())
}

/// Build the secret store `secrets` selects (see [`resolve_backend`]).
///
/// `config_path` is consulted only by the plaintext backend, whose file sits
/// beside the config (see [`plaintext_path`]).
///
/// Fails closed: a backend this binary was built without, a missing required
/// field, or an OS keyring that cannot be opened is an error listing the secure
/// backends — never a silent fall-through to a weaker store.
pub fn create_secret_store(
    secrets: &SecretsConfig,
    config_path: &Path,
) -> Result<Box<dyn SecretStore>, AppError> {
    let vti = to_vti_config(secrets)?;
    let inner: Box<dyn SeedStore> = match resolve_backend(secrets) {
        SecretBackend::Keyring => keyring_store(&vti)?,
        SecretBackend::Plaintext => {
            let path = plaintext_path(config_path);
            if first_plaintext_open(&path) {
                tracing::warn!(
                    path = %path.display(),
                    "secrets are stored in a PLAINTEXT file — for tests only, never production"
                );
            }
            let dir = path.parent().unwrap_or_else(|| Path::new("."));
            let name = path
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("config.secrets.plaintext");
            Box::new(PlaintextSeedStore::with_filename(dir, name))
        }
        // Cloud / Vault / Kubernetes: vti-secrets' factory builds them, and
        // refuses one this binary was compiled without.
        _ => vti_secrets::create_seed_store(&vti, Path::new(".")).map_err(from_vti)?,
    };
    Ok(Box::new(EnvelopeStore::new(
        inner,
        envelope_location(secrets, config_path),
    )))
}

fn keyring_store(vti: &vti_secrets::SecretsConfig) -> Result<Box<dyn SeedStore>, AppError> {
    keyring_store_for(vti, KEYRING_USER)
}

#[cfg(feature = "keyring")]
pub(crate) fn keyring_store_for(
    vti: &vti_secrets::SecretsConfig,
    user: &str,
) -> Result<Box<dyn SeedStore>, AppError> {
    ensure_keyring()?;
    Ok(Box::new(vti_secrets::seed_store::KeyringSeedStore::new(
        vti.keyring_service.clone(),
        user,
    )))
}

#[cfg(not(feature = "keyring"))]
pub(crate) fn keyring_store_for(
    _vti: &vti_secrets::SecretsConfig,
    _user: &str,
) -> Result<Box<dyn SeedStore>, AppError> {
    Err(no_secure_store(
        "no backend is configured, and the default (the OS keyring) is not compiled \
         into this binary",
    ))
}

#[cfg(test)]
mod tests;
