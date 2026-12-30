//! `[vta]` and `[identity]`: the parent VTA connection, and how the
//! service's own identity is produced and rotated.

use serde::{Deserialize, Serialize};

use super::hosting::{GracePeriod, deserialize_grace_in};
use crate::server::hold::{KeyHold, check_hold, hold_secs};

/// VTA (Verifiable Trust Architecture) connection configuration.
///
/// Used by services that integrate with a VTA for key management and DID operations.
#[derive(Debug, Default, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct VtaConfig {
    /// VTA REST URL for remote key management
    pub url: Option<String>,
    /// VTA DID for DIDComm communication
    pub did: Option<String>,
    /// VTA context ID for this service's keys
    pub context_id: Option<String>,
}

/// How the service obtains its own operating identity (signing key, KA key, DID).
///
/// `Vta` (the default) means a parent VTA provisions and rotates the service's
/// own keys at setup time. `SelfManaged` means the service generates its own
/// keys and self-hosts a `did:webvh` identifier with no parent VTA — a
/// daemon-only mode in v1. See `docs/archive/self-managed-mode-spec.md`.
#[derive(Debug, Default, Clone, Copy, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum IdentityMode {
    #[default]
    Vta,
    SelfManaged,
}

/// Identity configuration — selects how the service's own keys and DID are
/// produced, and how long a superseded identity keeps being honoured.
#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct IdentityConfig {
    #[serde(default)]
    pub mode: IdentityMode,

    /// How long a superseded identity generation stays decryptable after the
    /// DID document is updated. Format: duration string (`"1h"`, `"30m"`,
    /// `"7d"`); `"0"` retires immediately.
    ///
    /// This exists because peers cache DID documents. After a key rotation they
    /// keep encrypting to the *old* key-agreement key until their cache
    /// expires, and a mediator may hold what they sent for days more; those
    /// messages only decrypt while we still hold the old secret. Left out,
    /// the window covers both ([`crate::server::hold`]): eight days for a
    /// service with a mediator, one without, longer if the DID's own `ttl`
    /// is, up to thirty days. Set, it is exactly this long, up to ninety days
    /// ([`crate::server::hold::MAX_HOLD_SECS`]); a longer one is refused.
    ///
    /// Setting `"0"` is the right choice for a **compromised** key — you want
    /// the old key to stop being honoured at once and you accept that in-flight
    /// messages addressed to it will fail.
    ///
    /// Parsed when the config is loaded: a value that is not a duration
    /// stops the service at startup, naming this key.
    #[serde(
        default,
        deserialize_with = "deserialize_rotation_grace_period",
        skip_serializing_if = "Option::is_none"
    )]
    pub rotation_grace_period: Option<GracePeriod>,

    /// Self-managed mode only: when the service's own DID document lacks the
    /// `SignInPortal` or `TrustTaskHTTPS` service that wallet sign-in needs
    /// (a DID minted before they existed), publish a new DID log version that
    /// adds the missing entries, derived from `public_url`. Additive only:
    /// nothing already in the document is changed, and an entry that is
    /// present but wrong is reported, never replaced. On by default; `false`
    /// leaves the document alone and only warns. A VTA-provisioned DID is
    /// never changed here: its VTA holds the log and publishes it.
    #[serde(default = "default_true")]
    pub auto_publish_sign_in_services: bool,

    /// `[identity.key_pull]`: fetching the service's own keys from its VTA at
    /// runtime (`vta/contexts/secrets`, 2.0 sealed whenever the VTA serves
    /// it) when its DID document lists keys it does not hold
    /// ([`crate::server::key_pull`]).
    #[serde(default)]
    pub key_pull: KeyPullConfig,
}

/// `[identity.key_pull]`: when, and how hard, the service asks its VTA for
/// the keys its DID document lists and it does not hold.
///
/// On by default, but it does anything only when the service holds a VTA
/// credential (`ServerSecrets::vta_credential`, written by online setup or
/// `import-secrets --vta-credential`) and `[vta] context_id` is set: the
/// credential is the context-scoped admin the VTA releases the context's
/// keys to. Version 2.0 of the task, asked whenever the VTA serves it, seals
/// the keys to a fresh ML-KEM-1024 key, so a hybrid key set is pulled too.
/// Version 1.0 carries keys in the clear inside the authenticated channel, so
/// it is asked only for a classical-only DID document of a VTA serving no
/// 2.0, and a 1.0 bundle holding any post-quantum private key is refused
/// whole: against such a VTA those are imported offline with `import-sealed`.
#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct KeyPullConfig {
    /// Whether the runtime pull runs at all.
    #[serde(default = "default_true")]
    pub enabled: bool,
    /// Also fetch every this many seconds, whatever a reload saw; `0` (the
    /// default) fetches only when a reload finds keys it does not hold.
    #[serde(default)]
    pub interval_secs: u64,
    /// How long one fetch may take, connection included, before it is
    /// abandoned and counted as a failed attempt.
    #[serde(default = "default_key_pull_timeout")]
    pub timeout_secs: u64,
    /// Failed attempts after which the pull stops asking for the same
    /// missing keys, until a reload finds a different set missing. Not a limit
    /// while the VTA refuses the keys and has not said whether that is a
    /// withdrawal: that is asked until it is settled.
    #[serde(default = "default_key_pull_attempts")]
    pub max_attempts: u32,
    /// The wait after the first failed attempt; doubled after each further
    /// one, up to `backoff_max_secs`.
    #[serde(default = "default_key_pull_backoff")]
    pub backoff_secs: u64,
    /// The longest wait between attempts.
    #[serde(default = "default_key_pull_backoff_max")]
    pub backoff_max_secs: u64,
}

fn default_key_pull_timeout() -> u64 {
    30
}

fn default_key_pull_attempts() -> u32 {
    6
}

fn default_key_pull_backoff() -> u64 {
    30
}

fn default_key_pull_backoff_max() -> u64 {
    3600
}

impl Default for KeyPullConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            interval_secs: 0,
            timeout_secs: default_key_pull_timeout(),
            max_attempts: default_key_pull_attempts(),
            backoff_secs: default_key_pull_backoff(),
            backoff_max_secs: default_key_pull_backoff_max(),
        }
    }
}

fn default_true() -> bool {
    true
}

fn deserialize_rotation_grace_period<'de, D: serde::Deserializer<'de>>(
    d: D,
) -> Result<Option<GracePeriod>, D::Error> {
    let period = deserialize_grace_in("identity", "rotation_grace_period", d)?;
    check_hold(period.as_secs())
        .map_err(|e| serde::de::Error::custom(format!("[identity] rotation_grace_period: {e}")))?;
    Ok(Some(period))
}

impl Default for IdentityConfig {
    fn default() -> Self {
        Self {
            mode: IdentityMode::default(),
            rotation_grace_period: None,
            auto_publish_sign_in_services: true,
            key_pull: KeyPullConfig::default(),
        }
    }
}

impl IdentityConfig {
    /// How long a superseded key is kept: the period set, or what the DID
    /// document and the mediator call for.
    pub fn rotation_hold(&self) -> KeyHold {
        self.rotation_grace_period
            .as_ref()
            .map_or(KeyHold::Document, |set| KeyHold::Fixed(set.as_secs()))
    }

    /// [`Self::rotation_hold`] in seconds, where the DID document is not at
    /// hand, for a service that is reached through a `mediator` or not.
    pub fn rotation_grace_secs(&self, mediator: bool) -> u64 {
        match self.rotation_hold() {
            KeyHold::Fixed(secs) => secs,
            KeyHold::Document => hold_secs(None, mediator),
        }
    }
}
