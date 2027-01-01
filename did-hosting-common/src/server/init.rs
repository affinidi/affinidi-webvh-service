//! Startup helpers: loading the JWT signing keys and waiting for a shutdown
//! signal.

use std::sync::Arc;

use affinidi_tdk::secrets_resolver::secrets::Secret;
use tracing::{debug, info, warn};

use super::auth::jwt::JwtKeys;
use super::error::AppError;
use super::secret_store::ServerSecrets;

/// Decode a multibase-encoded Ed25519 private key into raw 32-byte form.
pub fn decode_multibase_ed25519_key(multibase_key: &str) -> Result<[u8; 32], AppError> {
    let secret = Secret::from_multibase(multibase_key, None)
        .map_err(|e| AppError::Config(format!("invalid multibase key: {e}")))?;

    let bytes = secret.get_private_bytes();
    bytes
        .try_into()
        .map_err(|_| AppError::Config("key must be exactly 32 bytes".into()))
}

/// Load JWT signing keys from the server secrets.
///
/// Returns `None` (with a warning) if the key cannot be decoded or constructed.
pub fn init_jwt_keys(secrets: &ServerSecrets) -> Option<Arc<JwtKeys>> {
    match decode_multibase_ed25519_key(&secrets.jwt_signing_key) {
        Ok(key_bytes) => match JwtKeys::from_ed25519_bytes(&zeroize::Zeroizing::new(key_bytes)) {
            Ok(keys) => {
                debug!("JWT signing key loaded");
                Some(Arc::new(keys))
            }
            Err(e) => {
                warn!("failed to construct JWT keys: {e} — auth endpoints will not work");
                None
            }
        },
        Err(e) => {
            warn!("failed to load JWT signing key: {e} — auth endpoints will not work");
            None
        }
    }
}

/// Listen for a shutdown signal (Ctrl-C / SIGTERM) from now on, and wait for it in
/// the future returned.
///
/// Until this is called a signal ends the process at once, without the orderly
/// shutdown. So a service calls it before it opens its port: from there on it
/// looks started. A signal that comes before the future is polled is not lost.
///
/// # Panics
///
/// Outside a Tokio runtime, or when the handlers cannot be installed.
pub fn shutdown_signal() -> impl Future<Output = ()> + Send {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        let mut interrupt =
            signal(SignalKind::interrupt()).expect("failed to install Ctrl+C handler");
        let mut terminate =
            signal(SignalKind::terminate()).expect("failed to install SIGTERM handler");
        async move {
            tokio::select! {
                _ = interrupt.recv() => info!("received SIGINT"),
                _ = terminate.recv() => info!("received SIGTERM"),
            }
        }
    }
    #[cfg(not(unix))]
    async {
        tokio::signal::ctrl_c()
            .await
            .expect("failed to install Ctrl+C handler");
        info!("received SIGINT");
    }
}
