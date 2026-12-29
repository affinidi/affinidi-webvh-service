//! How long what a DID document no longer lists stays in use: a superseded
//! key to decrypt with, a mediator to collect from.
//!
//! A peer may go on using its cached copy of the old document for the
//! document's cache time, and a message it sends at the end of that may wait at
//! the mediator until the mediator's expiry. So both are added up. A key the
//! VTA released with a `holdUntil` is held until then instead
//! ([`super::key_pull`]), and a revoked key is not held at all.

use super::store::Store;

/// How long a peer is taken to cache a DID document at least, whatever `ttl`
/// it states.
pub const DOCUMENT_CACHE_SECS: u64 = 86_400;

/// How long a mediator is taken to keep a message queued: the Affinidi
/// mediator's default. A mediator does not publish its own.
pub const MEDIATOR_EXPIRY_SECS: u64 = 7 * 86_400;

/// The longest `ttl` of a DID document that is followed. A document may state
/// any number, and a superseded key is a key that can still be stolen.
pub const MAX_DOCUMENT_CACHE_SECS: u64 = 30 * 86_400;

/// The longest a superseded key is kept, whatever `[identity]
/// rotation_grace_period` says.
pub const MAX_HOLD_SECS: u64 = 90 * 86_400;

/// How long a superseded key is kept.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyHold {
    /// Exactly this many seconds; zero is not at all.
    Fixed(u64),
    /// As long as the DID document and the mediator call for ([`hold_secs`]).
    Document,
}

impl From<u64> for KeyHold {
    fn from(secs: u64) -> Self {
        Self::Fixed(secs)
    }
}

/// Refuse a period an operator gives that is longer than [`MAX_HOLD_SECS`].
pub fn check_hold(secs: u64) -> Result<(), String> {
    if secs > MAX_HOLD_SECS {
        return Err(format!(
            "a superseded key is kept {} days at most",
            MAX_HOLD_SECS / 86_400
        ));
    }
    Ok(())
}

/// The hold for a document that states `ttl` (in seconds), of a service that
/// is reached through a mediator or not.
pub fn hold_secs(ttl: Option<u64>, mediator: bool) -> u64 {
    let cached = ttl
        .unwrap_or(0)
        .clamp(DOCUMENT_CACHE_SECS, MAX_DOCUMENT_CACHE_SECS);
    let queued = if mediator { MEDIATOR_EXPIRY_SECS } else { 0 };
    cached + queued
}

/// [`hold_secs`] for the service DID `did`. Its `ttl` is known only where the
/// service hosts its own log.
pub async fn document_hold_secs(store: &Store, did: &str, mediator: bool) -> u64 {
    hold_secs(super::identity::own_log_ttl(store, did).await, mediator)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_hold_is_the_cache_time_and_the_mediators_expiry() {
        const DAY: u64 = 86_400;
        assert_eq!(hold_secs(None, true), 8 * DAY);
        assert_eq!(hold_secs(None, false), DAY);
        assert_eq!(hold_secs(Some(300), true), 8 * DAY, "a day at least");
        assert_eq!(hold_secs(Some(3 * DAY), true), 10 * DAY);
        assert_eq!(hold_secs(Some(u64::MAX), true), 37 * DAY, "thirty at most");
    }
}
