//! Anti-replay cache for inbound signed messages and Trust Task documents.
//!
//! Signed input is checked for freshness (`issuedAt` inside
//! [`FRESHNESS_WINDOW_SECS`](super::didcomm_unpack::FRESHNESS_WINDOW_SECS), at most
//! [`FUTURE_SKEW_SECS`](super::didcomm_unpack::FUTURE_SKEW_SECS) ahead). That alone
//! doesn't prevent replay: a captured signed document can be re-submitted
//! within the window and still verify, re-triggering a state-changing
//! operation (a DID delete, an owner change, an edge sync or domain purge).
//!
//! This module keeps an in-memory `(signer, id)` record for
//! [`REPLAY_WINDOW_SECS`], so any pair the freshness gate would still accept
//! is still remembered. Callers insert only after the signer has been
//! authorised and verified, so an unauthenticated flood cannot occupy it.
//! A service that also accepts proofs from signers it has no standing
//! relationship with keeps a separate instance for those, with its own
//! bounds ([`ReplayCache::with_bounds`]; the control plane's
//! `unlisted_signers`), so they cannot fill this one.
//!
//! # Bounds: refuse, never evict
//!
//! Evicting old records to make room would let a flood push a genuine record
//! out and then replay it. So at its bounds the cache **refuses** new records
//! ([`ReplayError::Full`]) — the request is turned away as temporarily
//! unavailable, and is safe to retry — rather than forgetting anything. Two
//! bounds apply: a global one ([`MAX_ENTRIES`]) and one per signer
//! ([`MAX_ENTRIES_PER_SIGNER`]), so one (authorised) signer cannot exhaust the
//! space for everyone else.
//!
//! Expiry is O(1) amortised: records are kept in insertion order (insert time
//! is monotonic), so expired ones are popped from the front.
//!
//! # Compact records
//!
//! A record is a 128-bit keyed hash of `(signer, id)`, and a signer is counted
//! under a 64-bit keyed hash of its DID, not the strings, so a record costs
//! the same whatever the lengths of the DID and id. The hash keys are random
//! per process, so no one can choose ids that collide; a collision would only
//! refuse a genuine request as a duplicate, which is safe and retryable.
//!
//! Restart wipes the cache. The window bounds how long a document captured
//! before a restart can be replayed after it; memory-only is intentional.

use std::collections::hash_map::RandomState;
use std::collections::{HashMap, VecDeque};
use std::hash::BuildHasher;
use std::sync::Mutex;

use super::auth::session::now_epoch;
use super::didcomm_unpack::REPLAY_WINDOW_SECS;

use super::error::AppError;

/// Global cap on remembered `(signer, id)` pairs.
pub const MAX_ENTRIES: usize = 50_000;

/// Cap on remembered pairs for any one signer.
pub const MAX_ENTRIES_PER_SIGNER: usize = 5_000;

/// Why a record was refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReplayError {
    /// The `(signer, id)` pair was already accepted inside the window.
    Duplicate,
    /// The cache is at a bound; the request is refused (retryable).
    Full,
}

impl From<ReplayError> for AppError {
    fn from(e: ReplayError) -> Self {
        match e {
            ReplayError::Duplicate => {
                AppError::Validation("duplicate message id (replay-detected)".into())
            }
            ReplayError::Full => AppError::Internal(
                "replay cache is full; refusing new signed requests until records expire".into(),
            ),
        }
    }
}

#[derive(Debug, Default)]
struct Inner {
    /// Records, with the epoch each was inserted at.
    seen: HashMap<u128, u64>,
    /// `(inserted at, record, signer hash)`, oldest first.
    order: VecDeque<(u64, u128, u64)>,
    /// Records held per signer hash.
    per_signer: HashMap<u64, usize>,
}

impl Inner {
    fn expire(&mut self, now: u64) {
        while let Some((at, _, _)) = self.order.front() {
            if now.saturating_sub(*at) <= REPLAY_WINDOW_SECS {
                break;
            }
            let (_, record, signer) = self.order.pop_front().expect("front exists");
            self.seen.remove(&record);
            if let Some(n) = self.per_signer.get_mut(&signer) {
                *n -= 1;
                if *n == 0 {
                    self.per_signer.remove(&signer);
                }
            }
        }
    }
}

/// `(signer, id)` records with insert-time epochs, under a global and a
/// per-signer bound. A single `Mutex`: every access is short and non-async.
#[derive(Debug)]
pub struct ReplayCache {
    inner: Mutex<Inner>,
    max_entries: usize,
    max_entries_per_signer: usize,
    /// Two independent random keys: together they make a record's 128-bit
    /// hash, and the first also keys the signer hash.
    keys: (RandomState, RandomState),
}

impl Default for ReplayCache {
    fn default() -> Self {
        Self::with_bounds(MAX_ENTRIES, MAX_ENTRIES_PER_SIGNER)
    }
}

impl ReplayCache {
    /// A cache with the default bounds ([`MAX_ENTRIES`],
    /// [`MAX_ENTRIES_PER_SIGNER`]).
    pub fn new() -> Self {
        Self::default()
    }

    /// A cache with its own bounds, for a service that keeps more than one.
    ///
    /// # Panics
    ///
    /// When a bound is zero or the per-signer bound exceeds the global one:
    /// the bounds are constants, so that is a programming error.
    pub fn with_bounds(max_entries: usize, max_entries_per_signer: usize) -> Self {
        assert!(
            max_entries_per_signer >= 1 && max_entries_per_signer <= max_entries,
            "replay cache bounds: need 1 <= per signer ({max_entries_per_signer}) <= global ({max_entries})"
        );
        Self {
            inner: Mutex::default(),
            max_entries,
            max_entries_per_signer,
            keys: (RandomState::new(), RandomState::new()),
        }
    }

    /// The record for `(signer, id)` and the hash `signer` is counted under.
    fn record(&self, signer: &str, id: &str) -> (u128, u64) {
        let record = (u128::from(self.keys.0.hash_one((signer, id))) << 64)
            | u128::from(self.keys.1.hash_one((signer, id)));
        (record, self.keys.0.hash_one(signer))
    }

    /// Record `(signer, id)`, or refuse it as a replay or because the cache is
    /// at a bound.
    pub fn check(&self, signer: &str, id: &str) -> Result<(), ReplayError> {
        self.check_at(signer, id, now_epoch())
    }

    fn check_at(&self, signer: &str, id: &str, now: u64) -> Result<(), ReplayError> {
        let (record, signer) = self.record(signer, id);
        let mut inner = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        inner.expire(now);
        if inner.seen.contains_key(&record) {
            return Err(ReplayError::Duplicate);
        }
        if inner.seen.len() >= self.max_entries
            || inner.per_signer.get(&signer).copied().unwrap_or(0) >= self.max_entries_per_signer
        {
            return Err(ReplayError::Full);
        }
        inner.seen.insert(record, now);
        inner.order.push_back((now, record, signer));
        *inner.per_signer.entry(signer).or_default() += 1;
        Ok(())
    }

    /// [`Self::check`] with the error as an [`AppError`].
    pub fn check_and_insert(&self, signer: &str, id: &str) -> Result<(), AppError> {
        self.check(signer, id).map_err(AppError::from)
    }

    /// Whether `(signer, id)` is recorded, without recording anything. For a
    /// service that keeps more than one cache, to refuse a document already
    /// accepted through another one.
    pub fn contains(&self, signer: &str, id: &str) -> bool {
        self.contains_at(signer, id, now_epoch())
    }

    fn contains_at(&self, signer: &str, id: &str, now: u64) -> bool {
        let (record, _) = self.record(signer, id);
        let mut inner = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        inner.expire(now);
        inner.seen.contains_key(&record)
    }

    /// Number of records currently held.
    pub fn len(&self) -> usize {
        self.inner
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .seen
            .len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `contains` reports a record without recording one.
    #[test]
    fn contains_reads_without_recording() {
        let cache = ReplayCache::new();
        assert!(!cache.contains("did:example:a", "urn:1"));
        assert!(cache.is_empty());
        cache.check("did:example:a", "urn:1").unwrap();
        assert!(cache.contains("did:example:a", "urn:1"));
        assert!(!cache.contains("did:example:b", "urn:1"));
        assert_eq!(cache.len(), 1);
    }

    /// A record `contains` would report is forgotten after the window, as
    /// `check` forgets it.
    #[test]
    fn contains_forgets_after_the_window() {
        let cache = ReplayCache::new();
        cache.check_at("did:example:a", "urn:1", 1_000).unwrap();
        assert!(cache.contains_at("did:example:a", "urn:1", 1_000 + REPLAY_WINDOW_SECS));
        assert!(!cache.contains_at("did:example:a", "urn:1", 1_001 + REPLAY_WINDOW_SECS));
    }

    /// A cache made with its own bounds refuses at those, not the defaults.
    #[test]
    fn with_bounds_applies_its_own_bounds() {
        let cache = ReplayCache::with_bounds(3, 2);
        cache.check_at("did:a", "1", 1_000).unwrap();
        cache.check_at("did:a", "2", 1_000).unwrap();
        assert_eq!(cache.check_at("did:a", "3", 1_000), Err(ReplayError::Full));
        cache.check_at("did:b", "1", 1_000).unwrap();
        assert_eq!(cache.check_at("did:c", "1", 1_000), Err(ReplayError::Full));
    }

    /// Records are hashes: a long id is remembered exactly like a short one,
    /// and ids that share a prefix stay distinct.
    #[test]
    fn long_ids_are_records_like_any_other() {
        let cache = ReplayCache::new();
        let long = "x".repeat(60 * 1024);
        cache.check_at("did:example:a", &long, 1_000).unwrap();
        assert_eq!(
            cache.check_at("did:example:a", &long, 1_000),
            Err(ReplayError::Duplicate)
        );
        cache
            .check_at("did:example:a", &format!("{long}y"), 1_000)
            .unwrap();
        assert!(cache.contains_at("did:example:a", &long, 1_000));
        assert_eq!(cache.len(), 2);
    }

    #[test]
    #[should_panic(expected = "replay cache bounds")]
    fn with_bounds_refuses_a_per_signer_bound_above_the_global_one() {
        let _ = ReplayCache::with_bounds(1, 2);
    }

    #[test]
    fn first_insert_succeeds_and_duplicate_is_refused() {
        let cache = ReplayCache::new();
        cache.check("did:example:a", "msg-1").unwrap();
        assert_eq!(
            cache.check("did:example:a", "msg-1"),
            Err(ReplayError::Duplicate)
        );
        let err = cache
            .check_and_insert("did:example:a", "msg-1")
            .unwrap_err();
        assert!(matches!(err, AppError::Validation(ref m) if m.contains("replay-detected")));
    }

    #[test]
    fn distinct_signer_or_id_accepted() {
        let cache = ReplayCache::new();
        cache.check("did:example:a", "msg-1").unwrap();
        cache.check("did:example:a", "msg-2").unwrap();
        cache.check("did:example:b", "msg-1").unwrap();
        assert_eq!(cache.len(), 3);
    }

    #[test]
    fn a_record_expires_after_the_window() {
        let cache = ReplayCache::new();
        cache.check_at("did:example:a", "msg-1", 1_000).unwrap();
        assert_eq!(
            cache.check_at("did:example:a", "msg-1", 1_000 + REPLAY_WINDOW_SECS),
            Err(ReplayError::Duplicate),
            "still inside the window"
        );
        cache
            .check_at("did:example:a", "msg-1", 1_001 + REPLAY_WINDOW_SECS)
            .expect("expired, so accepted again");
        assert_eq!(cache.len(), 1);
    }

    /// At a bound the cache refuses rather than forgets: a remembered record is
    /// never pushed out by new ones, so it can never be replayed.
    #[test]
    fn a_full_signer_is_refused_and_nothing_is_forgotten() {
        let cache = ReplayCache::new();
        for i in 0..MAX_ENTRIES_PER_SIGNER {
            cache.check_at("did:flood", &i.to_string(), 1_000).unwrap();
        }
        assert_eq!(
            cache.check_at("did:flood", "one-more", 1_000),
            Err(ReplayError::Full)
        );
        assert_eq!(
            cache.check_at("did:flood", "0", 1_000),
            Err(ReplayError::Duplicate),
            "the oldest record is still remembered"
        );
        // Another signer is unaffected by one signer's flood.
        cache.check_at("did:other", "x", 1_000).unwrap();
    }

    #[test]
    fn the_global_bound_refuses_new_records() {
        let cache = ReplayCache::new();
        for i in 0..MAX_ENTRIES {
            let signer = format!("did:s{}", i % 100);
            cache.check_at(&signer, &i.to_string(), 1_000).unwrap();
        }
        assert_eq!(
            cache.check_at("did:fresh", "x", 1_000),
            Err(ReplayError::Full)
        );
    }
}
