//! Per-address rate limiter for an unauthenticated Trust Task listener.
//!
//! `POST /api/trust-tasks` is reachable by anyone who can resolve a service's
//! DID document and reach its HTTPS binding — it carries its own proof, so
//! there is no session or bearer to gate on before that proof is checked.
//! Checking that proof means resolving the claimed issuer's DID, which is an
//! outbound fetch: without a limiter, one address can force unbounded
//! resolver work (and outbound network traffic) by posting documents that
//! claim a fresh issuer on every request. This module adds the same
//! per-address defence the control plane's `/api/auth/challenge` uses
//! (`did-hosting-control::rate_limit`), generalised so the edge server, the
//! witness and the watcher can each configure their own limiter name and
//! thresholds.
//!
//! # IP-attribution policy
//!
//! Identical to the control plane's: behind a reverse proxy / load balancer /
//! CDN, the TCP peer is the proxy itself, not the real client. The
//! `trusted_proxies` config opts in to parsing `X-Forwarded-For`:
//!
//! - Empty `trusted_proxies` (default): always use the direct TCP peer.
//!   Safe when running on the open internet without a proxy.
//! - Non-empty `trusted_proxies`: walk `X-Forwarded-For` from the right, skip
//!   any entry that's in `trusted_proxies`, and use the first non-trusted
//!   entry as the client IP. If every XFF entry is trusted (shouldn't happen
//!   in practice — there's always a public client at the head), fall back to
//!   the leftmost.
//!
//! Configuring `trusted_proxies` with the wrong value is a foot-gun: trust too
//! much and an attacker can spoof XFF to bypass the limit; trust too little
//! and legitimate proxied requests all hit one limit. Operators should put
//! their actual reverse-proxy IPs there and nothing else.
//!
//! # Algorithm
//!
//! Per-address fixed-window counter, refreshed every `window_secs`. Each
//! `try_consume(addr)` increments and refuses past `max_per_window`. The
//! window resets lazily on the next call after expiry — no separate sweep
//! task required. Per-address HashMap entries persist across the whole
//! process lifetime; under sustained novel-address flood the map grows until
//! eviction kicks in.

use std::collections::HashMap;
use std::hash::Hash;
use std::net::IpAddr;
use std::sync::Mutex;

use super::error::AppError;

/// The `limiter` name every Trust Task listener's per-address limiter uses
/// (the edge server, the witness, the watcher): a stable, shared string so a
/// client's `x-rate-limit-source`/`limiter` handling doesn't need to special-
/// case which service answered.
pub const TRUST_TASKS_RATE_LIMIT_NAME: &str = "trust-tasks-per-address";

/// Maximum `POST /api/trust-tasks` requests one address may make per
/// [`TRUST_TASKS_WINDOW_SECS`] before refusal — generous enough for a busy
/// control plane's own retries and acknowledgements, tight enough to bound an
/// attacker's DID-resolution throughput to a trickle.
pub const TRUST_TASKS_MAX_PER_WINDOW: u64 = 10;

/// Fixed-window length, in seconds, for the Trust Task listener limiter.
pub const TRUST_TASKS_WINDOW_SECS: u64 = 60;

/// Hard cap on tracked-address HashMap size. Once exceeded, the entire map is
/// cleared in a single pass — drastic but the alternative is unbounded memory
/// growth under sustained novel-address flood. Operators who don't want this
/// behaviour should put the listener behind a CDN or deploy a real DDoS
/// mitigation.
pub const MAX_TRACKED_ADDRESSES: usize = 10_000;

#[derive(Debug, Clone, Copy)]
struct Bucket {
    /// Number of consume attempts in the current window.
    count: u64,
    /// The epoch second of the window start.
    window_start: u64,
}

/// Per-IP fixed-window rate limiter for an inbound listener, parameterised by
/// a stable `limiter` name (surfaced in the 429 body) and its own
/// `max_per_window` / `window_secs`.
#[derive(Debug)]
pub struct IpRateLimiter {
    buckets: Mutex<HashMap<IpAddr, Bucket>>,
    limiter: &'static str,
    max_per_window: u64,
    window_secs: u64,
}

impl IpRateLimiter {
    pub fn new(limiter: &'static str, max_per_window: u64, window_secs: u64) -> Self {
        Self {
            buckets: Mutex::new(HashMap::new()),
            limiter,
            max_per_window,
            window_secs,
        }
    }

    /// Attempt to consume one slot for `ip`. Returns `Err` once the address
    /// has made `max_per_window` attempts within the current `window_secs`
    /// window.
    pub fn try_consume(&self, ip: IpAddr, now: u64) -> Result<(), AppError> {
        let mut buckets = self
            .buckets
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());

        // Drastic eviction: if the map has grown past the cap, clear it
        // entirely. Documented in the module docs.
        if buckets.len() >= MAX_TRACKED_ADDRESSES {
            buckets.clear();
        }

        let entry = buckets.entry(ip).or_insert(Bucket {
            count: 0,
            window_start: now,
        });

        // Reset on window boundary. Lazy — no sweep task.
        if now.saturating_sub(entry.window_start) >= self.window_secs {
            entry.count = 0;
            entry.window_start = now;
        }

        if entry.count >= self.max_per_window {
            // The window resets lazily at `window_start + window_secs`, so
            // the time left in it is exactly when the next attempt can
            // succeed.
            let retry_after_secs = (entry.window_start + self.window_secs).saturating_sub(now);
            return Err(AppError::RateLimited {
                limiter: self.limiter,
                message: format!(
                    "rate limit exceeded ({} requests per {}s); try again later",
                    self.max_per_window, self.window_secs
                ),
                retry_after_secs,
            });
        }
        entry.count += 1;
        Ok(())
    }

    #[cfg(test)]
    pub fn count(&self, ip: IpAddr) -> u64 {
        let buckets = self.buckets.lock().unwrap();
        buckets.get(&ip).map(|b| b.count).unwrap_or(0)
    }
}

/// The most keys a [`KeyedRateLimiter`] tracks at once: the
/// `affinidi-rate-limit` default, which main's limiter uses. Above the
/// 100,000 records of the control plane's sign-in cache, so filling this map
/// is never a cheaper way to refuse sign-ins than filling that cache.
pub const MAX_TRACKED_KEYS: usize = 250_000;

/// Per-key fixed-window rate limiter: [`IpRateLimiter`]'s algorithm, keyed on
/// any value rather than an address (a client address string, or one shared
/// key for a budget across all callers). The control plane's
/// `unlisted_signers` uses it for its per-source sign-in quota and its shared
/// DID-resolution budget.
///
/// Unlike [`IpRateLimiter`], it never clears its map: at
/// [`MAX_TRACKED_KEYS`] it drops buckets whose window has ended, at most once
/// a second, and refuses a new key that still finds no room. A key already
/// tracked keeps its bucket, so new keys cannot reset a spent budget.
#[derive(Debug)]
pub struct KeyedRateLimiter<K: Hash + Eq + Clone> {
    state: Mutex<KeyedBuckets<K>>,
    limiter: &'static str,
    max_per_window: u64,
    window_secs: u64,
}

#[derive(Debug)]
struct KeyedBuckets<K> {
    buckets: HashMap<K, Bucket>,
    /// The epoch second of the last sweep of ended windows.
    last_sweep: u64,
}

impl<K: Hash + Eq + Clone> KeyedRateLimiter<K> {
    /// `max_per_window` requests per `window_secs` for each key, refusals
    /// naming `limiter`.
    pub fn new(limiter: &'static str, max_per_window: u64, window_secs: u64) -> Self {
        Self {
            state: Mutex::new(KeyedBuckets {
                buckets: HashMap::new(),
                last_sweep: 0,
            }),
            limiter,
            max_per_window,
            window_secs,
        }
    }

    /// The name this limiter's refusals carry.
    pub fn name(&self) -> &'static str {
        self.limiter
    }

    /// Charge one request to `key`, or refuse it with
    /// [`AppError::RateLimited`] once the key has made `max_per_window`
    /// attempts within the current window.
    pub fn try_consume(&self, key: K) -> Result<(), AppError> {
        self.try_consume_at(key, super::auth::session::now_epoch())
    }

    fn try_consume_at(&self, key: K, now: u64) -> Result<(), AppError> {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let KeyedBuckets {
            buckets,
            last_sweep,
        } = &mut *state;

        // Full: make room from ended windows (a scan, so at most once a
        // second), else refuse the new key. Never clear: that would reset
        // every spent budget.
        if buckets.len() >= MAX_TRACKED_KEYS && !buckets.contains_key(&key) {
            if *last_sweep != now {
                *last_sweep = now;
                let window_secs = self.window_secs;
                buckets.retain(|_, bucket| now.saturating_sub(bucket.window_start) < window_secs);
            }
            if buckets.len() >= MAX_TRACKED_KEYS {
                return Err(self.refusal(self.window_secs));
            }
        }

        let entry = buckets.entry(key).or_insert(Bucket {
            count: 0,
            window_start: now,
        });

        if now.saturating_sub(entry.window_start) >= self.window_secs {
            entry.count = 0;
            entry.window_start = now;
        }

        if entry.count >= self.max_per_window {
            let retry_after_secs = (entry.window_start + self.window_secs).saturating_sub(now);
            return Err(self.refusal(retry_after_secs));
        }
        entry.count += 1;
        Ok(())
    }

    fn refusal(&self, retry_after_secs: u64) -> AppError {
        AppError::RateLimited {
            limiter: self.limiter,
            message: format!(
                "rate limit exceeded ({} requests per {}s); try again later",
                self.max_per_window, self.window_secs
            ),
            retry_after_secs,
        }
    }
}

/// Resolve the client IP from a TCP peer + `X-Forwarded-For` header.
///
/// Behaviour:
/// - `trusted_proxies` empty → always return `peer`.
/// - `peer` not in `trusted_proxies` → return `peer` (the request isn't
///   coming from a configured proxy, so XFF is untrusted).
/// - `peer` in `trusted_proxies` and `xff` provided → walk the XFF list
///   right-to-left, skipping any IP that's also in `trusted_proxies`, and
///   return the first non-trusted entry. If every entry is trusted, return
///   the leftmost (best-effort).
/// - `peer` in `trusted_proxies` but no XFF → return `peer`.
///
/// Malformed XFF entries are silently skipped; if all entries fail to parse,
/// return `peer`.
pub fn resolve_client_ip(peer: IpAddr, xff: Option<&str>, trusted_proxies: &[String]) -> IpAddr {
    if trusted_proxies.is_empty() {
        return peer;
    }

    let trusted: Vec<IpAddr> = trusted_proxies
        .iter()
        .filter_map(|s| s.parse::<IpAddr>().ok())
        .collect();

    if !trusted.contains(&peer) {
        return peer;
    }

    let Some(xff) = xff else {
        return peer;
    };

    // Parse all XFF entries (left-to-right) into IpAddrs, skipping
    // unparseable ones. Empty-after-filter falls through to peer.
    let parsed: Vec<IpAddr> = xff
        .split(',')
        .filter_map(|s| s.trim().parse::<IpAddr>().ok())
        .collect();

    if parsed.is_empty() {
        return peer;
    }

    // Walk right-to-left, returning the first non-trusted IP.
    for candidate in parsed.iter().rev() {
        if !trusted.contains(candidate) {
            return *candidate;
        }
    }

    // Every entry is trusted — fall back to the leftmost (the documented
    // "original client" position).
    parsed[0]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keyed_limiter_refuses_past_its_window_budget_per_key() {
        let limiter = KeyedRateLimiter::new("test-keyed", 2, 60);
        limiter.try_consume_at("a".to_string(), 1_000).unwrap();
        limiter.try_consume_at("a".to_string(), 1_000).unwrap();
        match limiter.try_consume_at("a".to_string(), 1_030) {
            Err(AppError::RateLimited {
                limiter,
                retry_after_secs,
                ..
            }) => {
                assert_eq!(limiter, "test-keyed");
                assert_eq!(retry_after_secs, 30);
            }
            other => panic!("expected a rate-limit refusal, got {other:?}"),
        }
        // Another key has its own budget.
        limiter.try_consume_at("b".to_string(), 1_030).unwrap();
        // The window resets lazily.
        limiter.try_consume_at("a".to_string(), 1_060).unwrap();
    }

    #[test]
    fn keyed_limiter_keeps_a_spent_budget_through_a_flood_of_new_keys() {
        let limiter = KeyedRateLimiter::new("test-keyed", 1, 60);
        limiter.try_consume_at("spent".to_string(), 1_000).unwrap();
        assert!(limiter.try_consume_at("spent".to_string(), 1_000).is_err());
        // More distinct keys than the limiter tracks, inside the window.
        for i in 0..300_000 {
            let _ = limiter.try_consume_at(format!("new-{i}"), 1_001);
        }
        // The spent key is still refused until its window ends, and a new
        // key finds no room rather than wiping the others.
        for key in ["spent", "late"] {
            match limiter.try_consume_at(key.to_string(), 1_002) {
                Err(AppError::RateLimited { limiter, .. }) => assert_eq!(limiter, "test-keyed"),
                other => panic!("{key}: expected a rate-limit refusal, got {other:?}"),
            }
        }
        // Once those windows have ended, their buckets make room again.
        limiter.try_consume_at("late".to_string(), 1_061).unwrap();
        limiter.try_consume_at("spent".to_string(), 1_061).unwrap();
    }
    use std::net::Ipv4Addr;

    const LIMITER: &str = "test-limiter";
    const MAX_PER_WINDOW: u64 = 10;
    const WINDOW_SECS: u64 = 60;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    fn limiter() -> IpRateLimiter {
        IpRateLimiter::new(LIMITER, MAX_PER_WINDOW, WINDOW_SECS)
    }

    // --- IpRateLimiter ---

    #[test]
    fn allows_under_cap() {
        let l = limiter();
        let p = IpAddr::V4(Ipv4Addr::new(1, 2, 3, 4));
        for _ in 0..MAX_PER_WINDOW {
            l.try_consume(p, 1000).unwrap();
        }
        assert_eq!(l.count(p), MAX_PER_WINDOW);
    }

    /// The 11th request from one address, within the window, is refused.
    #[test]
    fn the_eleventh_request_from_one_address_is_refused() {
        let l = limiter();
        let p = IpAddr::V4(Ipv4Addr::new(1, 2, 3, 4));
        for _ in 0..MAX_PER_WINDOW {
            l.try_consume(p, 1000).unwrap();
        }
        let err = l.try_consume(p, 1000).unwrap_err();
        assert!(matches!(
            err,
            AppError::RateLimited {
                limiter: LIMITER,
                retry_after_secs: WINDOW_SECS,
                ..
            }
        ));
    }

    #[test]
    fn window_resets_after_expiry() {
        let l = limiter();
        let p = IpAddr::V4(Ipv4Addr::new(1, 2, 3, 4));
        for _ in 0..MAX_PER_WINDOW {
            l.try_consume(p, 1000).unwrap();
        }
        assert!(l.try_consume(p, 1000).is_err());
        l.try_consume(p, 1000 + WINDOW_SECS).unwrap();
        assert_eq!(l.count(p), 1);
    }

    #[test]
    fn distinct_ips_independent() {
        let l = limiter();
        let a = IpAddr::V4(Ipv4Addr::new(1, 2, 3, 4));
        let b = IpAddr::V4(Ipv4Addr::new(5, 6, 7, 8));
        for _ in 0..MAX_PER_WINDOW {
            l.try_consume(a, 1000).unwrap();
        }
        assert!(l.try_consume(a, 1000).is_err());
        l.try_consume(b, 1000).unwrap();
    }

    // --- resolve_client_ip ---

    #[test]
    fn resolve_no_trusted_proxies_returns_peer() {
        let peer = ip("203.0.113.1");
        assert_eq!(resolve_client_ip(peer, Some("198.51.100.1"), &[]), peer);
    }

    #[test]
    fn resolve_trusted_peer_picks_xff_client() {
        let peer = ip("10.0.0.1");
        let trusted = vec!["10.0.0.1".to_string()];
        assert_eq!(
            resolve_client_ip(peer, Some("198.51.100.1"), &trusted),
            ip("198.51.100.1")
        );
    }

    #[test]
    fn resolve_attacker_spoof_ignored() {
        let peer = ip("203.0.113.99");
        let trusted = vec!["10.0.0.1".to_string()];
        assert_eq!(
            resolve_client_ip(peer, Some("198.51.100.5, 10.0.0.1"), &trusted),
            peer
        );
    }
}
