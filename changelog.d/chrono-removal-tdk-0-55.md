### Breaking — no chrono type in the public API; the workspace moves to the affinidi-tdk 0.55 generation

`chrono` is gone from every crate in this workspace (it is unmaintained,
RUSTSEC-2026-0543; affinidi-tdk-rs#1176). Instants are
`std::time::SystemTime`, spans `std::time::Duration`, and a timestamp that is
signed or received is an `affinidi_time::Rfc3339Timestamp`, which keeps the
exact text it was given. The clock is read with `affinidi_time::now()`.

BREAKING for Rust consumers of `did-hosting-common`:

- `server::replay::ReplayCache::{check, check_and_insert, contains, release}`
  take the document's `issuedAt` as `Option<SystemTime>` (was
  `Option<DateTime<Utc>>`). From a `TrustTask`, pass
  `doc.issued_at.as_ref().map(|t| t.system_time())`.
- `server::trust_tasks::bound::{verify_sender_bound_at, precheck_sender_bound}`
  take `now: SystemTime`; `BoundError::Expired` carries the document's
  `expiresAt` as an `Rfc3339Timestamp`, echoed back exactly as received.
- `server::error::retry_at` returns an `Rfc3339Timestamp` (UTC, the fraction
  of a second kept, as before).
- `server::trust_tasks::entry::SpecAclEntry`'s `created_at`, `updated_at` and
  `expires_at` are `Option<Rfc3339Timestamp>`.
- `server::trust_tasks::infra::health_pong_body` takes `observed_at:
  SystemTime`.
- The generated `did_hosting_common::tasks` types carry every `date-time`
  member as an `Rfc3339Timestamp` (trust-tasks-build 0.4), as the framework
  types in `trust-tasks-rs` 0.46 do.
- New `server::time`: the RFC 3339 helpers the crates share
  (`timestamp_at`, `rfc3339_at`, `now_timestamp`, `parse_epoch_secs`, …).

No stored data or wire format changes. Every timestamp this service writes
keeps the form `chrono` wrote: store-derived times as whole seconds with `Z`
(`2026-01-01T00:00:00Z`), the current time in UTC with as many fractional
digits as it needs, and a backup's `created_at` with a `+00:00` offset. A
timestamp read from a peer or from storage is parsed at any RFC 3339
precision or offset, and one that is passed on is passed on as received.
Tests pin both directions (`server::time`, `trust_tasks::entry`). Newly
minted Trust Task `issuedAt` and proof `created` stamps use the framework's
`trust_tasks_rs::issued_at_now()` (whole seconds), as the other Trust Task
runtimes do.

Every Affinidi / VTI crate moves together onto the affinidi-tdk 0.55
generation: `affinidi-tdk` 0.55, `affinidi-tdk-common` 0.10,
`affinidi-messaging-sdk` 0.55.1, `affinidi-messaging-didcomm-service` 0.43,
`affinidi-tsp` 0.7, `affinidi-data-integrity` 0.11,
`affinidi-did-resolver-cache-sdk` 0.11.1, `affinidi-did-common` 0.6.3,
`affinidi-did-webs` 0.17 (affinidi-keri 0.11 in the tests), `didwebvh-rs`
0.10.1, `vta-sdk` 0.109, `vti-common` 0.85, `vti-secrets` 0.58,
`trust-tasks-rs` 0.46, `trust-tasks-https` 0.47, `trust-tasks-didcomm` 0.48,
`trust-tasks-proof` 0.48, `trust-tasks-build` 0.4, the test mediator 0.62
(dev) and the new `affinidi-time` 0.1. `cargo tree -d` lists no duplicate
`affinidi-*`, `trust-tasks-*`, `vta-*` or `vti-*` crate, with default
features or all of them; `fuzz/Cargo.lock` is refreshed the same way.

`chrono` stays in the dependency graph only transitively, through
`vta-sdk` 0.109 and `vti-common` 0.85 (and the `affinidi-vc` 0.3 they pull);
the `RUSTSEC-2026-0543` ignore in `deny.toml` is kept for that path alone.
