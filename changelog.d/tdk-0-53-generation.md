### Breaking — the workspace moves to the affinidi-tdk 0.53 generation

Every Affinidi / VTI crate moves together: `affinidi-tdk` 0.53,
`affinidi-tdk-common` 0.9, `affinidi-messaging-sdk` 0.54,
`affinidi-messaging-didcomm` 0.17, `affinidi-messaging-didcomm-service` 0.42,
`affinidi-tsp` 0.6, `affinidi-secrets-resolver` 0.7, `affinidi-did-common` 0.6,
`affinidi-data-integrity` 0.10, `affinidi-did-resolver-cache-sdk` 0.10,
`affinidi-did-webs` 0.15, `affinidi-did-web` 0.3 (dev), `agent-names` 0.3,
`didwebvh-rs` 0.8.5, `vta-sdk` 0.102, `vti-common` 0.78, `vti-secrets` 0.51,
`trust-tasks-rs` 0.44, `trust-tasks-proof` 0.44.5, `trust-tasks-https` 0.45,
`trust-tasks-didcomm` 0.46, `trust-tasks-build` 0.3 and the test mediator 0.60
(dev).

BREAKING for Rust consumers of `did-hosting-common`: types from these crates
appear in its public API, and the generated `did_hosting_common::tasks` types
now keep an absent member apart from an empty one (`trust-tasks-build` 0.3), so
an optional array or object member is an `Option<…>` rather than a bare `Vec` /
`Map` that defaulted to empty.

- The service treats an absent member and an empty one the same way it did
  before: `stats-sync` still refuses only a non-empty `buckets`, a server
  registration with no `enabledMethods` (or an empty list) is still webvh-only,
  a step-up / session invite still refuses only a non-empty `scopes`, and a
  delegation evidence still needs a non-empty inline `credential`.
- `cargo tree -d` lists no duplicate `affinidi-*`, `trust-tasks-*`, `vta-*` or
  `vti-*` crate; `fuzz/Cargo.lock` is refreshed the same way.

No configuration or stored data changes.
