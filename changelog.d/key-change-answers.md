### Added — a service follows a key change its VTA makes

A VTA that changes a DID's keys can hold the change back until the service that
uses the keys has them: it announces the new keys
(`vta/contexts/secrets/changed/0.2`) and publishes them after the service
proves that it holds them (`vta/contexts/secrets/adopted/0.2`). Until now an
administrator had to confirm that.

- Control plane, server, witness and watcher listen for the notice as the VTA
  credential, over TSP or DIDComm, fetch and install the keys at once, prove
  each one and answer. The open change is kept in the store, so a restart in
  between still answers.
- A service only listens once a key fetch has shown that its VTA takes the
  answer. After upgrading the VTA, restart the service or wait for its next
  fetch. With any other VTA, or one reached over REST only, nothing changes.
- Nodes that share one store: one of them listens and answers, once every
  running node holds the keys. Upgrade all of them before the VTA changes keys:
  a node on an earlier release is not waited for. When a running node cannot
  load the keys, the listening node warns after 5 minutes, and the other tries
  again each time the VTA repeats its notice.
- An administrator still confirms the later steps
  (`pnm did-mgmt key-changes advance`), and any change this release cannot
  answer. The log says which. See `docs/identity-rotation-runbook.md`.

### Breaking — Rust API of `did_hosting_common::server::key_pull`

- `VtaKeyFetcher` has state now: make one with `VtaKeyFetcher::default()`.
- `KeyFetcher` has three methods more, `hears`, `listen` and `answer`, each with
  a default that takes no part in key changes.
