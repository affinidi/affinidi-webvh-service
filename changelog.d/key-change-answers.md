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
  answer. Until then it asks its VTA once a day which tasks it serves, so it
  notices an upgrade within about a day, or at its next start or fetch. Nothing
  else changes with such a VTA, nor with one reached over REST only.
- Nodes that share one store: one of them listens and answers, once every
  running node holds the keys. Upgrade all of them before the VTA changes keys:
  a node on an earlier release is not waited for. When a running node cannot
  load the keys, the listening node warns after 5 minutes, and the other tries
  again each time the VTA repeats its notice.
- The service answers the later steps too, once each is done: it uses the new
  keys (`switched`), the old ones only decrypt or are gone (`retired`), revoked
  ones are destroyed (`revoked`). It destroys the keys of a revocation when it
  hears of it.
- An administrator still confirms what this release cannot
  (`pnm did-mgmt key-changes advance`), above all the switch to a new X25519
  key: the service goes on sending with the old one while the document lists it
  first. The log says which. See `docs/identity-rotation-runbook.md`.

### Breaking — Rust API of `did_hosting_common::server::key_pull`

- `VtaKeyFetcher` has state now: make one with `VtaKeyFetcher::default()`.
- `KeyFetcher` has three methods more, `hears`, `listen` and `answer`, each with
  a default that takes no part in key changes.
