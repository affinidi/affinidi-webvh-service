### Added — the service fetches its own keys from its VTA when its DID document changes

A control plane, daemon or server that holds a VTA credential now asks its VTA
for its keys with `vta/contexts/secrets/1.0` when a reload finds keys its DID
document lists and it does not hold, instead of waiting for an operator's
`import-secrets --vta-bundle`. A fetched bundle goes through the same install
path as the offline import (checked against the current document and the
hosted log, revoked keys refused), then the service reloads. The fetch runs on
its own tick with a timeout, backs off and is bounded; `[identity.key_pull]`
configures it (on by default, and it does nothing without a VTA credential and
`[vta] context_id`).

Version 1.0 carries keys in the clear and releases every active key of the
context, so the service never asks it while its own DID document lists a
post-quantum key: it refuses locally and names `import-sealed`. A bundle that
still holds one is refused whole, with a security alert. A reply is
believed only when its proof is the VTA's, it is addressed to the service's
credential, it is fresh, and it matches the pinned response schema. A believed
refusal `vta/contexts/secrets:failedPrecondition` from a context seen to hold
the service's DID withdraws the identity. At once the service drops
every key from memory, suspends signing and stops its messaging listener; then
it remembers every key it held as revoked, records the withdrawal (so it
survives a restart) and purges the keys. From a context never seen to hold the
DID, it stops in the same way, refuses the keys it held for good and records
it, and flags the likely misconfiguration; it destroys nothing, keeping the
keys quarantined until the operator recovers. A server backup carries the record that the service
stopped and the keys it refused (a daemon backup already carried its whole
identity keyspace), so a restored service stays stopped. A refusal that is not believed is ignored.
At boot a service whose document lists only classical keys asks its VTA once,
whatever is missing, so a withdrawal is learnt again after a restart. The new `identity-clear-withdrawal` command
is the way back for the same DID once the VTA has rotated it to a fresh key
set. It also clears a recorded halt, as one act with destroying every key
the halt refused that the secret store still holds (retired ones included);
if that fails, nothing is cleared. The import of the fresh set drops any
halted key it replaces rather than retiring it. There is no un-halt onto the
same keys. The server backup format is now version 4; a restore, on the
server or the daemon, only ever adds to the halt and withdrawal records, so
even a stale or crafted backup can stop a service but never restart one. It refuses for a deactivated DID, and while
the secret store holds a revoked key or keys the current document does not
list.
