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

Version 1.0 carries keys in the clear, so a bundle holding any post-quantum
key is refused whole, with a security alert naming `import-sealed`. A reply is
believed only when its proof is the VTA's, it is addressed to the service's
credential, it is fresh, and it matches the pinned response schema. A believed
refusal `vta/contexts/secrets:failedPrecondition` from a context seen to hold
the service's DID withdraws the identity. The service remembers every key it
holds as revoked, records the withdrawal (so it survives a restart), purges the
keys, suspends signing and stops its messaging listener. From a context never
seen to hold the DID, it only suspends signing and stops the listener, and
flags the likely misconfiguration. A refusal that is not believed is ignored.
At boot the service asks its VTA once, whatever is missing, so a withdrawal
is learnt again after a restart. The new `identity-clear-withdrawal` command
is the way back for the same DID once the VTA has rotated it to a fresh key
set. It refuses while the secret store holds a revoked key, or keys the
current document does not list.
