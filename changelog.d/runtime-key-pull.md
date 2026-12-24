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
key is refused whole, with a security alert naming `import-sealed`. A refusal
`vta/contexts/secrets:failedPrecondition` whose proof verifies against the
VTA's DID destroys every key the service holds, suspends signing and stops the
messaging listener; one that does not verify is ignored.
