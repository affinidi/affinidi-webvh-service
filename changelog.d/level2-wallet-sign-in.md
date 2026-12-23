### Added — a member whose VTA is at key assurance level 2 can sign in to the console with their wallet

Wallet sign-in now serves `auth/oob/respond/0.5`, carrying the `grant/0.5` a
level-2 VTA sends: the member's decision signed by its `operational` key for
`authentication` (VTI-KEY-089). Before, only a grant signed for
`assertionMethod` was accepted, so a level-2 member could not sign in.

- A grant is verified as its version requires: `grant/0.3` and `0.4` under
  the member's `assertionMethod`, `grant/0.5` under its `authentication`.
  From a member whose DID separates its keys by role, any version is
  accepted only under its `operational` key, never its attestation key
  (VTI-KEY-234).
- A grant signed by a key this service holds as a console session's session
  key is refused in every version (VTI-KEY-235).
- A refused `auth/oob/prove` is held to two seconds, so its timing does not
  say whether a DID is in the ACL (T15).
- Level-1 members sign in as before, with either exchange.

Requires `vti-oob-server` 0.37 (with `vta-sdk` 0.118, `vti-common` 0.94,
`vti-trust-task-server` 0.40, `vti-secrets` 0.67).
