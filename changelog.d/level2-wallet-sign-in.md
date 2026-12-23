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
- A grant from a member whose DID log is deactivated is refused: the log is
  read afresh at `respond`, so a document the DID cache still holds from
  before the deactivation does not let it through.
- A grant signed by the session key of one of the approver's own console
  sessions is refused in every version (VTI-KEY-235). Session keys are now
  indexed by key and by the session's subject, so a lookup reads only the
  approver's own sessions. Every session sweep re-indexes each live
  session, so sessions written before the upgrade, by an older release
  sharing the store, or by a restored backup are indexed by the next sweep;
  until a sweep has completed (and after a restore) the lookup reads the
  session rows instead. More than 64 of the approver's own sessions on one
  key, or a lookup that runs out of time, is refused.
- `redeem` does not re-check the approver's deactivation; a deactivation
  between `respond` and `redeem` is bounded by the exchange's 120-second
  decision window. A `did:webs` approver's deactivation is not tracked.
- A refused `auth/oob/prove` is held to two seconds, so its timing does not
  say whether a DID is in the ACL (T15).
- Level-1 members sign in as before, with either exchange.

Requires `vti-oob-server` 0.37 (with `vta-sdk` 0.118, `vti-common` 0.94,
`vti-trust-task-server` 0.40, `vti-secrets` 0.67).
