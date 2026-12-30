### Fixed — an empty or incomplete key release from the VTA no longer costs the service its keys

The runtime key pull took every sealed release (`vta/contexts/secrets/2.0`)
with a higher `bundleVersion` as the whole truth: an empty one, which a VTA
can give while a change of the DID's keys is not finished, withdrew and
destroyed the keys the service was running on, and refused them for good. A
release that would leave the service without a key its own DID document lists
for it is now **incomplete**: an error that installs nothing, keeps every held
key, and is asked again at the backoff until a complete release comes.

A key the DID log revokes is refused and destroyed as before, an omitted key
the release replaces is withdrawn as before, and a verified
`vta/contexts/secrets:failedPrecondition` still withdraws the whole set.

### Changed — `/readyz`, `/health` and `identity/list` say when the service's identity is out of order

- `/health` and `/api/health` answer `503 degraded` whenever signing is
  suspended. Before, a DID document that lists another signing key suspended
  signing without showing here.
- `/readyz` no longer says `ready` then, nor while a key the DID document
  lists is not held. A binary that serves DIDs answers
  `200 {"status":"degraded"}`: it keeps serving them, its own DID included. A
  standalone control plane or witness answers `503 {"status":"notReady"}` when
  it can sign nothing. Anything that compares the body with `ready` must
  expect `degraded`.
- After a restart, a held key-agreement key that is not the one the DID
  document lists counts as missing: the service reports it and asks its VTA
  for the listed one. Before, it was loaded under the listed key's id and the
  service reported healthy.
- `identity/list/0.1` names what is out of order under
  `ext."vnd.affinidi.webvh".outOfOrder`. While signing is suspended it is
  refused `unavailable`, as before.
