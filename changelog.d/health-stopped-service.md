### Fixed — `health` no longer calls a stopped service unhealthy because of its own DID

The upgrade guide asks for `health` before the new version starts. A service that
serves its own DID could not be asked for it then, so every such check ended in
"unhealthy". `health` now checks the stored DID, and says what it did not check
and why. A DID that is served elsewhere, a stored one that can't be served, and a
running service whose DID doesn't resolve still fail.

### Changed — a missing `[vta] context_id` is named by `health`, and what it breaks

Setup did not write `context_id` before 0.13. Without it the service can't fetch
its keys, and a change of keys at the VTA that waits for the service stays open.
The warning at start now says that and names the line to add, and `health` gives
the same warning. With `--strict` that fails the check: set the line, or
`[identity.key_pull] enabled = false`.
