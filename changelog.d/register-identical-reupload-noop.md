### Fixed — re-registering the log a slot already holds no longer counts a version

A `did/register` that resent, byte for byte, the log a slot already held was
stored as a new version: `version_count` went up, `updated_at` moved, an edge
sync was queued and an update was counted in stats, although no entry was
appended. It is now an idempotent no-op: it still succeeds and answers the
stored record, after the same verification and ownership checks, but writes
nothing. A log with new entries is a new version as before.
