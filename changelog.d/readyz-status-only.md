### Security — `/readyz` no longer says which check failed, and never makes a caller wait

`/readyz` is unauthenticated, and its body named the failed check
(`storage` or `serving`). Anyone who could reach the port could tell a lost
store from a stale edge. The body is now `{"status":"ready"}` or
`{"status":"notReady"}`, with `200` or `503` as before. Which check failed is
logged at `warn` (`readiness: not ready`), beside the cause it already logged.
BREAKING for anything that read `storage` or `serving` from the body: use the
status code, or the log.

Concurrent `/readyz` callers queued on one lock while a round of checks ran,
up to 800 ms each when the store was slow, so a flood of probes could park
tasks without bound. Now one caller runs the round and the others answer at
once from the previous round, or `notReady` before the first one finishes.
