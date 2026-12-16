### Fixed — a rollback no longer removes a deactivation or a change to a DID's log parameters

`did/rollback` cut a did:webvh log back to any earlier version. Entries
that deactivated the DID, or changed its parameters (`updateKeys`,
`nextKeyHashes`, `witness`, `watchers`, `portable` or `method`), went with
the rest, so the log served afterwards could name update keys, witness
rules or watchers the controller had replaced, or a DID it had
deactivated. A rollback now refuses to remove such an entry, for owners
and administrators alike, and leaves the log unchanged. An entry that
changes only `ttl`, a cache hint, still rolls back. To undo one of the
other changes, publish a new version signed with the current update key.
Rolling back document-only changes works as before.
