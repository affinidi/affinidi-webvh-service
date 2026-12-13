### Fixed — a rollback no longer removes a deactivation or a change to a DID's update keys, pre-rotation or witnesses

`did/rollback` cut a did:webvh log back to any earlier version. Entries
that deactivated the DID, or changed its `updateKeys`, `nextKeyHashes` or
`witness` parameters, went with the rest, so the log served afterwards
could name update keys or witness rules the controller had replaced, or a
DID it had deactivated. A rollback now refuses to remove such an entry,
for owners and administrators alike, and leaves the log unchanged. To
undo one of these changes, publish a new version signed with the current
update key. Rolling back document-only changes works as before.
