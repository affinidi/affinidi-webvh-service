### Breaking — a key that only an unverified document marks revoked is suspended, not deleted

A did:web document has no history and no signature, so it is not proof that a
key was revoked. When the document of a service's own did:web identity marks
one of its keys `revoked`, the service now **suspends** the key: it refuses it
at once, everywhere a revoked key is refused, raises a `KEY SUSPENDED` security
alert, and keeps the key in the secret store. A key is still deleted when a
history the service validated revokes it (did:webvh, did:scid, did:webs), or on
its owner's authenticated instruction; a suspended key that is later revoked
that way is deleted too. A suspension survives a restart, a backup and a
restore.

BREAKING: the backup format is now v5, which an older release refuses. Do not
downgrade while a key is suspended: an older release does not know
suspensions. In `did-hosting-common`, `ResolvedIdentityDoc::revoked_keys` is
now `revoked`, a `RevokedSet`; `RevokedSet::{in_document, stated, load}` take
the DID whose document they read; `revocation::revoked_keys` is gone
(`RevokedSet::in_document`, `RevokedSet::in_log`). See "A suspended key" in
`docs/identity-rotation-runbook.md`.

### Added — `identity-lift-suspension` lists suspended keys and lifts one

On every service, with the service stopped. It refuses while the current
document still marks the key revoked or cannot be read (`--offline` accepts
the latter), and for a key revoked on verified evidence.

### Changed — a revoked key is recognised in every form a document gives it

A revoked verification method is now matched by key material whether it gives
its key as `publicKeyMultibase`, `publicKeyJwk` (the form of every did:webs
key), `publicKeyBase58` or `publicKeyHex`, for every key type the service
holds, the post-quantum ones included.

A revoked method whose key cannot be read is no longer passed over. In a
validated history (did:webvh, did:scid, did:webs) the service then uses only
keys the latest entry publishes, readable, on a method that is not revoked. It
suspends any other held key, never deletes it, and raises an
`UNREADABLE REVOCATION` security alert that names the method. An entry appended
to the DID log that publishes a suspended key makes it usable again, so no new
DID is needed; `identity-import-log` takes that entry even when no held key is
usable. New keys can be imported ahead of the entry that publishes them, and
are suspended until then. In a did:web document such a method raises the alert
and stops nothing.
