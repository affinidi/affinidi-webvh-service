### Fixed — the management UI works again for an administrator whose DID this host holds

Since 0.13.0, a signer whose `did:webvh` this host holds is verified against
the host's stored log. That check also took the management UI's requests,
which a session signs with its own `did:key` on behalf of its subject, so
every UI request from such an administrator was refused with
`proof verification failed` ("verification method does not bind to document
issuer"). The stored-log check now takes only proofs by the signer's own
keys; a session's key is verified as it was before.
