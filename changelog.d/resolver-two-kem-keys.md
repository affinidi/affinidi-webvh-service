### Fixed — a post-quantum `did:peer:2` with a DIDComm key and a TSP key resolves

`affinidi-did-resolver-cache-sdk` 0.11.5. Such a DID carries an ML-KEM key and
an `MLKEM768-X25519` key, and was refused as over the resolver's 1000-byte size
limit. An ACL entry or sign-in is still limited to a DID of 2048 characters.
