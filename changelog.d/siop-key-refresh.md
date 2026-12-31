### Fixed — signing in through a VTA right after a key change

- A login with a `siopIdToken` was refused for as long as the control plane had
  the principal's former DID document in its cache. The document is now read once
  more when the token does not verify against it, at most once in 30 seconds for
  one DID, as for the proofs of Trust Tasks.
- The cached document is kept until the new one has been read, for sign-ins and
  for proofs.
