### Fixed — a change of a signing key to another algorithm is followed

- When the VTA replaced a signing key by one of another algorithm, the service
  took the VTA's release for incomplete and kept asking, so the change did not
  go on. A new key now takes the place of an old one whatever its algorithm, as
  `vta/contexts/secrets/2.0` defines it. Every new signing key that the VTA names
  must be in the release and in the DID document.
- If a release lacks more signing keys than the VTA names new ones, none of them
  counts as replaced, and every key is kept.
- A change that raises the DID to another posture adds keys and replaces none.
- The service needs an Ed25519 key, and an ML-DSA-65 key as long as its DID
  document lists one. If the VTA replaces the last one by another algorithm, such
  as ML-DSA-65 by ML-DSA-87, the service keeps the old key and does not answer
  the change. The log says what to do, and the runbook has the steps ("A key
  replaced by another algorithm").
