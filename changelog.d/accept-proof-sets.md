### Added — Trust Task proof sets, and ML-DSA proofs

- Every hosting node accepts a `proof` that is an array (Trust Tasks SPEC
  §4.7.4) when every member verifies and all are by the document's issuer. A
  VTA whose DID lists an Ed25519 and an ML-DSA key can now sign with both.
  Before, every proof set was refused, and so was every ML-DSA proof.
- A node whose own DID document declares `cryptoPosture: hybrid` requires the
  post-quantum proof of an issuer that publishes a key for one; at `pq` it
  requires one of every issuer. The posture is read from the document in force,
  so a change to it takes effect without a restart. Other nodes accept a single
  proof as before.
- A hybrid node signs its own requests and replies with both keys for a peer
  that is hybrid too, and with one for any other.

**Upgrade order:** update the hosting nodes before the VTAs that send them proof
sets, and set a node's document to `hybrid` last: from then on it refuses a
single Ed25519 proof from a caller that lists an ML-DSA key.
