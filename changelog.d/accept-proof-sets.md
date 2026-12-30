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
- A node whose DID document lists an ML-DSA-65 key signs every reply it signs
  with both keys, whoever asked. A request carries both when the node's own
  posture is `pq`, always to a `pq` peer, and to a `hybrid` peer once that peer
  has sent a verified proof set itself; any other request carries one Ed25519
  proof, which every release reads. If the node does not hold the ML-DSA-65 key
  its document lists, it does not sign what needs a set, and refuses a task
  before it runs instead of leaving it unanswered. Until it has read its own
  document after a start, it signs nothing that would go with one proof.
- The console accepts a reply signed with a proof set.
- A hybrid node answers a peer whose document lacks the required post-quantum
  proof with a signed refusal, where an edge, watcher or witness used to stay
  silent. The refusal teaches a hybrid sender to use proof sets, and never
  settles an outbox entry: a control plane sends the entry again as a set.
- A `trust-task-error` an edge returns in the HTTPS reply is now handled as one
  that arrives as a message: a retryable one keeps the outbox entry queued,
  where it used to settle it, and one that refuses the document's proof keeps it
  too, whether the edge's release writes `proofInvalid` or, as
  `trust-task-error/0.1` does, `proof_invalid`.
- `identity-proof-sets` lists the DIDs known to accept a proof set, or forgets
  one.

**Upgrade order:** nothing changes for a node whose DID document lists no ML-DSA
key. Before a document lists one, update every hosting node (the control plane
first), and the VTAs, wallets and other clients of that node: one that cannot
read a proof set refuses the node's replies from then on. The VTAs and the
browser plugin at `VTI-Fig` cannot. Set a node's document to `hybrid` last: from
then on it also refuses a single Ed25519 proof from a caller that lists an ML-DSA
key. A control plane from before this release refuses a hybrid edge's replies,
and settles an outbox entry when that edge refuses its proof; the edge's next
registration (every 10 minutes) queues what was missed. A watcher never
registers, so what is lost there comes back only when the DID is published
again.

### Breaking — Rust API of the signing and verifying helpers

- `did_hosting_common`: `BoundError` and `IdentityCommand` have new variants,
  the document-signing helpers take a `DocumentSigner`, and
  `ServiceIdentity::post_quantum_signing_secret` is now
  `post_quantum_signing_key`, which tells "none listed" from "listed but not
  held". `did_hosting_server::messaging`: `build_verifier`, `sign_document` and
  `Refusal` changed. Nothing changes for an operator beyond the entry above.
