### Added — signed error replies, and clients that sign with both keys

- The control plane signs a `trust-task-error` as it signs any other reply, with
  both keys where its DID document lists an ML-DSA-65 key, when the request's
  proof verified and its signer is in the ACL. Before, every error but one was
  unsigned. An error that answers anybody else is still unsigned, as is one for
  a document sent again. The HTTP status and the `trust-task-error` payload are
  unchanged.
- The control plane signs its refusal of a document that lacks a post-quantum
  proof once for each document, as the other nodes do. A copy of the document
  gets the same refusal unsigned. A signer outside the ACL gets at most 30
  signed refusals a minute for each client address, or each sender over TSP and
  DIDComm; beyond that they are unsigned.
- `server/info` and capability discovery, which need no proof and are answered
  signed, are limited to 120 a minute together for each client address, or each
  sender over TSP and DIDComm. Beyond that the answer is `unavailable` with
  `retryAfter`. Over TSP and DIDComm, senders outside the ACL also share a limit
  of 600 a minute. The limits are per process. Behind a reverse proxy, set
  `server.trusted_proxies`, as for the other limits: without it every client
  shares one allowance, and the control plane now says so when it starts.
- `send-trust-task` and `fetch-metrics` accept the secrets bundle of a DID as
  `--key`, beside a `did:key` file, and sign with both keys of a DID that lists
  an Ed25519 and an ML-DSA-65 key. A control plane at `cryptoPosture: pq` refuses
  a `did:key`.
- `WebVHClient::sign_with` and `WitnessClient::new` take `RequesterKeys`, which
  hold both keys. They send two proofs to a `pq` service, from a `pq` DID, and
  once the service has refused one; any other request carries one, as before.

An older edge, watcher or client reports a signed error over HTTPS by its HTTP
status and body instead of by its code alone. It is an error to them as before.

### Breaking — Rust API of `WitnessClient::new`

- `WitnessClient::new` takes `impl Into<RequesterKeys>` where it took a
  `Secret`. A `Secret` still works; a call that relied on type inference for that
  argument may need a type.
