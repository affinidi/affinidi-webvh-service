### Added — ML-DSA-44/65/87 verification methods are hosted, and an ML-DSA `id_token` can sign in

A `did:webvh` document may publish ML-DSA-44, -65 and -87 verification
methods (`Multikey`, multicodec `0x1210` / `0x1211` / `0x1212`). The service
registers and serves them as written; tests hold all three parameter sets to
it, including a log of ML-DSA-87 documents larger than the 64 KiB every task
but `did/register` is held to.

The `siopIdToken` delegation evidence of a proxied `auth/authenticate` may be
an ML-DSA-44, -65 or -87 JWS (RFC 9964) by an ML-DSA key its issuer lists
under `authentication`. The key fixes the algorithm: the header's `alg` must
name exactly the key's algorithm and parameter set (`EdDSA` or `Ed25519` for
an Ed25519 key), so a mismatched or unknown `alg` is refused before the
signature is checked. Before, the header's `alg` was not read at all.

### Changed — a did:webvh log may not name an update key or witness that is not Ed25519

did:webvh 1.0 signs log entries and witness proofs with `eddsa-jcs-2022`
only. `did/register` and the other write paths now refuse a log that names a
non-Ed25519 update key or witness (an ML-DSA key, say) at the version that
names it: no entry or witness proof could ever be signed with it, so such a
log would leave its DID unable to update or to meet its witness threshold. A
log entry proof made with ML-DSA was already refused and still is. Logs
already stored are served as before.

### Security — a Data Integrity proof is held to its cryptosuite's sizes before it is decoded

A Trust Task proof's `proofValue`, and a `did:key` `verificationMethod`, are
now refused when larger than any value their cryptosuite reads (an Ed25519
signature, or an ML-DSA one), before the base58 decoding whose cost grows
with the square of their length.
