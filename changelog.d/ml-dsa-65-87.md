### Added — an ML-DSA `id_token` key may be an AKP `publicKeyJwk` or an ML-DSA `did:key`

The `siopIdToken` delegation evidence of a proxied `auth/authenticate` may now
be signed by an ML-DSA-44, -65 or -87 key its issuer publishes as an RFC 9964
AKP `publicKeyJwk` (`JsonWebKey` / `JsonWebKey2020`), as well as a `Multikey`.
`alg` names the parameter set and `pub` must have its length; a JWK carrying
`priv`, a method carrying both `publicKeyJwk` and `publicKeyMultibase`, and any
JWK that is not AKP are refused. An issuer may also be an ML-DSA `did:key`
(as affinidi-did-common 0.6.2 mints one): its key is read from the identifier,
and the `kid` must be its one verification method. In every case the key still
fixes the algorithm, so the header's `alg` must name exactly its parameter set.

Session keys and the `auth/oob` bound key stay Ed25519, and so do a
`did:webvh` log's update keys and witnesses.

### Changed — the TDK floors move to the ML-DSA-65/87 release

affinidi-data-integrity 0.10.1 (`mldsa65-jcs-2024`, `mldsa65-rdfc-2024`, and
the TDK-defined `mldsa87-jcs-2024`), affinidi-crypto 0.5.2,
affinidi-secrets-resolver 0.7.2, affinidi-did-common 0.6.2 (with `ml-dsa`),
affinidi-messaging-didcomm 0.17.2 and affinidi-messaging-sdk 0.54.5. The lock
also moves serde off the yanked 1.0.229 to 1.0.230.

Data Integrity proofs on Trust Tasks still refuse ML-DSA, for every parameter
set: trust-tasks-proof (≤ 0.46) maps no ML-DSA multicodec in its
`CachedDidResolver`, and admits no base64url `proofValue`, which
`mldsa65-jcs-2024` uses. Tests pin both refusals and lift with the
trust-tasks-proof release that fixes them.
