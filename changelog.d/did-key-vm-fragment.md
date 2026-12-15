### Changed — ML-DSA did:keys use the `#vm` verification method (did-key spec #78)

The did:key method now gives ML-DSA keys the base64url (`u`) header and a fixed
`#vm` verification-method fragment (`did:key:u…#vm`), so the multi-kilobyte key
is not repeated in every `kid`. A SIOPv2 `id_token` from an ML-DSA did:key is
accepted with the `#vm` kid, and still with the earlier `#<multikey>` one. A
base58btc (`z`) ML-DSA did:key is refused, as the spec requires. Moves to
affinidi-did-common 0.6.5, affinidi-data-integrity 0.11.1, didwebvh-rs 0.10.2 and
trust-tasks-proof 0.48.1, which implement the change.
