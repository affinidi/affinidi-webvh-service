### Changed — keys and signatures are held to a length

- The proof of a Trust Task is held to the size its cryptosuite uses, and a
  key read from a DID document or a `did:key` to 8,192 characters
  (affinidi-encoding 0.2.5).
- A did:webvh log or witness file whose proof has a `proofValue` or
  `verificationMethod` of more than 8,192 characters is refused.
- A session key, the `iss` of a self-issued `id_token`, and a context digest are
  refused before they are decoded when they have more than 64 characters. An
  Ed25519 key has 48, a digest 47.
