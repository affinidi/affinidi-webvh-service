### Changed — keys and signatures are held to a length

- The proof of a voucher in a guest registration is held to the size its
  cryptosuite uses, as the proofs of Trust Tasks already are.
- A did:webvh log or witness file whose proof has a `proofValue` or
  `verificationMethod` of more than 8,192 characters is refused.
- A session key of more than 64 characters is refused before it is decoded. An
  Ed25519 key has 48.
