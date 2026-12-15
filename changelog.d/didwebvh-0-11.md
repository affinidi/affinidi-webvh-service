### Changed — didwebvh-rs 0.11, vta-sdk 0.111, vti-common 0.87, vti-secrets 0.60

Moves to didwebvh-rs 0.11 together with the VTI release built on it (vta-sdk
0.111, vti-common 0.87, vti-secrets 0.60). A DID log whose
`parameters.method` is unknown is now refused (it was read as
`did:webvh:1.0`), and every proof of a proof set is verified. An ML-DSA log
proof stays refused: this service does not enable `experimental-pqc`, so
did:webvh 1.0 rules apply. The lockfile also takes vta-signing 0.3.1, which
vta-sdk 0.111 needs.
