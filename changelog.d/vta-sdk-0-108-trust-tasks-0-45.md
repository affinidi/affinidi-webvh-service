### Fixed — `cargo install` builds again: the workspace moves to vta-sdk 0.108 and trust-tasks-rs 0.45

`cargo install` (which ignores `Cargo.lock`) stopped building: `vti-specs-vtc`
0.13.1 widened its `trust-tasks-rs` requirement to `>=0.44.3, <0.46`, so a fresh
resolve gave it 0.45 while `vti-specs` 0.25 (via vta-sdk 0.102) stayed on 0.44,
and `vti-specs` failed to type-check. The VTI and Trust Tasks families move
together: `vta-sdk` 0.108, `vti-common` 0.84, `vti-secrets` 0.57,
`affinidi-messaging-sdk` 0.54.8, `trust-tasks-rs` 0.45.4, `trust-tasks-https`
0.46.1, `trust-tasks-didcomm` 0.47, `trust-tasks-proof` 0.46.1, and the test
mediator 0.61.

`trust-task-discovery/0.4` is deprecated in trust-tasks-rs 0.45; it is still the
version served (moving to 0.5 changes the wire and is its own change). ML-DSA
signers are still refused on the client-auth path; `mldsa65-jcs-2024` proofs
are now refused at key lookup rather than by their encoding, which
trust-tasks-proof 0.46 accepts.
