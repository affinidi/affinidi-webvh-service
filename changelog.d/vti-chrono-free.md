### Breaking — the VTI crates move to their chrono-free releases: vta-sdk 0.110, vti-common 0.86, vti-secrets 0.59

`vta-sdk` 0.110, `vti-common` 0.86 and `vti-secrets` 0.59 (with `vti-specs`
0.30, `affinidi-vc` 0.4) no longer depend on `chrono`
(RUSTSEC-2026-0543, affinidi-tdk-rs#1176), and they stay on the affinidi-tdk
0.55 generation, so this workspace does too. `chrono` is now out of every
shipped graph: `cargo tree -i chrono -e normal,build --workspace
--all-features` is empty.

BREAKING for Rust consumers of `did-hosting-common`: vta-sdk types cross its
API (`vta_setup::write_offline_bootstrap_request` and the setup flows take a
`vta_sdk::provision_client::ProvisionAsk`), and `ProvisionAsk::validity` is
now a `std::time::Duration` (was `chrono::Duration`). Build the ask with
vta-sdk 0.110.

The offline bootstrap request's 7-day `validUntil` window is unchanged; it is
now a plain `std::time::Duration` rather than a multiple of the SDK's
15-minute default. A test pins it.

`vti-specs` 0.30 requires `vti-specs-vtc` >= 0.14.1 and `vti-specs-vtn` >=
0.6.2, so the lock keeps a single `trust-tasks-rs` without holding those two
up by hand.

`chrono` remains only in the dev graph, through the test mediator fixture
(`affinidi-messaging-test-mediator` 0.62, whose mediator still uses chrono),
so the `RUSTSEC-2026-0543` ignore in `deny.toml` stays, re-commented for that
path. That mediator serialises chrono types without enabling chrono's `serde`
feature, which vta-sdk / vti-common used to turn on for it; `did-hosting-control`
and `did-hosting-daemon` name `chrono` with `serde` as a dev-dependency to
keep the fixture compiling. Both go when the fixture moves to the chrono-free
mediator.
