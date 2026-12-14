### Breaking — the VTI crates move to their chrono-free releases: vta-sdk 0.110, vti-common 0.86, vti-secrets 0.59

`vta-sdk` 0.110, `vti-common` 0.86 and `vti-secrets` 0.59 (with `vti-specs`
0.30, `affinidi-vc` 0.4) no longer depend on `chrono`
(RUSTSEC-2026-0543, affinidi-tdk-rs#1176). They stay on the affinidi-tdk 0.55
generation, so this workspace does too. The test mediator fixture moves with
them to 0.63 (dev), which is also chrono-free. `chrono` is now out of the
dependency graph entirely: `cargo tree -i chrono -e all --workspace
--all-features` is empty, and the `RUSTSEC-2026-0543` ignore is removed from
`deny.toml`.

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

`Cargo.lock` still lists a `chrono` package: `serde_with` names it in weak
optional features, which cargo records in the lock without building it
(rust-lang/cargo#10801). `cargo deny` does not report it; a lockfile-only
scanner such as `cargo audit` still does.
