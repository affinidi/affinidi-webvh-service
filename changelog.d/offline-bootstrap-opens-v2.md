### Fixed — offline setup opens the post-quantum bundle its request asked for

Phase 2 of the offline (sealed-bundle) setup failed with `sealed-bundle open
failed: unsupported version: 2`. Since vta-sdk 0.108 the phase 1 request asks
the VTA for a post-quantum (v2, X-Wing) bundle, and the VTA seals one, but
phase 2 still opened v1 bundles only.

Phase 1 now records which suite its request asked for beside the seed (the
secret store's `bootstrap_seed_version`, or a trailing version byte in the
`vta-request` seed file), and phase 2 opens under that suite only: a request
that asked for v2 refuses a v1 bundle, so whoever relays the request cannot
downgrade it to the classical suite. A seed an older build stored, with no
suite recorded, still opens whichever bundle comes back, so a setup already
in flight completes.
