### Breaking — offline setup opens the post-quantum bundle its request asked for

Phase 2 of the offline (sealed-bundle) setup failed with `sealed-bundle open
failed: unsupported version: 2`. Since vta-sdk 0.108 the phase 1 request asks
the VTA for a post-quantum (v2, X-Wing) bundle, and the VTA seals one, but
phase 2 still opened v1 bundles only.

Phase 1 now records which suite its request asked for beside the seed, and
phase 2 opens under that suite only: a request that asked for v2 refuses a v1
bundle, so whoever relays the request cannot downgrade it to the classical
suite.

BREAKING, for code that uses `did-hosting-common` and for stored files:

- `SecretStore::set_bootstrap_seed` takes the suite as a second argument
  (`SealedSuite`), and `get_bootstrap_seed` returns `Option<BootstrapSeed>`
  (seed and suite) instead of `Option<[u8; 32]>`. An implementer of the trait
  stores the suite with the seed, in the same write, and clears both
  together. A caller passes `info.suite` from `OfflineRequestInfo` /
  `OfflinePreparedInfo` when it persists the seed.
- `open_offline_bootstrap_response` takes `&BootstrapSeed` instead of
  `&[u8; 32]`, and `run_vta_for_recipe`'s `offline_complete_seed` is an
  `Option<BootstrapSeed>`. Pass what `get_bootstrap_seed` returns, or
  `OfflineRequestInfo::bootstrap_seed()`.
- `OfflineRequestInfo` and `OfflinePreparedInfo` gain a `suite` field and
  `StoredSecrets` gains `bootstrap_seed_version`, so code that builds them
  with a struct literal must set it. `OfflineRequestInfo`'s `Debug` no longer
  prints the seed.
- The secret-store envelope gains a `bootstrap_seed_version` member (1 or 2).
- The `vta-request` seed file is now 33 bytes: the seed, then the version its
  request asked for. A release before this one refuses it ("expected 32"), so
  open a bundle with the build that wrote its request. This build still reads
  a 32-byte file.

A seed an older build stored records no suite. When the recipe still names
the request file phase 1 wrote, the suite is taken from that signed request
(its `kemKey`), provided the request is the one this seed signed. Otherwise
phase 2 opens whichever bundle comes back, still pinned to the out-of-band
digest, so a setup already in flight completes. That suite-less branch will be
removed in the next minor release: finish any offline setup started with an
older build before then.

Running an older build between phase 1 and phase 2 of one setup can leave
this build's `bootstrap_seed_version` beside the older build's seed (the older
build keeps members it does not know). Phase 2 then refuses the bundle as the
wrong suite. It fails closed; restart the setup from phase 1 with one build.

`import-sealed` reads the new seed file too, and refuses a seed whose request
asked for post-quantum sealing: post-quantum DID-secrets export is not
supported yet, and its exporter seals v1 only.
