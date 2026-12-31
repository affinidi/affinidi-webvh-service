### Fixed — online setup saves the new keys before it waits again

- Online setup had the DID, its keys and the VTA credential in memory only while
  it asked the operator for the remaining settings, and while it asked the VTA,
  for up to 60 seconds, which DID the context has. Stopping it there lost them,
  though the VTA had minted the DID. Now every question comes before the VTA
  mints. The config and the secrets are written directly after, and the VTA is
  asked about the context only then.
- `webvh-witness` and `webvh-watcher` setup, and the offline setup of
  `webvh-witness`, now store every key the VTA gave the service. Before, they
  kept only the first signing and key-agreement key.
- Setup now checks before any keys are made that it can write the config and
  that the secret store takes an entry and gives it back. If not, it stops, and
  nothing is minted.
- The wizards refuse when the secret store already holds a service's keys under
  the chosen name, as setup from a recipe does (exit code 4). Choose another
  name, or stop that service and replace the keys with `--force-reprovision`, which `setup` now also
  takes without a recipe, and `setup-offline-prepare` too. A store that cannot be
  read is refused, not taken for empty.
- Files that setup creates (the config, and the state of an offline setup) are
  readable by their owner only. A service that runs as another user than setup
  needs to be given the right to read its config.
- Breaking for users of the library: `inspect_existing` returns a `Result`, and
  the wizards take a `force_reprovision` argument.
- Breaking for users of the library: `OnlineProvisionOutcome::context_id` and
  `VtaSetupOutcome::context_id` are replaced by a `MintedContext`, to be recorded
  after saving.
