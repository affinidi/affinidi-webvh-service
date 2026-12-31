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
- Breaking for users of the library: `OnlineProvisionOutcome::context_id` and
  `VtaSetupOutcome::context_id` are replaced by a `MintedContext`, to be recorded
  after saving.
