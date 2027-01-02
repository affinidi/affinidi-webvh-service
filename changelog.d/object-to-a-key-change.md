### Changed — the service objects to a key change it could not follow before the new keys are published

- When the VTA delivers new keys, the service now checks whether it could still
  sign without the keys they replace: it needs an Ed25519 key, and an ML-DSA-65
  key as long as its DID document lists one. If it could not, whichever keys go,
  it does not say that it has loaded the new ones. The VTA then publishes
  nothing, and an administrator can still end the change with
  `pnm did-mgmt key-changes abort`. Before, the service found out only after the
  new keys were published, when the change could no longer be ended.
- The log says so, at most once an hour. If only some choices would stop the
  service, it answers as before and the log names the key it needs.
- Adding keys to an identity that keeps its own (a raise) is never objected to.
