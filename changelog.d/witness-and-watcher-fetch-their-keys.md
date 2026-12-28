### Added — the witness and the watcher fetch their own keys from their VTA

A witness or watcher that holds a VTA credential now asks its VTA for the keys
its DID document lists and it does not hold, as a control plane, daemon and
server do: on a reload that finds one missing, and once at start. `[identity.key_pull]`
configures it, on by default, and it does nothing without a credential and
`[vta] context_id`, which setup does not write: add the context whose DID is
this service's. Before, a rotation of either needed an operator to bring
the keys, and the watcher had no command to do so.

With it, a VTA's refusal that the context no longer holds the DID withdraws the
identity on these services too. The commands for the way back are now on both:
`identity-clear-withdrawal`, `import-secrets`, `import-sealed` and
`export-sealed`.

A witness or watcher inside the daemon uses the daemon's identity, which the
daemon already fetches.

### Changed — the witness's `import-sealed` and `export-sealed` are those of the other services

They take the same options and make the same checks. The witness's own import
dropped the VTA credential, the retired keys and the extra keys it held, after
which it could neither fetch keys nor read messages sent to a superseded key.
