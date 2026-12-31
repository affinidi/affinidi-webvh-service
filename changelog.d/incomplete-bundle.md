### Changed — a release that lacks a key still in use keeps every key

- A 2.0 release from the VTA is incomplete when it lacks a key that the service
  holds as active and the DID document still lists, as `vta/contexts/secrets/2.0`
  now defines it. Before, only the first signing and key-agreement key and the
  post-quantum keys were tested, and a key was compared by its public key alone.
- The `active` keys of an incomplete release are now installed beside the held
  ones. Before, nothing was installed, so a replacement for a revoked key could
  wait for an unrelated one. No key is withdrawn, the release does not count as
  loaded, and the service asks the VTA again.

### Added — `identity-confirm-withdrawn`

Lists the keys that the VTA's last release lacked. With `--key` the operator
confirms that one is withdrawn, and the service destroys it at its next fetch.
The service refuses the key from then on; `--undo` has it take the key again when
the VTA releases it, unless the service has seen it revoked on another ground,
or the DID document cannot be read. Every service has the command, and it is run with the
service stopped.
