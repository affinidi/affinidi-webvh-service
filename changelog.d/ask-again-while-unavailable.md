### Fixed — a service keeps asking for its keys while the VTA answers `unavailable`

A VTA answers `unavailable` to `vta/contexts/secrets` while a change of the DID
is unfinished. The service stopped asking after `[identity.key_pull]
max_attempts`; it now keeps every key it holds and asks at the backoff until
the VTA releases the keys.
