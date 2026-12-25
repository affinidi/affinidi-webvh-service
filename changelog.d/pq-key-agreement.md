### Added — the service uses its post-quantum keys: ML-KEM-1024, X-Wing and ML-DSA-65

The service's own identity now tracks its whole key-agreement set (X25519,
ML-KEM-1024 and `MLKEM768-X25519`) and its ML-DSA operational keys, not only
the X25519 key.

- A rotation that changes only the post-quantum keys is detected: the new keys
  are reloaded in place, on the same websocket, and a key-agreement key the
  document dropped is held over to decrypt for the rotation grace period
  (never a revoked one).
- The ML-DSA-65 operational key the document lists is loaded beside the
  Ed25519 one, so TSP signs hybrid; it is withheld with signing when signing
  is suspended.
- TSP decrypts with held keys the document does not list (held over, staged,
  a retired generation's), named to the messaging SDK; a revoked key is never
  named. Every listener names them on each new connection from the
  messaging framework's on-connect hook, before the first TSP frame is
  unpacked or acknowledged, so no TSP frame sealed to a held key is lost on a
  start, restart or rebuild; a connection that cannot be registered retries
  rather than receive without them.
- A key rotation on the same mediator and transports no longer rebuilds the
  listener: the new keys reach it through the shared resolver, and the
  connection is kept.
- Health is degraded, with a `security_alert` log naming the fix, while the
  document advertises a key the service does not hold (`env=pq-hybrid`
  DIDComm without the ML-KEM-1024 key, a TSP `encryptionKey` without its
  X-Wing key, an ML-DSA operational key).
- The service's listeners share its secrets resolver, so a key it loads or
  drops reaches the running connection at once, and no reconnect brings back
  a dropped key.

`affinidi-messaging-sdk` 0.60.1 and `affinidi-messaging-didcomm-service`
0.48.1 (the on-connect hook).

### Breaking — `ReloadOutcome::KeySetChanged`, `Rotated { listener_changed }`

`did_hosting_common::server::identity::ReloadOutcome` has a new variant for a
reload of the key set without a generation rotation; an exhaustive match on it
needs an arm. `Rotated` gains `listener_changed`. `IdentityGeneration`,
`ResolvedIdentityDoc` and `RequiredKey` have new fields.
`didcomm_profile::build_tdk_profile_for_identity` is test support only
(`test-support` feature).
