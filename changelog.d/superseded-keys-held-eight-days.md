### Changed — a superseded key is kept eight days by default, not one hour

With `[identity] rotation_grace_period` left out, a key-agreement key the DID
document no longer lists goes on decrypting for the time a peer may use a cached
copy of the old document (a day, or the DID's own `ttl` if longer, up to thirty
days) plus the seven days a mediator may keep a message queued. One hour lost
whatever arrived later than that. A service that uses no mediator keeps the key
for the cache time only, one day unless its `ttl` is longer.

A period set in the config still applies as it is, and `"0"` still retires a key
at once. A revoked key is not kept, and a key released with a `holdUntil` is
kept until then, as before.

### Breaking — a grace period of more than ninety days is refused

`[identity] rotation_grace_period` above `"90d"` stops the service at start-up,
naming the setting, and `--grace` above it is refused.
