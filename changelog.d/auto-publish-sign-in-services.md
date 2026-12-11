### Added — a self-managed daemon adds the wallet sign-in services its own DID lacks

A daemon whose own DID was minted before setup added `SignInPortal` and
`TrustTaskHTTPS` (or from an older template) served everything except wallet
sign-in, and the operator had to publish the entries by hand. A
**self-managed** daemon holds its DID's update key, so when the sign-in
self-check finds a required service missing it now publishes a new DID log
version that adds exactly the missing entries, derived from `public_url` with
the same helpers setup uses (the portal only for an `https` origin). It goes
through the control plane's own `did/register` path: the slot's lock, the
append-only check (a second instance racing it loses cleanly), the edge sync
and the own-identity hook. Nothing else in the document changes; an entry
that is present but wrong is still only reported; the log line names what was
published. Not done when the log has pre-rotation or witnesses, or when the
daemon's key is not an update key.

On by default; `[identity] auto_publish_sign_in_services = false` turns it
off. A VTA-provisioned DID is never changed by the daemon: its VTA keeps the
log, so the warning still prints the entries and the `pnm did-mgmt dids edit`
command. For a self-managed daemon the warning no longer points at a VTA.
