### Fixed — setup writes `[vta] context_id`, so a new service fetches its keys

No setup wrote it, and without it the runtime key pull is off: every service
waited for keys imported by hand unless its operator had added the line. Online
setup now asks the VTA which DID the context has and writes `context_id` when it
is the one just minted. When it is another one, as in a context that a second
service shares, setup leaves the line out and says how to give the service a
context of its own.

### Added — a service says that its key pull is off

A service set up with a VTA and without `[vta] context_id` logs a warning once at
start. **Existing installations:** compare `pnm contexts get <id>` with the
service's `server_did`; if they match, set `context_id` to that context. Do not
set a context whose DID belongs to another service. To stay on imports by hand
and silence the warning, set `[identity.key_pull] enabled = false`.
