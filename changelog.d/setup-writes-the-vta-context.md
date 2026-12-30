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

**A witness or watcher whose config already had `[vta] context_id`:** the line
did nothing while it ran, and is used now. Check before the upgrade that it names
the context whose DID is the service's own, that the DID is active at the VTA,
and that its keys are not withdrawn. If the DID is deactivated or its keys are
withdrawn, the service stops and refuses its current keys for good. To hold this
off, set `[identity.key_pull] enabled = false` before the upgrade.

### Changed — a wrong `[vta] context_id` no longer stops a service

A VTA gives one refusal for a context with no DID, a deactivated DID and
withdrawn keys. A service that had never received its keys from the context took
all three as a withdrawal, stopped, and refused its keys for good. It now asks
the VTA which DID the context has. If it has none, or another service's, the
service logs what to correct, goes on with its keys and asks again after a
backoff, at most `[identity.key_pull] max_attempts` times (6 by default). After
that it asks again only when it restarts, when its DID document lists a key it
does not hold, or every `interval_secs` when that is set. So restart the service
once `[vta] context_id` or the context's DID is corrected. If the DID is its
own, it asks for the keys once more, and stops only when that is refused too.

If the VTA refuses the keys and does not say which DID the context has, the keys
may be withdrawn. The service goes on using them, logs a security alert, and
keeps asking at the backoff, with no limit on the attempts, until the VTA says.

A service that an earlier version stopped over a wrong context stays stopped,
and its keys stay refused. The rotation runbook says how it recovers.

The example recipes name a context for each service; all five named the same one.

### Fixed — a witness that cannot sign answers runs no task

With its keys withdrawn or signing suspended, a witness still carried out an
authorised task sent over HTTPS, a key deletion for example, and then sent no
answer. It now refuses before the task runs, with HTTP 503 and the retryable
error `unavailable`; the same document can be sent again.
