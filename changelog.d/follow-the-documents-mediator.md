### Added — a service moves to the mediator its DID document lists, with no restart

With `mediator_did` left out of the config, the control plane, the server, the
witness, the watcher and the daemon use the mediator their own DID document
lists, and move when it changes. The service first proves that it can connect to
the new mediator, at start-up as well, moves its listener there, and goes on
answering messages at the old one for eight days, for peers with a cached
document. A restart in between picks the old mediator up again. If the new
mediator cannot be reached, the service stays on the old one, says so in
`GET /api/health` (`mediatorUnreachable`), and goes on trying. Four old
mediators are drained at once; a fifth move gives up the one that would end
first, with an error in the log.

Only a document whose version is proven, and not older than the newest one
seen, moves a service. For a `did:webvh` or a `did:webs` the proof is its
verified log, read from the network when the service does not host it. A
`did:web` has none: such a service stays on the mediator it has, shows
`mediatorNotProven`, and needs `mediator_did`.

A `mediator_did` in the config still wins. When the document lists another
mediator, the service logs an error and health shows `mediatorPinned`.

### Added — health names a mediator that stopped answering

`GET /api/health` shows `"warnings": ["mediatorDown"]` once the mediator in use
has not been connected for a minute, and `didDocumentUnread` beside it when the
service cannot read its own DID document either.

### Fixed — an unreachable mediator no longer keeps the witness or the watcher from starting or stopping

At start both waited for the mediator's DID document for as long as that took,
without looking at their own DID document meanwhile and without an orderly
shutdown. Every service now starts without its messaging connection after ten
seconds and goes on trying to make it.

### Fixed — an older DID document of a service hosted elsewhere is ignored

A witness, a watcher or a server whose DID is hosted by another service took
whatever document the network served as the current one, at start and at every
reload. For a `did:webvh` and a `did:webs` it now compares versions, keeps the
highest seen, and does not go back.

The highest version seen now counts a document the service read and refused, for
instance one that retires the signing key while the new one is not held. Signing
stopped for that reason stays stopped over a restart until a document at least
as new lists the key. That holds for a document first read at a start as well,
which is refused when it lists another signing key and stops signing when it
lists none. A service that hosts its own log refuses to start on an older one put
back meanwhile (`identity-accept-older-log` accepts it). For one hosted
elsewhere, publish a version past the one seen.

Once a version was seen, a document whose history cannot be read is not used in
its place: the service stays on the keys and the mediator it recorded until the
history can be read again.

### Fixed — a service could lose its messaging connection to its own request

A publish that reached the control plane or the server over TSP or DIDComm and
changed the service's own identity rebuilt the messaging listener from inside
the message being handled, so each waited for the other until the listener gave
up on it. `did-management/identity/retire/0.1` over messaging did the same, and
left the service with no listener until a restart. The reload now runs on its
own, retiring a key rebuilds nothing, and a listener that is missing for any
reason is put back.
