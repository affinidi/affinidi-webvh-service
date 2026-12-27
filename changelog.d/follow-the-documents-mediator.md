### Added — a service moves to the mediator its DID document lists, with no restart

With `mediator_did` left out of the config, the control plane, the server, the
witness, the watcher and the daemon use the mediator their own DID document
lists, and move when it changes. The service first proves that it can connect to
the new mediator, moves its listener there, and goes on answering messages at
the old one for eight days, so a peer with a cached document loses nothing. A
restart in between picks the old mediator up again. If the new mediator cannot
be reached, the service stays on the old one, says so in `GET /api/health`
(`mediatorUnreachable`), and tries again at every reload.

A `mediator_did` in the config still wins. When the document lists another
mediator, the service logs an error and health shows `mediatorPinned`. Setup
writes the setting, so to let an existing node follow its document, remove the
line and restart once.

### Fixed — publishing a service's own DID over its own messaging no longer stalls it

A publish that reached the control plane or the server over TSP or DIDComm and
changed the service's own identity rebuilt the messaging listener from inside
the message being handled, so each waited for the other until the listener gave
up on it. The reload now runs on its own, and the publish is answered at once.
