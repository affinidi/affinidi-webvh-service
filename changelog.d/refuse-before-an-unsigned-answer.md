### Fixed — an edge or watcher that cannot sign answers carries out no task

With its keys withdrawn or signing suspended, an edge server or watcher still
carried out a task sent over HTTPS and then sent no answer. It now refuses
before the task runs, with HTTP 503, as the witness does, and the same document
can be sent again. Until it can sign, the DIDs it serves stay as they are. A
sync of the service's own DID is still applied, because it may bring the
document that lets the service sign again.
