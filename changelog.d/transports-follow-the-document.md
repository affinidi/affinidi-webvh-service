### Breaking — `features.didcomm` and `features.tsp` left out now follow the DID document

Both settings now have three values. Left out, the service follows its own DID
document: a transport the document lists is served, and one it starts to list is
served with no restart. `true` serves it whatever the document says. `false` is
off on purpose, at once, and a document that lists the transport no longer
turns it on.

- **A node with both settings left out had messaging off, and now starts it**
  when its DID document lists a messaging service. **Set the transport to
  `false` to stay off.**
- **A node with `tsp = false` whose DID document lists `TSPTransport`** used to
  take TSP anyway; it now refuses it. **Remove the line, or set it to `true`,**
  to go on taking TSP.

A service that starts with a transport set to `false` that its document lists
logs an error, `GET /api/health` shows `"warnings": ["tspListedButOff"]` or
`"didcommListedButOff"`, and the `health` command says the same in words: remove
the line, or publish a document without the service.

### Fixed — a message on a transport the config leaves off is no longer lost in silence

The messaging framework acknowledges, and so deletes, a message of a protocol
its listener does not carry. A transport newly listed in a service's DID
document therefore lost its messages, with no log line, until the next reload.
Every listener of the control plane, the server, the witness, the watcher and
the daemon now carries both protocols. A request on a transport that is off on
purpose is logged and answered with a retryable refusal: an `unavailable` Trust
Task error, or for a DIDComm message that is no Trust Task the problem report
`e.m.me.res.transport-off`. Three kinds are logged and cannot be answered: a
DIDComm message with no authenticated sender, a TSP payload that is no Trust
Task, and one whose answer the mediator does not take.
