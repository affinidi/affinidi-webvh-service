### Breaking — `features.didcomm = false` and `features.tsp = false` mean off on purpose

Both settings now have three values. Left out, the service follows its own DID
document: a transport the document starts to list is served with no restart.
`true` serves it whatever the document says. `false` is off on purpose, and a
document that lists the transport no longer turns it on.

A node with `tsp = false` whose DID document lists `TSPTransport` used to take
TSP anyway; it now refuses it. **Remove the line, or set it to `true`,** to go
on taking TSP. `GET /api/health` shows `"warnings": ["tspListedButOff"]` on a
node this applies to, and the `health` command says the same in words.

### Fixed — a message on a transport the config leaves off is no longer lost

The messaging framework acknowledges, and so deletes, a message of a protocol
its listener does not carry. A transport newly listed in a service's DID
document therefore lost its messages, with no log line, until the next reload.
Every listener of the control plane, the server, the witness, the watcher and
the daemon now carries both protocols. A request on a transport that is off on
purpose is answered with a retryable refusal and logged, never dropped.
