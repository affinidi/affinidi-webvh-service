### Fixed — a service told to stop while it starts shuts down in order

- `SIGTERM` and `SIGINT` were handled only once a service had finished starting.
  Before that they ended the process at once, though its port was open already.
  The server, control plane, witness, watcher and daemon now handle them from
  before the port opens: the service finishes its start and then stops in order.
