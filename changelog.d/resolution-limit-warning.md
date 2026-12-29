### Changed — a service without a resolution limit says so at start

Public DID resolution is unauthenticated, and `[server.resolve_rate_limit]` is
unset by default. An edge, watcher or daemon that resolves DIDs without a limit
now logs a warning at start that names the setting. No request is treated
differently. If a proxy or firewall in front of the service limits requests, the
warning can be ignored.
