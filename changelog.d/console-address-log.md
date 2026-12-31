### Added — the log says where the console works

- When it starts, the control plane (or daemon) logs the only address the
  console works at. If nobody can sign in to the console, because `public_url` is
  not set or not usable, it logs a warning with the reason.
