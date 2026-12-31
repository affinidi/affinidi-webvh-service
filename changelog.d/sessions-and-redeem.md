### Added — `auth/oob/redeem/0.7`

- The control plane serves `auth/oob/redeem/0.7` beside 0.2. It answers "not
  yet" with a signed next step (HTTP 202), and a declined or cancelled sign-in
  with its state. Only a completed sign-in carries session tokens. The console
  goes on sending 0.2.
- As with 0.2, a completed 0.7 sign-in carries the console's bearer tokens in the
  answer's `ext`, not as `HttpOnly` cookies. The specification asks for cookies
  and no tokens in the body (service item 5). Only a request that asks for
  cookies gets them ("console sessions in cookies"), so for every other this is
  a known deviation, in both versions.

### Changed — a refresh judges a session again when it changed

- When a session changes while it is being refreshed, for example because its
  user was active or a step-up ended, the refresh reads it again and issues
  tokens for the session as it now is. Before, it merged the change into the
  session it had already judged. A session that ended or was replaced meanwhile
  is refused, as before.
- Breaking for users of the library: `DidHostingSessionStore::for_refresh` and
  `DidHostingControlAuthBackend::for_refresh` are gone; the store implements
  `SessionStore::rotate_session`. `session::rotate_session` takes the new refresh
  token instead of the presented one, and returns `false` when the session has
  changed at all.
