### Security — the console's sign-in tokens are out of reach of scripts

- The console no longer holds its access and refresh tokens. They are in
  `HttpOnly` cookies that no script on the page can read. It deletes the tokens
  that earlier versions stored in the browser.
- Signing out ends the session at the control plane even when the browser has
  lost its key.
- A sign-in, a sign-out or a renewal in one tab now applies to every tab of the
  console, and tabs no longer spend each other's refresh token.

### Breaking — the console works only at the address in `public_url`

- Operators can sign in only when the browser's address (scheme, host and port)
  is that of the control plane's or daemon's `public_url`. At any other address
  the sign-in page names the right one instead. Without a `public_url`, or with
  a plain `http` one that is not on the local machine, nobody can sign in to the
  console. Check `public_url` before you upgrade. API and command-line clients
  are not affected.
- Everyone signs in to the console once more after the upgrade.
- `EXPO_PUBLIC_API_BASE`, a build-time setting of the console, is gone: a
  console on another origin than its API is not supported.
- `GET /api/sign-in/readiness` also returns `console`, the address the console
  works at, or `null`.
