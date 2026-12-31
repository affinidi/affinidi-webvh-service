### Added — console sessions in cookies

- The control plane and the daemon can hand a sign-in's tokens over in
  `HttpOnly` cookies instead of the answer, where no script on the page can read
  them. A browser client asks for it with `X-Console-Session: issue` on
  `auth/oob/redeem`, `auth/passkey/login/finish`, `auth/authenticate` and
  `auth/refresh`, and acts in the session with `X-Console-Session: current`.
- Such a request is accepted only from the address in `public_url`, and is
  refused with `403` from any other, or when no usable `public_url` is set. Each
  action is still signed by the key the session is bound to.
- `POST /api/auth/sign-out` ends the session and clears the cookies.
- Command-line and API clients that sign in with `auth/authenticate` see no
  change: a request without the header gets its tokens in the answer and
  presents them in `Authorization`, as before.
- Before the console uses this, check that `public_url` is exactly the address
  operators open. Give the console a host name that no service you do not trust
  shares on another port: browsers send cookies to every port of a host.
