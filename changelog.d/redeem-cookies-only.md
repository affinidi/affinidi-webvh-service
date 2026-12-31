### Breaking — `auth/oob/redeem` no longer returns tokens

- A completed wallet sign-in (`auth/oob/redeem` 0.2 and 0.7) hands its session
  over in `HttpOnly` cookies only, as the specification requires. Its answer
  says who is signed in and until when, and never holds a token.
- `redeem` is accepted only from the address in `public_url`: a request without
  an `Origin` header, or with another, is refused with `403`, and one with an
  `Authorization` header with `400`.
- A program that took its tokens from `redeem` signs in with
  `auth/authenticate/0.3` instead, whose answer still returns them. The console
  needs no change.
