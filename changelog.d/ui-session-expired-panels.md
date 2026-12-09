### Fixed — the console's panels no longer print "proof verification failed" when the session expires

When a session ended — a renewal refused because it had idled out, been
revoked or reached its absolute lifetime — the console showed "Session expired
— sign in again", but a panel whose read was in flight at that moment (the DID
list, for one) printed the control plane's raw `proofInvalid` text under it.
The read had been signed as the session's subject and was then sent without
the session's bearer, so the control plane could only refuse its proof.

- A read signed as the session's subject is no longer sent once the session
  has ended; it fails as the session ending.
- A proof refusal on such a read counts as a session failure, not a task
  failure, and every error message for a session failure is the same
  sentence ("Your session has ended. Sign in again."), never the verifier's
  wording. The mapping lives in the console's one error module.
- While the session-expired prompt is up, panels show nothing of their own for
  a session failure (no error box, no "refresh failing"), and signing back in
  as the same operator reloads them. Any other failure still shows its
  message.

### Fixed — opening a DID that is still "Pending upload" no longer logs a 422

The DID page asked a reserved slot for its log, which it does not have yet, so
the control plane answered `notFound` (HTTP 422) — harmless, handled, but
shown in the browser's console on every open of a DID just created. The log
is now read only when the record says one has been published.
