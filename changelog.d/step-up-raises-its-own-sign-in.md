### Fixed — a step-up raises the sign-in it was opened in

A step-up, approved with `auth/step-up/approve-response` or made with a login
passkey, raises the sign-in it was opened in. An approval stays valid while the
session is refreshed.

A client must send the session's current access token (`Authorization: Bearer`)
when it opens a step-up, with `auth/step-up/start` or with
`auth/passkey/login/start` and `purpose: stepUp`. Without it the start is
refused; so it is over DIDComm and TSP, which carry no session. The session that
`auth/step-up/start` names must be the token's own, and a passkey step-up is for
the session whose token it carries. The console already sends it. The approver's
decision may still come over any transport.

A step-up made with a login passkey is finished before the session is next
refreshed, or opened again. A step-up that is waiting while the service is
updated has to be started again.
