### Fixed — a step-up raises the sign-in it was opened in

A step-up, approved with `auth/step-up/approve-response` or made with a login
passkey, raises the sign-in it was opened in and no later one. It stays open
while the session is refreshed.

A step-up made with a login passkey must send the session's access token with
`auth/passkey/login/start` as well as with the finish, and a refresh in between
means opening it again. A step-up that is waiting while the service is updated
has to be started again.
