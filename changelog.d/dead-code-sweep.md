### Fixed — the update and sign-in counters count again

`webvh_updates_total`, `webvh_auth_challenges_total`,
`webvh_auth_successes_total` and `webvh_auth_failures_total` (the `metrics`
feature, read through `did-management/server/metrics/0.1`) had read 0 since the
edge's REST management and auth routes were removed (#225): nothing incremented
them. The control plane now counts a committed `did/register`, every challenge
it issues (on any binding), and each `auth/authenticate` that passes or fails
the challenge check.

### Removed — unused `did-hosting-common` API

Nothing in this workspace or its known consumers used these, so they are gone:

- `StepUpAuth` (and its re-export from `did-hosting-control::auth`) and the
  `server::passkey::routes` module with its unrouted `step_up_check` demo
  handler. Step-up is the `auth/step-up/*` Trust Tasks; `AppError::StepUpRequired`
  stays.
- The REST-era wire types `CreateDidRequest`, `CheckNameRequest`,
  `DidRegisterResponse`, `StatsSyncPayload` and `RefreshResponse`, and
  `AuthenticateResponse::{access,refresh}_expires_at_epoch`.
- `server::auth::session::finalize_challenge_session`,
  `server::passkey::store::{store_auth_state, get_all_passkeys}` (the login
  ceremony keeps its state in its own row; `take_auth_state` still reads rows
  opened before that change), `AuthConfig::pending_challenge_retry_after_secs`,
  `AppError::validation_message` and `setup_recipe::peek_service`.
- `SERVICE_TYPE_WEBVH_HOSTING_LEGACY`, documented as accepted on read but read
  nowhere.
- Every `server::store::key_prefix` constant except `DID`. Several no longer
  matched the keys the store writes (`PASSKEY`, `TIMESERIES`).

Unused dependencies were dropped from the server, control, daemon and common
crates, and `webauthn-rs-proto` from the workspace.
