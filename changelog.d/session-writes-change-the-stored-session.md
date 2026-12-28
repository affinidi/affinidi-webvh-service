### Fixed — a session is changed as it is stored

The control plane's step-ups, and the limits it puts on a mandate-backed login
and on a refresh, change the session as it is stored at that moment. A session
that has ended is reported as ended.

`did-hosting-common` gains `server::auth::session::update_session_with`, which
changes a session under its row lock and says whether it was updated, refused
or gone.
