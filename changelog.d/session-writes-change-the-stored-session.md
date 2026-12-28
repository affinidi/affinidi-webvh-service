### Fixed — a session is changed as it is stored

The control plane's step-ups, and the limits it puts on a mandate-backed login
and on a refresh, change the session as it is stored at that moment. A session
that has ended is reported as ended.

A refresh replaces the session only while it still issues the refresh token
presented, and keeps activity and step-ups that landed meanwhile. The activity
record and demotions change the stored session too.

`did-hosting-common` gains `server::auth::session::update_session_with`, which
changes a session under its row lock and says whether it was updated, refused
or gone, and `rotate_session` and `DidHostingSessionStore::for_refresh` for a
refresh.
