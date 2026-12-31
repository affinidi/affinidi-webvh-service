### Fixed — index entries without a session are swept

- The cleanup of expired sessions also removes entries of the index by subject
  (`session-did:`) whose session is gone. They could stay when a service stopped,
  or another process ended the session, between two writes. Nothing used them;
  they only took space.
- It writes a missing entry back, as it does for the index by session key, so
  that a change to an ACL entry finds every session of its subject.
- A session record that cannot be read no longer ends the cleanup: it is skipped
  with a warning, and the rest is cleaned up.
