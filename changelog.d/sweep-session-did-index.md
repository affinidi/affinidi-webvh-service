### Fixed — index entries without a session are swept

- The cleanup of expired sessions also removes entries of the index by subject
  (`session-did:`) whose session is gone. They could stay when a service stopped,
  or another process ended the session, between two writes. Nothing used them;
  they only took space.
