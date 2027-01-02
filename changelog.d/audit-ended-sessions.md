### Added — ended and demoted sessions in the audit log

- When a session is ended or demoted, a line on the `audit` log target names the
  session, its subject, who did it and why. This was so only for a revoked
  passkey, and there only as a number. A session that expires, or that the
  subject's next sign-in replaces, leaves no line.
