### Security — a peer's trust-task error can no longer forge log lines

The control plane logs an inbound `trust-task-error` before any proof is
checked. Its peer-supplied `code` and `message` were written to the log
verbatim, so an unauthenticated sender could embed newlines (or ANSI escapes)
to forge log lines, or send one oversized field. Both are now sanitized first:
control characters become spaces, whitespace collapses, and each is capped at
200 characters with the cut marked. Invisible Unicode format characters
(bidi overrides, zero-width marks) are removed too, and the sender is
sanitized the same way.
