### Fixed — the fjall store does not lose a write to a conditional one

With the embedded fjall store, a compare-and-swap, a take and an increment now
exclude every other write to their keyspace, plain writes and batches included.
A write that landed between their read and their write was overwritten: a login
could be undone by a change to the session it replaced.
