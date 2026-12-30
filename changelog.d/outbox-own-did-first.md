### Fixed — a hosting server's own DID no longer waits behind an update that cannot be delivered

The control plane sends each server its updates in order, and one that is not
acknowledged holds up the rest, for up to 19 hours. An update of the server's
own DID could wait there, although the server may be unreachable until it has
exactly that update. While the first update waits, the server's own DID now
goes ahead of it, unless an assign, unassign or purge of its domain is queued
before it. All other updates keep their order, and an older version of a DID is
never sent after a newer one. When a server registers, its own DID is queued by
itself instead of in a batch.
