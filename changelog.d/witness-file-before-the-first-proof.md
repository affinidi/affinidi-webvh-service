### Fixed — a DID resolves after the change that gives it its first witnesses

- A change that first names witnesses needs no proof by them yet, so no proof is
  stored, and `did-witness.json` was answered with `404`. did:webvh asks for the
  file as soon as a DID has witnesses, and resolvers refused the DID until its
  next change. The daemon, the edge server and the watcher now answer `[]` while
  the log they serve names witnesses and no proof is stored. Other DIDs keep
  the `404`. The `[]` goes out with `Cache-Control: no-cache`, so that no cache
  holds it past the first proof.
