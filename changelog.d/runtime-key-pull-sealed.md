### Added — the runtime key pull fetches hybrid post-quantum key sets over `vta/contexts/secrets/2.0`

The runtime key pull now asks `vta/contexts/secrets/2.0` whenever the VTA
serves it, as read from the VTA's signed discovery answer before anything is
asked. The keys arrive sealed (sealed transfer v3, ML-KEM-1024) to a fresh key
the request names, so a service whose DID document lists ML-DSA-65,
ML-KEM-1024 or X-Wing keys pulls them at runtime instead of waiting for
`import-sealed`. Version 1.0 is asked only for a classical-only document of a
VTA serving no 2.0, and never again for a context once asked with 2.0: that is
recorded before the request is sent, so a request that times out counts too.

A 2.0 release is installed whole or not at all, under the rotation lock: it
must match the service's own DID document, read fresh; its `bundleVersion` may
not be lower than the highest installed; and no key in it may be one the
service has revoked, refused when it halted, or suspended until an operator
lifts it. A key the DID's history does not clear is stored suspended, as by an
import. `active` keys are installed
through the same path as an import. `staged` keys the document does not list
yet decrypt only. `retiring` key-agreement keys decrypt only until their
`holdUntil`. On a higher `bundleVersion`, held keys the release omits are remembered
revoked and destroyed at once: every one, for a release carrying a `staged`
or `retiring` key (made to the holder of record); only the active ones for
any other, so a key held to decrypt keeps its hold until `holdUntil`. When
only an unverified (did:web) document shows an omitted key to be active, it is
suspended instead of destroyed. Keys are withdrawn only by a release that can be
installed: one that brings new keys but leaves out the signing or key-agreement
key the document lists is refused, and withdraws nothing. If the secret store
cannot be written, the withdrawn keys leave memory at once and the next attempt
deletes them. Signing, stopped when a withdrawn key is the current one, resumes
once the reload has moved on to its replacement and every advertised key is
held; no restart is needed. A document that stopped listing the signing key
meanwhile still stops it, until one at least as new lists it. A held `staged` key the release says nothing of stays staged. When
a `staged` key goes live, the key it replaces is kept in the retired set only,
until its hold or grace period ends, a crash midway included. A halt now also refuses the suspended keys the
service holds. After the install the
reload loads keys the document lists and the live set lacks, even when the
document itself is unchanged, so post-quantum keys reach the messaging profile
and the TSP decryption keys as at boot.

Every answer, of either version, must name the request it answers in its
`threadId`, as every VTA release does. One that does not is a failed attempt: it
installs, halts and destroys nothing. An import that takes a new identity, or a
bare key pair, now gives each retired key it carries over an expiry, the end of
the grace period it was given.

A verified `failedPrecondition` withdraws or halts the identity as for 1.0.
`notReleasable` is a refusal. Key material outside the seal raises a security
alert telling the operator to rotate the DID's keys. A classical-only proof
from a VTA whose DID lists an ML-DSA key, or an unsigned reply, fails with a
security alert and changes nothing. A backup carries the 2.0 marker and the
installed `bundleVersion`; a restore never lowers it.
