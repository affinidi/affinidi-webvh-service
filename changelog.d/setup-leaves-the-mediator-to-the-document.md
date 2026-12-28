### Changed — setup leaves the mediator to the DID document

Setup no longer writes `mediator_did` for a service whose DID is a `did:webvh`
or a `did:webs`, in any of its ways: interactive, from a recipe, online,
offline or self-managed. The DID document it provisions lists the mediator, and
the service follows the document. For a `did:web`, whose document proves no
version and so cannot be followed, setup still writes it. A value written by
hand wins as before.

**To upgrade a node that was set up earlier:** check with the `health` command
that its DID document lists the mediator in use, delete the `mediator_did` line
from its config, and restart it once. Until then it works as before and stays
on the pinned mediator. A container that sets `<PREFIX>_MEDIATOR_DID` pins it
the same way.

On a witness, a watcher or an edge messaging can start up to five minutes after
the DID document is published, when the service next reads it.

### Fixed — `bootstrap-did` and `recreate-did` keep the mediator

Both took the mediator from the config alone, and a DID recreated for a service
without `mediator_did` listed none: the service lost its messaging without a
word. The new DID now lists the mediator, and the transports, of the service's
current DID document, or those it last used, and `--mediator <DID>` names
another. When messaging is not off and none is known, the command refuses and
changes nothing. The DID lists the mediator by its DID; it used to list what the
mediator's own document gives as its DIDComm address, which can be a URL that no
service can follow.

### Changed — `health` names the mediator and why it is used

The `health` command of every service shows the mediator chosen and whether
`mediator_did` or the DID document chose it, and checks that its DID resolves in
both cases. The server configuration in the console shows the mediator in use,
where it showed only a configured one.
