### Added — setup prints the grant for key changes without a break

An online setup now prints the `pnm acl update` command that lets the service
take its DID's new keys before they are in use, filled in with its context and
credential. The VTA's administrator decides whether to run it. It is only for a
service that reaches its VTA over TSP or DIDComm: one that reaches it over REST
only could not fetch its keys any more. The command names only the rights the
service uses, and takes the others away; so does the one in
`docs/identity-rotation-runbook.md`, section 7. A credential that is also used
for other work, such as creating keys, needs those rights: give that work a
credential of its own.

The runbook also said to give each node a credential of its own. That is wrong for
nodes that share one store: they are one service and use the same credential.
