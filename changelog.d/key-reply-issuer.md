### Security — a VTA key reply in another issuer's name is not believed

The key fetch (`vta/contexts/secrets/1.0`) checked that the VTA signed the
reply, but not that the reply's `issuer` is the VTA. A reply that names another
issuer is now refused, with the security alert every unbelieved reply raises. A
reply that names no issuer is still accepted: `issuer` is optional, and the
signature says who sent it.
