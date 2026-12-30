### Fixed — setup prints a grant the VTA accepts

The setup wizards told the VTA administrator to grant the setup key with a
plain `--admin-expires 1h`. The VTA replaces that key with the service's
administrator, and refuses to when the grant has only an expiry, so setup
ended with "provision-integration call failed". They print `--admin-claim-by
1h` now, and the form for a VTA of the Fig release beside it.

The offline steps printed options that `pnm contexts create` does not have.
They name working commands now, and grant the key in the request nothing: the
administrator provisions, so it needs no entry.
