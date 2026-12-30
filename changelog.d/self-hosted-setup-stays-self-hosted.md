### Fixed — setup keeps the DID of a daemon or server at that service

When one hosting server was registered at the VTA, setting up a daemon or a
server, from a recipe or with the self-host choice in the wizard, published the
new service's own DID at that other server. With two or more registered, setup
stopped. Setup now tells the VTA that the service serves its own DID log.
