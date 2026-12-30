### Fixed — the service uses its new keys once the VTA says so

While the VTA replaces one of the service's keys, the DID document lists the
old key first and the new one behind it. The service used the first, so it kept
the old key until the document no longer listed it, and refused the VTA's keys
as incomplete once they left out the old signing key. It now uses the keys the
VTA gives as active, and holds a key-agreement key that retires to decrypt.
While it does not have those yet, it goes on with the ones it holds, also when it
starts again.
