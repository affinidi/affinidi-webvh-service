### Changed — a limit on how many DID documents are read again at once

- When a proof does not verify against a cached DID document, the document is
  read once more. At most 64 of these readings now run at the same time, and
  each ends after 10 seconds. A proof that gets no reading is refused, as when
  its DID was already read within the last 30 seconds, and can be sent again.
