### Changed — two more errors for ACL members are signed

- The control plane signs its answer when it turns an ACL member's request away
  because its record of accepted documents is full, or because the document is
  too old for that record. Before, that error was unsigned, and a client could
  not tell it from one written by somebody else.
- An error of the wallet sign-in tasks (`auth/oob/*`) is signed when the key that
  signed the request is in the ACL. Codes and HTTP statuses are unchanged.
- Each document gets at most one such signature. A copy gets the same error
  unsigned, as does a sender outside the ACL. This also applies to a member who
  sends the same document again after the control plane was too busy or its record
  full: the second refusal is unsigned. A new document gets a signed one. A
  document refused as too busy and later answered for good gets that answer
  signed too.
