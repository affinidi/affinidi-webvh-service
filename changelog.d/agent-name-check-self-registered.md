### Fixed — `agent-name/check` no longer offers a name to an account that may hold none

- A self-registered account is held to its domain's terms and may hold no agent
  names. `agent-name/check` still answered that a free name is available, and
  binding the name was then refused. The check is now refused with
  `permissionDenied`, as binding is, and the message says why.
- An account that an administrator has exempted from the terms is answered as
  before.
- The console says "This account may not hold agent names" under the field.
