### Changed — wallet sign-in runs on `vti-oob-server`, and serves the operational exchange

Wallet sign-in (`auth/oob/*`) is now served by `vti-oob-server`, the
implementation of the exchange the VTI services share, in place of this
service's own copy of the state machine. The control plane supplies only what
is its own: the ACL as the rule for who may sign in, its identity as the step
signer, the verifier for the member's `identify` and `grant`, and the console
session `redeem` issues (bearer tokens under `ext`, bound to the browser's
starter key, as before).

Besides the attested exchange (`claim/0.2`, `prove/0.3`, `respond/0.3`, whose
steps are signed for `assertionMethod`), the operational exchange is served:
`claim/0.4`, `prove/0.6` (`identify/0.2`) and `respond/0.4` (`grant/0.4`),
every step signed for `authentication`. The browser wallet plugin uses it, and
falls back to it from `claim/0.2`.

Sign-in records now live in a small local store under the data directory
(`<data_dir>/oob-sign-in`), emptied at every start; as before, no sign-in in
progress survives a restart, and one sign-in's documents must reach one
control-plane instance. `request` and `redeem` replies are signed for
`authentication`, as every other reply.

### Changed — a service at key assurance level 2 keeps signing members in

When the service's own DID separates its keys by role (key assurance level 2
or 3: `keyRoles`, or `keyAssurance.level` above 1), the service signs its Trust
Tasks with its `operational` key (VTI-KEY-081), picked by role rather than as
the first `authentication` entry, and receives on its `messaging` key. Key
roles that name no operational key are refused rather than the attestation key
being used. At level 2 or 3 the attested sign-in exchange is not served: its
versions are answered `unsupportedVersion` (VTI-KEY-087), and a wallet falls
back to the operational exchange. The level is read from the service's own DID
document and read again after its identity changes.

Not yet served: `respond/0.5` (`grant/0.5`), the exchange a wallet uses to sign
in an identity that is itself at key assurance level 2. It needs a
`vti-oob-server` release after 0.36.
