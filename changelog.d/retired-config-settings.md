### Added — retired config settings no longer stop an upgrade

Every config table is strict, so a key a release removed stopped the service
at start (`unknown field`). `did-hosting-server`, `did-hosting-control` and
`did-hosting-daemon` now keep a registry of the settings they retired, each
`Ignore` or `Refuse`:

- **Ignore** (`control_url`, `[[watchers]]`, `[watcher_sync]`,
  `step_up_trusted_vta_did`, `[trust_tasks] enforce_proofs = true`, the edge's
  `[limits] default_max_*`, `[secrets] plaintext_mode = false`): the service
  loads without it. At startup it comments the line out of the file in place,
  under `# <date> retired (<binary> <version>): <reason>`, keeping the rest of
  the file byte for byte, its permissions and a `<file>.bak-<date>` copy. A
  secret value is not kept. A read-only file (a ConfigMap) is left alone with
  one warning per line.
- **Refuse** (`[trust_tasks] enforce_proofs = false`, `[secrets.plaintext]`,
  `plaintext_bootstrap_seed`, `plaintext_mode = true`): dropping it would
  weaken a control or change where keys come from, so the service still does
  not start, and the error now says what to do.

`config-migrate [--dry-run]` does the same offline on every binary.
