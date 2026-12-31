### Fixed — completing an offline setup keeps another service's keys

- `setup-offline-complete` replaced the keys in the secret store without asking
  when another setup had stored them under the same name since the preparation.
  It now refuses (exit code 4) before it writes anything, unless the preparation
  was given `--force-reprovision`. Repeating the step after it failed
  part-way still works.
