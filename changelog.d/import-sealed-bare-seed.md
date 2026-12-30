### Fixed — `import-sealed` opens a bundle with the seed `pnm bootstrap request` keeps

pnm asks for a post-quantum seal by default and keeps a bare 32-byte seed, which
`import-sealed` read as a classical request and refused. The name of pnm's seed
file (`<bundle id>.v2.key`) now says which seal was asked for, and no other is
accepted. Under a name that records nothing, the bundle's own version decides,
and `import-sealed` warns if the bundle is sealed with X25519 alone.

The identity rotation runbook now has the step that fetches the raised log, where
pnm keeps the seed, what a classical seal costs, how to go hybrid while the
service runs, and the right a credential needs for a rotation without a break.
