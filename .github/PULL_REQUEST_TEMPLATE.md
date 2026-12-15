## What and why

<!-- What this change does and the need behind it. Link the issue if there is one. -->

## How it was tested

<!-- Tests added or run, simulator scenarios, bench or radio checks. -->

## Checklist

- [ ] Every commit is signed off (`git commit -s`), per the DCO.
- [ ] `cargo fmt`, `cargo clippy -D warnings`, `cargo test` and `cargo deny check` pass.
- [ ] `no_std` crates still build for the embedded targets.
- [ ] In scope: humanitarian use, nothing for targeting, tracking or weapon control.
- [ ] No export-controlled techniques (anti-jam, programmable spreading or hopping,
      non-standard cryptography).
- [ ] Radio rules still enforced: no encryption on amateur bands, callsign ID, licence
      profile limits.
- [ ] New dependencies have allowed licences, and THIRD-PARTY-LICENSES.md is updated
      if needed.
- [ ] AI-assisted? Say so here. Your sign-off confirms you have reviewed every line:
