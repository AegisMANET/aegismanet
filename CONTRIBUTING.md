# Contributing to AegisMANET

Thanks for helping. AegisMANET is a delay-tolerant radio mesh for disaster
response. This page says what we accept, what we can't accept and why, and how to get a
change merged.

For anything larger than a small fix, please open an issue first, so we can agree on
the approach before you spend time on it.

## Scope: humanitarian use only

AegisMANET exists to carry SOS alerts, medical triage logs, shelter maps, family
reunification and everyday community messages when normal infrastructure fails.

We do not accept features whose main purpose is harm or coercion, including:

- target detection, tracking, recognition or correlation of people, vehicles or
  transmitters;
- weapon, fire or drone flight control, or low-latency control links of any kind;
- locating or fingerprinting third-party transmitters;
- covert operation designed to hide a station from regulators or the people around it.

Some legitimate features sit close to that line. The maintainers will use their best judgement in choosing what is in scope for our chosen mission of positive, helpful contribution in times of crisis. The maintainers will decide openly and in consultation with our contributor community and qualified legal advice.

## Export control

AegisMANET is published as open source for compatibility and compliance with export control regulations. That
only works if the code itself contains nothing controlled. Please do **not** submit:

- anti-jamming, low-probability-of-intercept or low-probability-of-detection techniques;
- spread-spectrum codes or frequency-hopping patterns that users can program, or fast
  hopping designed for jamming resistance;
- home-grown, modified or non-standard cryptography.

We use audited crates that implement standard, published algorithms (Ed25519, X25519,
ChaCha20-Poly1305, and TLS 1.3 via `rustls`). Contributions outside these limits will be
closed without review. Please also don't paste code or text from proprietary,
classified or export-controlled sources. See [docs/EXPORT-CONTROL.md](docs/EXPORT-CONTROL.md).
None of this is legal advice; you are responsible for your own compliance.

## Radio law

AegisMANET drives real transmitters, so code must keep operators legal by default:

- **Amateur bands carry no encryption.** Messages sent under an amateur license must not
  be encoded to obscure their meaning (for example 47 CFR 97.113 in the US). Signatures
  that leave content readable are generally accepted; confidentiality is not. Keep the
  code paths that enforce this intact.
- **Amateur stations identify themselves.** Traffic on amateur links carries the
  operator's callsign, as the rules require.
- **Transmit only where the active license profile allows.** Band tables, power limits
  and duty cycles are enforced in code. Changes that relax them need a cited rule.
- **Default builds must be legal without a license.** Anything that needs a license is
  off until an operator enables it with a callsign and a license declaration.

See [docs/design/radio-licensing.md](docs/design/radio-licensing.md).

## Dependencies and licenses

AegisMANET's own code is `MIT OR Apache-2.0`. Dependencies must be compatible with that,
and `cargo deny check` enforces it:

- **Allowed:** MIT, Apache-2.0, BSD-3-Clause, ISC, Unicode-3.0 and, crate by crate,
  MPL-2.0 (file-level copyleft) and Blue Oak 1.0.0.
- **Not allowed:** GPL, LGPL, AGPL or other strong copyleft licenses, and anything
  unlicensed. Talking to a GPL program over a network or process boundary is fine;
  linking it is not.
- Add a new license to `deny.toml` only with a maintainer's approval, and if the license
  asks that recipients get its text, add the crate to
  [THIRD-PARTY-LICENSES.md](THIRD-PARTY-LICENSES.md).
- Prefer small, well-maintained, `no_std`-friendly crates with `default-features = false`.
  Crates come from crates.io only; no git dependencies.

## Rust conventions

- **Core crates are `no_std`.** `am-types`, `am-wire`, `am-crypto`, `am-platform`,
  `dtn-core`, `am-storage-flash` and `am-transport-serial` must build for
  `thumbv7em-none-eabihf` and `thumbv8m.main-none-eabihf` without `std` or `alloc`.
  Use `heapless` collections and fixed capacities; no panics on untrusted input.
- **`std` is opt-in** through a `std` feature in those crates. Host-only crates may use
  `std` freely but avoid that if you expect your code to run in firmware destined for AegisMANET microcontroller-driven nodes.
- **Platform traits stay in `am-platform`.** `dtn-core` stays generic over them so the
  same engine runs in the simulator, on the bench and on radios.
- **No `unsafe`** outside drivers and FFI, and every `unsafe` block gets a `// SAFETY:`
  comment.
- **Tests:** new behaviour needs a test. Wire-format changes need conformance vectors in
  `am-conformance`.

Before opening a PR, run:

```sh
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo deny check
cargo build --target thumbv8m.main-none-eabihf -p dtn-core -p am-wire -p am-crypto
```

## Developer Certificate of Origin

Every commit must be signed off under the
[Developer Certificate of Origin](https://developercertificate.org/), which certifies
that you wrote the change or otherwise have the right to submit it under the project's
license:

```sh
git commit -s
```

This adds `Signed-off-by: Your Name <you@example.com>`, which must match the commit's
author. A CI check enforces it. To fix a branch, run `git rebase --signoff main` and
force-push.

Unless you explicitly state otherwise, any contribution intentionally submitted for
inclusion is dual licensed as `MIT OR Apache-2.0`, without additional terms.

## AI-assisted contributions

AI-generated code, tests and documentation are welcome, on two conditions:

- **Disclose it.** Say in the PR description that AI tools contributed, for example
  "AI-assisted: drafted with an AI coding tool." There is no need to name the tool or
  quote prompts.
- **A human submits it and answers for it.** The person who opens the PR must have
  reviewed every line and signed off on the submission (`git commit -s`, see above).
  The sign-off certifies the DCO for the whole change, AI-written parts included, so
  be ready to explain any of it in review.

The rules above apply in full. In particular, check AI-written code for license
provenance, export-controlled techniques and radio-law regressions. Unreviewed bulk
output, such as mass refactors or generated issues, will be closed.

## Security issues

Please don't open public issues for vulnerabilities. See [SECURITY.md](SECURITY.md).

## Conduct

Everyone taking part is expected to follow the [Code of Conduct](CODE_OF_CONDUCT.md).
