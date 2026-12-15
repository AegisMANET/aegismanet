# Export control

The limit on what this project may depend on or include is **export-control law**, not a
crate count. The project uses audited crates that implement standard, published
algorithms, for example:

- **Ed25519** — signatures
- **X25519** — key agreement
- **ChaCha20-Poly1305** and **XChaCha20-Poly1305** — authenticated encryption
  (XChaCha20 in the STREAM construction for the person identity archive)
- **BLAKE3** — hashing and keyed MACs (identity ids, recipient tags, references)
- **HKDF-SHA256** (RFC 5869) — key derivation
- **Argon2id** (RFC 9106) — password-based key derivation for the identity archive
- **TLS 1.3** via `rustls` — where a bridge talks to IP networks

No home-grown or non-standard cryptography is used, and none will be accepted.

The project does **not** accept contributions of anti-jamming, spread-spectrum,
frequency-hopping for jamming resistance, or other export-controlled techniques.
Such contributions will be closed without review.

This document is not legal advice; contributors are responsible for their own compliance.
