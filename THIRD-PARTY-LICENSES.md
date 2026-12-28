# Third-party licences that carry a notice condition

AegisMANET's own code is MIT OR Apache-2.0. Dependencies under those licences (and the
others `deny.toml` allows) need no entry here beyond what cargo already ships. This
file lists dependencies whose licence asks that anyone who receives the software gets
the licence text or a link to it.

| Crate | Used by | Licence |
| --- | --- | --- |
| [`minicbor`](https://crates.io/crates/minicbor) | `am-leaf` (leaf protocol encoding), `am-identity` (archive payload) | [Blue Oak Model License 1.0.0](https://blueoakcouncil.org/license/1.0.0) |
| [`h3o`](https://crates.io/crates/h3o) | `am-geo` (H3 cells) | [BSD-3-Clause](https://github.com/HydroniumLabs/h3o/blob/master/LICENSE). A firmware or binary release must reproduce that notice in its documentation. |
| [`curve25519-dalek`](https://crates.io/crates/curve25519-dalek) | `am-crypto`, `am-trust` and others through `ed25519-dalek` (5.x); `am-cli` through `frost-ed25519` (4.x, threshold root keys) | [BSD-3-Clause](https://github.com/dalek-cryptography/curve25519-dalek/blob/main/curve25519-dalek/LICENSE). A firmware or binary release must reproduce that notice in its documentation. |
| [`spez`](https://crates.io/crates/spez) | `am-backbone`, through iroh (`n0-error`, a build-time macro) | [BSD-2-Clause](https://github.com/m-ou-se/spez/blob/main/LICENSE). Not linked into binaries. |
| [`sha1_smol`](https://crates.io/crates/sha1_smol) | `am-host-iface` (the DHT gateway topic) and the `mainline` DHT client | [BSD-3-Clause](https://github.com/mitsuhiko/sha1-smol/blob/master/LICENSE). A binary release must reproduce that notice in its documentation. |
| [`encoding_rs`](https://crates.io/crates/encoding_rs) | `am-mail` (character sets of mail) | Apache-2.0 or MIT, and [BSD-3-Clause](https://github.com/hsivonen/encoding_rs/blob/main/LICENSE-WHATWG) for its tables. A binary release must reproduce that notice in its documentation. |
| [`webpki-roots`](https://crates.io/crates/webpki-roots), [`webpki-root-certs`](https://crates.io/crates/webpki-root-certs) | `am-backbone`, through iroh (TLS roots for relays) | [CDLA-Permissive-2.0](https://cdla.dev/permissive-2-0/) for the Mozilla CA list. A binary release that includes it must carry that licence text or a link to it. |

The Blue Oak Model License is permissive, with no copyleft: it covers only `minicbor`
itself and places no conditions on the rest of this repository. `deny.toml` allows it
for `minicbor` alone.
