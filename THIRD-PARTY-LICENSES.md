# Third-party licences that carry a notice condition

AegisMANET's own code is MIT OR Apache-2.0. Dependencies under those licences (and the
others `deny.toml` allows) need no entry here beyond what cargo already ships. This
file lists dependencies whose licence asks that anyone who receives the software gets
the licence text or a link to it.

| Crate | Used by | Licence |
| --- | --- | --- |
| [`minicbor`](https://crates.io/crates/minicbor) | `am-leaf` (leaf protocol encoding), `am-identity` (archive payload) | [Blue Oak Model License 1.0.0](https://blueoakcouncil.org/license/1.0.0) |
| [`h3o`](https://crates.io/crates/h3o) | `am-geo` (H3 cells) | [BSD-3-Clause](https://github.com/HydroniumLabs/h3o/blob/master/LICENSE). A firmware or binary release must reproduce that notice in its documentation. |

The Blue Oak Model License is permissive, with no copyleft: it covers only `minicbor`
itself and places no conditions on the rest of this repository. `deny.toml` allows it
for `minicbor` alone.
