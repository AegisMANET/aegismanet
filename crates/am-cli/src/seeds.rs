//! `am-cli seeds`: signed seed lists of long-lived gateways, for DNS TXT records.
//!
//! A gateway that cannot find any other gateway reads these lists (see
//! `am_catalog::seeds`). `make` reads a TOML file naming the gateways, signs the list
//! with a root's shares or an issuer key, and prints the TXT records in zone-file form;
//! nodes accept the list only if its signer is one of their `[trust]` roots with the
//! `backbone.seeds` role, or one of the backbone driver's `seed_signers` (by default the
//! project's seed-list key). `show` decodes and checks records.
//!
//! The list file:
//!
//! ```toml
//! # Published at _gateways.aegismanet.org
//! [[gateway]]
//! name = "Example gateway 1"          # for people; not published
//! key = "<64 hex digits: the gateway's node key>"
//! endpoints = ["gw1.example.org:7400", "203.0.113.5:7400"]
//! ```

use std::path::{Path, PathBuf};

use am_catalog::seeds::{MAX_SEEDS, MAX_SEED_ENDPOINTS};
use am_catalog::{Seed, SeedList, SeedListBody};
use base64::Engine as _;
use clap::Subcommand;
use serde::Deserialize;

use crate::trust::{hex, minutes_text, now_min, signer_from, unhex32, write_new};

type R<T> = Result<T, String>;

const PREFIX: &str = "aegisseeds1:";
const B64: base64::engine::GeneralPurpose = base64::engine::general_purpose::URL_SAFE_NO_PAD;
/// Longest string in one TXT record (bytes); longer records are split into strings.
const TXT_STRING: usize = 255;

/// `am-cli seeds` subcommands.
#[derive(Subcommand)]
pub enum Cmd {
    /// Sign a seed list and print its DNS TXT records.
    Make {
        /// The list (TOML, `[[gateway]]` tables).
        list: PathBuf,
        /// Domain the records go under, for the zone-file lines.
        #[arg(long, default_value = "_gateways.aegismanet.org")]
        domain: String,
        /// Days until the list expires.
        #[arg(long, default_value_t = 90)]
        days: u32,
        /// Root share files (signing as a root): at least the threshold.
        #[arg(long = "share")]
        shares: Vec<PathBuf>,
        /// Issuer key file (signing with a single key).
        #[arg(long)]
        key: Option<PathBuf>,
        /// Also write the records, one per line, to this file.
        #[arg(long)]
        out: Option<PathBuf>,
    },
    /// Decode and check seed list records (`aegisseeds1:...`, one per line, or zone-file
    /// lines).
    Show {
        /// File with the records.
        records: PathBuf,
        /// The root key (64 hex digits) the list must be signed by.
        #[arg(long)]
        root: Option<String>,
    },
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ListFile {
    #[serde(default)]
    gateway: Vec<GatewayEntry>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct GatewayEntry {
    /// For people, and for error messages; not published.
    #[serde(default)]
    name: Option<String>,
    key: String,
    #[serde(default)]
    endpoints: Vec<String>,
}

/// Run one subcommand.
///
/// # Errors
/// What went wrong, for the operator.
pub fn run(cmd: Cmd) -> R<()> {
    match cmd {
        Cmd::Make {
            list,
            domain,
            days,
            shares,
            key,
            out,
        } => make(
            &list,
            &domain,
            days,
            &shares,
            key.as_deref(),
            out.as_deref(),
        ),
        Cmd::Show { records, root } => show(&records, root.as_deref()),
    }
}

fn read_list(p: &Path) -> R<Vec<Seed>> {
    let text = std::fs::read_to_string(p).map_err(|e| format!("{}: {e}", p.display()))?;
    let f: ListFile = toml::from_str(&text).map_err(|e| format!("{}: {e}", p.display()))?;
    if f.gateway.is_empty() {
        return Err(format!("{}: no [[gateway]] entries", p.display()));
    }
    f.gateway
        .iter()
        .map(|g| {
            if g.endpoints.len() > MAX_SEED_ENDPOINTS {
                return Err(format!(
                    "gateway {}: at most {MAX_SEED_ENDPOINTS} endpoints",
                    g.key
                ));
            }
            let label = g.name.as_deref().unwrap_or(&g.key);
            if g.key.trim().eq_ignore_ascii_case("placeholder") {
                return Err(format!(
                    "gateway '{label}' still has a placeholder key: put in the gateway's node key (`am-node peer-info` on it)"
                ));
            }
            Ok(Seed {
                key: unhex32(&g.key).map_err(|e| format!("gateway '{label}': {e}"))?,
                endpoints: g.endpoints.iter().map(|e| e.as_bytes().to_vec()).collect(),
            })
        })
        .collect()
}

/// A TXT record's text in zone-file form: quoted strings of at most 255 bytes.
fn zone_line(domain: &str, text: &str) -> String {
    let parts: Vec<String> = text
        .as_bytes()
        .chunks(TXT_STRING)
        .map(|c| format!("\"{}\"", String::from_utf8_lossy(c)))
        .collect();
    format!("{domain}. 3600 IN TXT {}", parts.join(" "))
}

fn make(
    list: &Path,
    domain: &str,
    days: u32,
    shares: &[PathBuf],
    key: Option<&Path>,
    out: Option<&Path>,
) -> R<()> {
    let seeds = read_list(list)?;
    let signer = signer_from(shares, key)?;
    let issued = now_min();
    let expires = issued.saturating_add(days.saturating_mul(24 * 60));
    let mut texts = Vec::new();
    // More gateways than fit one list: several lists, same issue time, side by side.
    for chunk in seeds.chunks(MAX_SEEDS) {
        let body = SeedListBody {
            signer: signer.public()?,
            issued,
            expires,
            seeds: chunk.to_vec(),
        };
        let msg = body
            .signed_bytes()
            .map_err(|e| format!("list refused: {e:?}"))?;
        let l = body
            .with_signature(signer.sign(&msg)?)
            .map_err(|e| format!("signature refused: {e:?}"))?;
        texts.push(format!("{PREFIX}{}", B64.encode(l.encode())));
    }
    println!(
        "; seed list signed by {}, {} gateway(s), expires {}",
        hex(&signer.public()?),
        seeds.len(),
        minutes_text(expires)
    );
    for t in &texts {
        println!("{}", zone_line(domain, t));
    }
    if let Some(o) = out {
        write_new(o, &format!("{}\n", texts.join("\n")))?;
    }
    Ok(())
}

fn show(records: &Path, root: Option<&str>) -> R<()> {
    let text =
        std::fs::read_to_string(records).map_err(|e| format!("{}: {e}", records.display()))?;
    let root = root.map(unhex32).transpose()?;
    let mut n = 0;
    for line in text.lines() {
        // A zone-file line: join its quoted strings.
        let joined: String = if line.contains('"') {
            line.split('"').skip(1).step_by(2).collect()
        } else {
            line.trim().to_owned()
        };
        let Some(b64) = joined.strip_prefix(PREFIX) else {
            continue;
        };
        n += 1;
        let l = B64
            .decode(b64)
            .map_err(|e| format!("record {n}: {e}"))
            .and_then(|b| SeedList::decode(&b).map_err(|e| format!("record {n}: {e:?}")))?;
        if root.is_some_and(|r| r != l.signer) {
            return Err(format!(
                "record {n}: signed by {}, not by the given root",
                hex(&l.signer)
            ));
        }
        println!(
            "record {n}: signed by {}, issued {}, expires {}{}",
            hex(&l.signer),
            minutes_text(l.issued),
            minutes_text(l.expires),
            if l.current(now_min()) {
                ""
            } else {
                " (EXPIRED)"
            }
        );
        for s in &l.seeds {
            let eps: Vec<String> = s
                .endpoints
                .iter()
                .map(|e| String::from_utf8_lossy(e).into_owned())
                .collect();
            println!("  {}  {}", hex(&s.key), eps.join(" "));
        }
    }
    if n == 0 {
        return Err("no seed list records found".into());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn long_records_are_split_into_txt_strings() {
        let t = "x".repeat(600);
        let line = zone_line("_gateways.example.org", &t);
        assert_eq!(line.matches('"').count(), 6);
        let joined: String = line.split('"').skip(1).step_by(2).collect();
        assert_eq!(joined, t);
    }
}
