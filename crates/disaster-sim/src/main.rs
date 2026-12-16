//! `disaster-sim <scenario.toml> [--seeds N] [--first-seed S] [--out DIR] [--tag T]
//!               [--set key.path=value]...`
//!
//! `--set` overrides one scenario field; the value is read as TOML and falls back to a
//! string, e.g. `--set law=filtered --set routing='{kind="spray-and-wait",copies=8}'`.
//!
//! Runs the scenario once per seed (in parallel with the `parallel` feature) and writes
//! one JSON summary per run, named `<scenario>[-<tag>]-<routing>-<law>-s<seed>.json`.

use std::path::PathBuf;
use std::process::ExitCode;

use disaster_sim::{run, Scenario, Summary};

/// The commit this binary was built from, with `-dirty` if tracked files had local
/// changes at build time (see `build.rs`).
fn git_commit() -> Option<String> {
    let c = env!("SIM_GIT_COMMIT");
    (!c.is_empty()).then(|| c.to_owned())
}

fn set_path(root: &mut toml::Table, path: &str, raw: &str) -> Result<(), String> {
    let value = toml::from_str::<toml::Table>(&format!("v = {raw}"))
        .ok()
        .and_then(|mut t| t.remove("v"))
        .unwrap_or_else(|| toml::Value::String(raw.to_owned()));
    let mut parts: Vec<&str> = path.split('.').collect();
    let last = parts.pop().ok_or("empty key")?;
    let mut table = root;
    for p in parts {
        table = table
            .entry(p)
            .or_insert_with(|| toml::Value::Table(toml::Table::new()))
            .as_table_mut()
            .ok_or_else(|| format!("{p} is not a table"))?;
    }
    table.insert(last.to_owned(), value);
    Ok(())
}

fn main() -> ExitCode {
    let mut args = std::env::args().skip(1);
    let mut path = None;
    let mut seeds = 1u64;
    let mut first = 1u64;
    let mut out = PathBuf::from("results");
    let mut sets: Vec<String> = Vec::new();
    let mut tag: Option<String> = None;
    while let Some(a) = args.next() {
        match a.as_str() {
            "--seeds" => seeds = args.next().and_then(|v| v.parse().ok()).unwrap_or(1),
            "--first-seed" => first = args.next().and_then(|v| v.parse().ok()).unwrap_or(1),
            "--out" => out = args.next().map(PathBuf::from).unwrap_or(out),
            "--set" => sets.extend(args.next()),
            "--tag" => tag = args.next(),
            _ => path = Some(PathBuf::from(a)),
        }
    }
    let Some(path) = path else {
        eprintln!("usage: disaster-sim <scenario.toml> [--seeds N] [--first-seed S] [--out DIR]");
        return ExitCode::FAILURE;
    };
    let text = match std::fs::read_to_string(&path) {
        Ok(t) => t,
        Err(e) => {
            eprintln!("{}: {e}", path.display());
            return ExitCode::FAILURE;
        }
    };
    let mut table: toml::Table = match toml::from_str(&text) {
        Ok(t) => t,
        Err(e) => {
            eprintln!("{}: {e}", path.display());
            return ExitCode::FAILURE;
        }
    };
    for s in &sets {
        let Some((k, v)) = s.split_once('=') else {
            eprintln!("--set {s}: expected key=value");
            return ExitCode::FAILURE;
        };
        if let Err(e) = set_path(&mut table, k.trim(), v.trim()) {
            eprintln!("--set {s}: {e}");
            return ExitCode::FAILURE;
        }
    }
    let mut sc: Scenario = match table.try_into() {
        Ok(s) => s,
        Err(e) => {
            eprintln!("{}: {e}", path.display());
            return ExitCode::FAILURE;
        }
    };
    if let Some(t) = &tag {
        sc.name = format!("{}-{t}", sc.name);
    }
    if let Err(e) = std::fs::create_dir_all(&out) {
        eprintln!("{}: {e}", out.display());
        return ExitCode::FAILURE;
    }
    let commit = git_commit();
    let seed_list: Vec<u64> = (first..first + seeds).collect();
    #[cfg(feature = "parallel")]
    let results: Vec<Summary> = {
        use rayon::prelude::*;
        // Engines with large stores are built on the stack before they are boxed.
        let pool = rayon::ThreadPoolBuilder::new()
            .stack_size(256 << 20)
            .build()
            .expect("thread pool");
        pool.install(|| seed_list.par_iter().map(|&s| run(&sc, s)).collect())
    };
    #[cfg(not(feature = "parallel"))]
    let results: Vec<Summary> = seed_list.iter().map(|&s| run(&sc, s)).collect();
    for mut r in results {
        r.git_commit.clone_from(&commit);
        let law = serde_json::to_value(r.law)
            .ok()
            .and_then(|v| v.as_str().map(str::to_owned))
            .unwrap_or_default();
        let file = out.join(format!(
            "{}-{}-{}-s{}.json",
            r.scenario, r.routing, law, r.seed
        ));
        match serde_json::to_string_pretty(&r) {
            Ok(j) => {
                if let Err(e) = std::fs::write(&file, j) {
                    eprintln!("{}: {e}", file.display());
                    return ExitCode::FAILURE;
                }
            }
            Err(e) => {
                eprintln!("{e}");
                return ExitCode::FAILURE;
            }
        }
        println!(
            "{} {} {:?} seed {}: delivered {:.3} (legal {:.3}), median {:.0} s, overhead {:.1}, violations {}, {:.1} s wall",
            r.scenario,
            r.routing,
            r.law,
            r.seed,
            r.all.delivery_ratio,
            r.all.legal_delivery_ratio,
            r.all.latency_median_s,
            r.overhead_ratio,
            r.counters.violations,
            r.wall_time_s
        );
    }
    ExitCode::SUCCESS
}
