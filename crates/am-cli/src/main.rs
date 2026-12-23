//! # am-cli
//!
//! Command-line tool for operating and inspecting AegisMANET nodes.
//!
//! `am-cli trust` makes and checks the keys and credentials of the trust model
//! (`docs/design/trust-model.md` in aegis-docs): threshold root keys, intermediate
//! issuer keys, and credential chains. Run the root commands on an offline machine.
//! `am-cli seeds` signs seed lists of long-lived gateways for DNS TXT records.

use std::process::ExitCode;

use clap::{Parser, Subcommand};

// Placeholder: keep declared dependencies linked until real code uses them.
use am_transport_udp as _;
use dtn_core as _;

mod seeds;
mod trust;

#[derive(Parser)]
#[command(
    name = "am-cli",
    version,
    about = "Operate and inspect AegisMANET nodes"
)]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Root keys, issuer keys and credentials (trust model level 2).
    #[command(subcommand)]
    Trust(trust::Cmd),
    /// Signed seed lists of long-lived gateways, for DNS TXT records.
    #[command(subcommand)]
    Seeds(seeds::Cmd),
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    let r = match cli.cmd {
        Cmd::Trust(c) => trust::run(c),
        Cmd::Seeds(c) => seeds::run(c),
    };
    match r {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("am-cli: {e}");
            ExitCode::FAILURE
        }
    }
}
