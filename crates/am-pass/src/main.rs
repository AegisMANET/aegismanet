//! `am-pass`: print, list, revoke and check boarding passes, and change an archive's
//! password. See the crate docs.

use std::io::BufRead as _;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use am_identity::archive::{self, KdfParams, ReadPolicy};
use am_identity::pass::{self, Pass};
use am_identity::{fingerprint, Minutes, RecoveryCard, PASS_CERT_LIFETIME};
use am_pass::{Opened, Paper, PassError};
use clap::{Parser, Subcommand};

#[derive(Parser)]
#[command(
    name = "am-pass",
    version,
    about = "Print boarding passes: one page that, with a short password, signs a person in at any AegisMANET node."
)]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Issue a new pass from a .aegis archive, write the archive back, and write the
    /// page as a PDF. A new pass revokes the person's earlier ones.
    Print {
        /// The person's .aegis archive. It is updated in place.
        archive: PathBuf,
        /// Where to write the PDF [default: <handle>-pass.pdf].
        #[arg(short, long)]
        output: Option<PathBuf>,
        /// Paper size.
        #[arg(long, value_enum, default_value = "a4")]
        paper: Paper,
        /// The person's full name, printed above the address.
        #[arg(long)]
        name: Option<String>,
        /// Days the pass stays valid.
        #[arg(long, default_value_t = PASS_CERT_LIFETIME / (24 * 60), value_parser = clap::value_parser!(u32).range(1..=366))]
        days: u32,
        /// Choose a separate password for the pass instead of the archive's.
        #[arg(long)]
        new_password: bool,
        /// A font file (TrueType or OpenType) for a full name outside Latin-1, tried
        /// before the fonts installed on this computer. May be given more than once.
        #[arg(long = "font")]
        fonts: Vec<PathBuf>,
    },
    /// List the passes an archive's identity document holds.
    List {
        /// The person's .aegis archive.
        archive: PathBuf,
    },
    /// Revoke a pass (by the id printed on it), or every pass with --all. The archive is
    /// updated in place; the change reaches others at the person's next sign-in.
    Revoke {
        /// The person's .aegis archive.
        archive: PathBuf,
        /// The pass id, as printed (`1a2b-3c4d-5e6f-7a8b`).
        #[arg(required_unless_present = "all", conflicts_with = "all")]
        id: Option<String>,
        /// Revoke every pass.
        #[arg(long)]
        all: bool,
    },
    /// Change the archive's password. The archive is updated in place. Copies kept on
    /// nodes, and passes printed with the old password, still open with the old one.
    Passwd {
        /// The person's .aegis archive.
        archive: PathBuf,
    },
    /// Check a scanned pass and its password, as a node would at sign-in.
    Check {
        /// The scanned text (`AMPASS:…`). Read from standard input if left out.
        text: Option<String>,
    },
}

fn now() -> Minutes {
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    u32::try_from(secs / 60).unwrap_or(u32::MAX)
}

fn prompt(label: &str) -> Result<String, String> {
    rpassword::prompt_password(label).map_err(|e| format!("cannot read password: {e}"))
}

fn open_archive(path: &Path) -> Result<Opened, String> {
    let bytes = std::fs::read(path).map_err(|e| format!("{}: {e}", path.display()))?;
    let info = archive::header_info(&bytes).map_err(|e| format!("{}: {e}", path.display()))?;
    let card = if info.needs_card {
        let code = prompt("Recovery card code: ")?;
        Some(RecoveryCard::parse(&code).map_err(|e| e.to_string())?)
    } else {
        None
    };
    let pw = prompt("Archive password: ")?;
    eprintln!("Opening the archive (about a second)...");
    Opened::open(&bytes, pw.as_bytes(), card.as_ref()).map_err(|e| e.to_string())
}

/// Replace the file atomically: write beside it, then rename over it.
/// The new file keeps the old one's permissions; it is created readable by its owner only,
/// so the archive is never readable by others, not even for a moment.
fn write_back(path: &Path, bytes: &[u8]) -> Result<(), String> {
    use std::io::Write as _;
    let mut tmp = path.as_os_str().to_owned();
    tmp.push(".tmp");
    let tmp = PathBuf::from(tmp);
    let err = |p: &Path, e: std::io::Error| format!("{}: {e}", p.display());
    let perms = std::fs::metadata(path).map(|m| m.permissions()).ok();
    let mut o = std::fs::OpenOptions::new();
    o.write(true).create(true).truncate(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut o, 0o600);
    let mut f = o.open(&tmp).map_err(|e| err(&tmp, e))?;
    f.write_all(bytes).map_err(|e| err(&tmp, e))?;
    f.sync_all().map_err(|e| err(&tmp, e))?;
    drop(f);
    if let Some(perms) = perms {
        std::fs::set_permissions(&tmp, perms).map_err(|e| err(&tmp, e))?;
    }
    std::fs::rename(&tmp, path).map_err(|e| err(path, e))
}

fn run(cli: Cli) -> Result<(), String> {
    match cli.cmd {
        Cmd::Print {
            archive,
            output,
            paper,
            name,
            days,
            new_password,
            fonts,
        } => {
            let mut o = open_archive(&archive)?;
            let pw = if new_password {
                let a = prompt("New password for the pass: ")?;
                let b = prompt("Same password again: ")?;
                if a != b {
                    return Err("the two passwords differ".into());
                }
                a
            } else {
                String::from_utf8(o.password.clone())
                    .map_err(|_| "the archive password is not text; use --new-password")?
            };
            // Fonts are looked up only for a name the standard fonts cannot print.
            let font_set = name
                .as_deref()
                .filter(|n| !am_pass::text::standard_fonts_suffice(n.trim()))
                .map(|_| am_pass::text::FontSet::new(&fonts, true));
            let printed = am_pass::print(
                &mut o,
                &pw,
                name.as_deref(),
                now(),
                days * 24 * 60,
                KdfParams::default(),
                paper,
                font_set.as_ref(),
            )
            .map_err(|e| match e {
                PassError::Identity(am_identity::Error::TooManyDevices) => format!(
                    "{e}: the identity already lists {} devices; revoke one first",
                    am_identity::MAX_DEVICES
                ),
                e => e.to_string(),
            })?;
            write_back(&archive, &o.seal().map_err(|e| e.to_string())?)?;
            let out = output.unwrap_or_else(|| {
                PathBuf::from(format!(
                    "{}-pass.pdf",
                    o.contents.identity.handle().as_str()
                ))
            });
            std::fs::write(&out, &printed.pdf).map_err(|e| format!("{}: {e}", out.display()))?;
            println!("Pass {} written to {}", printed.pass.id(), out.display());
            if printed.name_incomplete {
                eprintln!(
                    "am-pass: no installed font has every character of the name, so it \
                     prints with '?' for those; give one that does with --font"
                );
            }
            println!(
                "Valid until {}. The archive now lists it; it reaches others at the next sign-in.",
                am_pass::sheet::date(printed.pass.cert().not_after())
            );
            println!("The PDF is as sensitive as the printed page: delete it once printed.");
            Ok(())
        }
        Cmd::List { archive } => {
            let o = open_archive(&archive)?;
            let doc = &o.contents.identity;
            let t = now();
            let list = pass::passes(doc);
            if list.is_empty() {
                println!("No passes.");
            }
            for c in list {
                let state = if c.not_after() < t {
                    "expired"
                } else {
                    "valid"
                };
                println!(
                    "{}  issued {}  until {}  {state}",
                    pass::pass_id(c),
                    am_pass::sheet::date(c.not_before()),
                    am_pass::sheet::date(c.not_after())
                );
            }
            Ok(())
        }
        Cmd::Revoke { archive, id, all } => {
            let mut o = open_archive(&archive)?;
            let which = if all { None } else { id.as_deref() };
            let n = pass::revoke(&mut o.contents, now(), which).map_err(|e| e.to_string())?;
            if n == 0 {
                return Err("no such pass".into());
            }
            write_back(&archive, &o.seal().map_err(|e| e.to_string())?)?;
            println!(
                "Revoked {n} pass{}. The change reaches others at the person's next sign-in.",
                if n == 1 { "" } else { "es" }
            );
            Ok(())
        }
        Cmd::Passwd { archive } => {
            let mut o = open_archive(&archive)?;
            let a = prompt("New archive password: ")?;
            let b = prompt("Same password again: ")?;
            if a != b {
                return Err("the two passwords differ".into());
            }
            if a.as_bytes() == o.password.as_slice() {
                return Err("that is the current password".into());
            }
            let handle = o.contents.identity.handle().clone();
            let name = handle.as_str().split('-').next().unwrap_or_default();
            if let Err(PassError::WeakPassword { hint }) =
                am_pass::check_strength(&a, &[name, handle.as_str()])
            {
                return Err(format!(
                    "that password is too easy to guess for an archive, which anyone holding \
                     the file can try offline; choose a longer one{}",
                    hint.map(|h| format!(" ({h})")).unwrap_or_default()
                ));
            }
            o.password = a.into_bytes();
            eprintln!("Sealing the archive (about a second)...");
            write_back(&archive, &o.seal().map_err(|e| e.to_string())?)?;
            println!("Password changed for {}.", archive.display());
            println!(
                "Other copies of this file, and copies kept on nodes, still open with the old \
                 password: replace them, or change it on each node's Me page."
            );
            let t = now();
            let live = pass::passes(&o.contents.identity)
                .into_iter()
                .filter(|c| c.not_after() >= t)
                .count();
            if live > 0 {
                println!(
                    "{live} pass{} printed earlier keep{} the password {} printed with. If the \
                     old password leaked, print a new pass (it revokes the old ones) or run \
                     `am-pass revoke --all`.",
                    if live == 1 { "" } else { "es" },
                    if live == 1 { "s" } else { "" },
                    if live == 1 { "it was" } else { "they were" },
                );
            }
            Ok(())
        }
        Cmd::Check { text } => {
            let text = match text {
                Some(t) => t,
                None => {
                    let mut line = String::new();
                    std::io::stdin()
                        .lock()
                        .read_line(&mut line)
                        .map_err(|e| e.to_string())?;
                    line
                }
            };
            let p = Pass::from_text(&text).map_err(|e| format!("not a readable pass: {e}"))?;
            let pw = prompt("Password: ")?;
            let signer = p
                .open(pw.as_bytes(), &ReadPolicy::default())
                .map_err(|e| e.to_string())?;
            let c = signer.cert();
            println!("Handle       {}", p.handle().address());
            println!("Fingerprint  {}", fingerprint(&c.identity_id()));
            println!("Pass id      {}", p.id());
            if let Some(d) = p.doc() {
                println!(
                    "Document     version {}, {} devices",
                    d.version(),
                    d.devices().len()
                );
            }
            println!(
                "Valid        {} to {}",
                am_pass::sheet::date(c.not_before()),
                am_pass::sheet::date(c.not_after())
            );
            c.check_time(now()).map_err(|e| format!("pass {e}"))?;
            println!("Password correct; the pass is in date.");
            Ok(())
        }
    }
}

fn main() -> ExitCode {
    match run(Cli::parse()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("am-pass: {e}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(all(test, unix))]
mod tests {
    use std::os::unix::fs::PermissionsExt as _;

    #[test]
    fn write_back_keeps_the_file_private() {
        let dir = std::env::temp_dir().join(format!("am-pass-wb-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let f = dir.join("a.aegis");
        std::fs::write(&f, b"old").unwrap();
        std::fs::set_permissions(&f, std::fs::Permissions::from_mode(0o600)).unwrap();
        super::write_back(&f, b"new").unwrap();
        assert_eq!(std::fs::read(&f).unwrap(), b"new");
        let mode = std::fs::metadata(&f).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
