//! Running a software TNC: starting it, passing on what it prints, and stopping it.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::process::{ExitStatus, Stdio};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use am_host::audio::AudioConfig;
use am_host::driver::LinkSink;
use tokio::io::{AsyncRead, AsyncReadExt};
use tokio::process::{Child, Command};
use tokio::sync::watch;
use tokio::time::Instant;

use crate::driver::{KissConfig, LinkConfig};
use crate::tnc::{self, Software, Update};

/// How long a program gets to release the transmitter and exit before it is killed.
/// Direwolf takes one second; the node waits three for its drivers when it shuts down.
#[cfg(unix)]
const GRACE: Duration = Duration::from_secs(2);
/// File with the running program's process id.
const PID: &str = "program.pid";
/// Longest line passed on, in characters.
const LINE: usize = 300;
/// Lines passed on in one burst, and per second after that. A start prints some forty.
const BURST: f32 = 150.0;
const PER_SECOND: f32 = 5.0;

/// A program that is ready to be started.
#[derive(Debug)]
pub struct Launch {
    what: Software,
    program: PathBuf,
    args: Vec<String>,
    folder: PathBuf,
    /// What the operator should know about the settings file.
    pub note: Option<String>,
}

/// Work out the command, and make or update the settings file it names.
///
/// # Errors
/// What the operator has to do first.
pub fn prepare(
    what: Software,
    cfg: &KissConfig,
    state_dir: &Path,
    driver: &str,
    sound: Option<&AudioConfig>,
    callsign: Option<&str>,
) -> Result<Launch, String> {
    let folder = tnc::folder(state_dir, driver);
    let command = cfg.tnc.as_ref().and_then(|t| t.command.clone());
    let command = command.unwrap_or_else(|| what.command(&folder));
    let mut args = tnc::split(&command)?;
    let name = args.remove(0);
    let program = tnc::find(&name).ok_or_else(|| {
        format!(
            "cannot find the program '{name}'. Install {}, or give its full path in the \
             startup command",
            what.title()
        )
    })?;
    std::fs::create_dir_all(&folder)
        .map_err(|e| format!("cannot make the folder {}: {e}", folder.display()))?;
    let settings = what.settings(&folder);
    let uses_ours = args.iter().any(|a| Path::new(a) == settings);
    let note = if what == Software::Direwolf && uses_ours {
        write_settings(&settings, cfg, sound, callsign)?
    } else {
        None
    };
    Ok(Launch {
        what,
        program,
        args,
        folder,
        note,
    })
}

/// Make Direwolf's settings file, or bring the node's own lines in it up to date.
fn write_settings(
    path: &Path,
    cfg: &KissConfig,
    sound: Option<&AudioConfig>,
    callsign: Option<&str>,
) -> Result<Option<String>, String> {
    let ptt = cfg.tnc.as_ref().and_then(|t| t.ptt.as_ref());
    let port =
        match &cfg.link {
            LinkConfig::Tcp { address } => address
                .rsplit_once(':')
                .and_then(|(_, p)| p.parse().ok())
                .ok_or_else(|| format!("'{address}' is not an address with a port"))?,
            _ => 0,
        };
    let block = || {
        let os = std::env::consts::OS;
        tnc::block(os, sound, callsign, ptt, cfg.bitrate_bps, port)
    };
    let failed = |e: std::io::Error| format!("settings file {}: {e}", path.display());
    let new = match std::fs::read_to_string(path) {
        Ok(text) => {
            let update = if tnc::is_ours(&text) {
                tnc::update(&text, &block()?)
            } else {
                Update::Theirs
            };
            match update {
                Update::Same => return Ok(None),
                Update::Write(new) => new,
                Update::Theirs => {
                    return Ok(Some(format!(
                        "{} was edited by hand, so the sound card and push-to-talk chosen on \
                         the Drivers page are not written to it",
                        path.display()
                    )))
                }
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => tnc::new_settings(&block()?),
        Err(e) => return Err(failed(e)),
    };
    // Replace it in one step, so that a crash cannot leave half a file.
    let part = path.with_extension("conf.new");
    std::fs::write(&part, new)
        .and_then(|()| std::fs::rename(&part, path))
        .map_err(failed)?;
    Ok(None)
}

/// One turn at a time for each driver instance: a restarted driver waits until the program
/// of the one before it has let go of the sound card and the port.
pub fn turn(folder: &Path) -> Arc<tokio::sync::Mutex<()>> {
    type Turns = Mutex<HashMap<PathBuf, Arc<tokio::sync::Mutex<()>>>>;
    static TURNS: OnceLock<Turns> = OnceLock::new();
    TURNS
        .get_or_init(Turns::default)
        .lock()
        .expect("lock")
        .entry(folder.to_path_buf())
        .or_default()
        .clone()
}

/// What a program's output said that the driver needs.
#[derive(Debug, Clone, Default)]
struct Heard {
    /// The pseudo terminal it offers.
    pty: Option<PathBuf>,
    /// The last line it printed.
    last: String,
}

/// A running program. Dropping it kills it; [`Program::stop`] lets it finish first.
pub struct Program {
    what: Software,
    child: Child,
    /// Its process group.
    #[cfg(unix)]
    group: Option<rustix::process::Pid>,
    heard: watch::Receiver<Heard>,
}

impl Launch {
    /// Start it.
    ///
    /// # Errors
    /// Why it did not start.
    pub async fn start(&self, sink: &LinkSink) -> Result<Program, String> {
        self.stop_leftover().await;
        let mut c = Command::new(&self.program);
        c.args(&self.args)
            .current_dir(&self.folder)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true);
        // Its own process group, so that programs it starts itself are stopped with it, and
        // Ctrl+C in the node's terminal reaches it only through the node.
        #[cfg(unix)]
        c.process_group(0);
        // No console window.
        #[cfg(windows)]
        c.creation_flags(0x0800_0000);
        let mut child = c
            .spawn()
            .map_err(|e| format!("cannot start {}: {e}", self.program.display()))?;
        if let Some(id) = child.id() {
            // Only for `stop_leftover`; without it nothing is lost but that.
            let _ = std::fs::write(self.folder.join(PID), id.to_string());
        }
        let (tx, heard) = watch::channel(Heard::default());
        let limit = Arc::new(Mutex::new(Limit::new()));
        let out = child.stdout.take().map(|s| Box::new(s) as Output);
        let err = child.stderr.take().map(|s| Box::new(s) as Output);
        for s in [out, err].into_iter().flatten() {
            tokio::spawn(relay(
                s,
                self.what.title(),
                sink.clone(),
                tx.clone(),
                limit.clone(),
            ));
        }
        Ok(Program {
            what: self.what,
            #[cfg(unix)]
            group: child
                .id()
                .and_then(|id| i32::try_from(id).ok())
                .and_then(rustix::process::Pid::from_raw),
            child,
            heard,
        })
    }
}

impl Launch {
    /// Stop the program an earlier run of the node left behind when it was killed: it still
    /// holds the sound card and the push-to-talk port. Only a process with the recorded id
    /// and this very command line is touched.
    #[cfg(unix)]
    async fn stop_leftover(&self) {
        use rustix::process::{kill_process_group, test_kill_process, Pid, Signal};
        let Some(pid) = std::fs::read_to_string(self.folder.join(PID))
            .ok()
            .and_then(|s| s.trim().parse().ok())
            .and_then(Pid::from_raw)
        else {
            return;
        };
        let _ = std::fs::remove_file(self.folder.join(PID));
        let ps = Command::new("ps")
            .args(["-ww", "-o", "command=", "-p"])
            .arg(pid.as_raw_nonzero().to_string())
            .stdin(Stdio::null())
            .output()
            .await;
        let mut ours = self.program.display().to_string();
        for a in &self.args {
            ours = format!("{ours} {a}");
        }
        if !ps.is_ok_and(|o| {
            String::from_utf8_lossy(&o.stdout)
                .trim_end()
                .ends_with(&ours)
        }) {
            return;
        }
        tracing::info!(program = %ours, "stopping what an earlier run of the node left running");
        let _ = kill_process_group(pid, Signal::INT);
        let until = Instant::now() + GRACE;
        while Instant::now() < until && test_kill_process(pid).is_ok() {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        let _ = kill_process_group(pid, Signal::KILL);
    }

    #[cfg(not(unix))]
    async fn stop_leftover(&self) {}
}

impl Program {
    /// Wait until it says where its pseudo terminal is. Never returns if it does not say.
    pub fn pty(&self) -> impl std::future::Future<Output = PathBuf> + Send + 'static {
        let mut heard = self.heard.clone();
        async move {
            let found = heard.wait_for(|h| h.pty.is_some()).await;
            if let Some(p) = found.ok().and_then(|h| h.pty.clone()) {
                return p;
            }
            std::future::pending().await
        }
    }

    /// Wait until it ends by itself, and say why for the operator.
    pub async fn ended(&mut self) -> String {
        let status = self.child.wait().await;
        // Its last words may still be on their way.
        tokio::time::sleep(Duration::from_millis(100)).await;
        let how = match status {
            Ok(s) => describe(s),
            Err(e) => e.to_string(),
        };
        let last = self.heard.borrow().last.clone();
        let last = if last.is_empty() {
            String::new()
        } else {
            format!(". It last said: {last}")
        };
        format!("{} stopped ({how}){last}", self.what.title())
    }

    /// Ask it to finish, so that it releases the transmitter, and kill it if it does not.
    pub async fn stop(mut self) {
        #[cfg(unix)]
        {
            use rustix::process::{kill_process_group, Signal};
            if let Some(group) = self.group {
                // Direwolf releases the transmitter on an interrupt, not on SIGTERM.
                let _ = kill_process_group(group, Signal::INT);
                let _ = tokio::time::timeout(GRACE, self.child.wait()).await;
                // What is left of the group, such as a program it started.
                let _ = kill_process_group(group, Signal::KILL);
            }
        }
        let _ = self.child.kill().await;
    }
}

fn describe(s: ExitStatus) -> String {
    #[cfg(unix)]
    if let Some(n) = std::os::unix::process::ExitStatusExt::signal(&s) {
        return format!("signal {n}");
    }
    s.code()
        .map_or_else(|| "no exit code".into(), |c| format!("exit code {c}"))
}

/// How many lines may be passed on now, so that a program that prints without end cannot
/// crowd out the node's own events.
struct Limit {
    left: f32,
    at: Instant,
    skipped: u32,
}

impl Limit {
    fn new() -> Self {
        Self {
            left: BURST,
            at: Instant::now(),
            skipped: 0,
        }
    }

    /// `None`: leave this line out. Otherwise pass it on, after saying how many were left
    /// out before it.
    fn take(&mut self, now: Instant) -> Option<u32> {
        let gained = now.duration_since(self.at).as_secs_f32() * PER_SECOND;
        self.left = (self.left + gained).min(BURST);
        self.at = now;
        if self.left < 1.0 {
            self.skipped += 1;
            return None;
        }
        self.left -= 1.0;
        Some(std::mem::take(&mut self.skipped))
    }
}

type Output = Box<dyn AsyncRead + Unpin + Send>;

/// Pass a program's output on, line by line, until it ends.
async fn relay(
    mut from: Output,
    program: &'static str,
    sink: LinkSink,
    heard: watch::Sender<Heard>,
    limit: Arc<Mutex<Limit>>,
) {
    let mut buf = [0u8; 4096];
    let mut line: Vec<u8> = Vec::new();
    loop {
        let n = from.read(&mut buf).await.unwrap_or(0);
        let mut done: Vec<String> = Vec::new();
        for &b in &buf[..n] {
            if b == b'\n' || b == b'\r' {
                done.push(tidy(&line));
                line.clear();
            } else if line.len() < LINE * 4 {
                line.push(b);
            }
        }
        if n == 0 {
            done.push(tidy(&line));
        }
        for text in done.into_iter().filter(|t| !t.is_empty()) {
            heard.send_modify(|h| {
                if let Some(p) = pty_in(&text) {
                    h.pty = Some(p);
                }
                h.last.clone_from(&text);
            });
            let pass = limit.lock().expect("lock").take(Instant::now());
            let Some(skipped) = pass else { continue };
            if skipped > 0 {
                sink.output(program, format!("({skipped} lines left out)"))
                    .await;
            }
            sink.output(program, text).await;
        }
        if n == 0 {
            return;
        }
    }
}

/// The pseudo terminal in Direwolf's "Virtual KISS TNC is available on /dev/pts/3".
fn pty_in(line: &str) -> Option<PathBuf> {
    let path = line
        .strip_prefix("Virtual KISS TNC is available on ")?
        .trim();
    path.starts_with("/dev/").then(|| path.into())
}

/// A line for people: no colour codes or control characters, and not too long.
fn tidy(line: &[u8]) -> String {
    let text = String::from_utf8_lossy(line);
    let mut out = String::new();
    let mut chars = text.chars();
    let mut n = 0;
    while let Some(c) = chars.next() {
        if c == '\u{1b}' {
            // "ESC [ ... letter"
            if chars.next() == Some('[') {
                chars.by_ref().find(char::is_ascii_alphabetic);
            }
            continue;
        }
        if n == LINE {
            out.push('…');
            break;
        }
        if c == '\t' {
            out.push(' ');
            n += 1;
        } else if !c.is_control() {
            out.push(c);
            n += 1;
        }
    }
    out.trim_end().to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lines_are_cleaned_up() {
        assert_eq!(
            tidy(b"\x1b[0;32mhi\tthere\x07 \xff \x1b[0m"),
            "hi there \u{fffd}"
        );
        assert_eq!(tidy("é".repeat(500).as_bytes()).chars().count(), LINE + 1);
        assert_eq!(
            pty_in("Virtual KISS TNC is available on /dev/ttys004"),
            Some("/dev/ttys004".into())
        );
        assert_eq!(pty_in("Virtual KISS TNC is available on ../x"), None);
    }

    #[test]
    fn a_flood_of_lines_is_thinned_out_and_counted() {
        let mut l = Limit::new();
        let t = l.at;
        let passed = (0..1000).filter(|_| l.take(t).is_some()).count();
        assert_eq!(passed, 150);
        assert_eq!(l.take(t + Duration::from_secs(1)), Some(850));
        assert_eq!(l.take(t + Duration::from_secs(1)), Some(0));
    }
}
