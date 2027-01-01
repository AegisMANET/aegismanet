//! `am-node open`: the node's page in the browser, and for a new node the page to set it
//! up. What the installers' menu entries run.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::Path;
use std::process::Command;
use std::time::Duration;

use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

/// How long to wait for a node that is just starting.
const START: Duration = Duration::from_secs(30);

/// What to do when the settings of the installed node cannot be read.
pub const AS_ADMIN: &str = if cfg!(windows) {
    "Run this in a terminal opened with \"Run as administrator\"."
} else {
    "Put `sudo` in front of the command."
};

pub async fn open(
    listen: SocketAddr,
    state_dir: &Path,
    config: Option<&Path>,
    print: bool,
) -> Result<(), String> {
    let addr = if listen.ip().is_unspecified() {
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), listen.port())
    } else {
        listen
    };
    let mut url = format!("http://{addr}/");
    if pending(addr).await? {
        let (code, hash) = am_host::setup::new_code();
        match am_host::setup::allow(state_dir, &hash) {
            Ok(()) => {}
            Err(am_host::HostError::Io(e)) if e.kind() == std::io::ErrorKind::PermissionDenied => {
                as_admin(&hash, config)?;
            }
            Err(e) => return Err(e.to_string()),
        }
        url = format!("{url}#setup={code}");
    }
    if print || !browse(&url) {
        println!("Open this address in a browser on this computer:\n\n  {url}\n");
        if std::env::var_os("SSH_CONNECTION").is_some() {
            println!(
                "From another computer, first connect with\n  ssh -L {0}:{addr} <user>@<this computer>\nand then open it there.",
                addr.port()
            );
        }
    }
    Ok(())
}

/// Ask the running node whether it still has to be set up.
async fn pending(addr: SocketAddr) -> Result<bool, String> {
    let ask = async {
        loop {
            if let Ok(body) = get_setup(addr).await {
                return body;
            }
            tokio::time::sleep(Duration::from_millis(500)).await;
        }
    };
    let body = tokio::time::timeout(START, ask)
        .await
        .map_err(|_| format!("the node does not answer at http://{addr}/: is it running?"))?;
    let v: serde_json::Value = body
        .split_once("\r\n\r\n")
        .and_then(|(_, b)| serde_json::from_str(b).ok())
        .ok_or_else(|| format!("what answers at http://{addr}/ is not this version of am-node"))?;
    Ok(v["pending"] == true)
}

async fn get_setup(addr: SocketAddr) -> std::io::Result<String> {
    let talk = async {
        let mut s = tokio::net::TcpStream::connect(addr).await?;
        let request =
            format!("GET /api/v1/setup HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n");
        s.write_all(request.as_bytes()).await?;
        let mut out = String::new();
        s.take(64 * 1024).read_to_string(&mut out).await?;
        Ok(out)
    };
    tokio::time::timeout(Duration::from_secs(5), talk)
        .await
        .map_err(|_| std::io::Error::from(std::io::ErrorKind::TimedOut))?
}

/// Run `allow-setup` with an administrator's rights, which the system asks for in its own
/// window. Only the hash is on the command line, where other users could see it.
fn as_admin(hash: &str, config: Option<&Path>) -> Result<(), String> {
    let by_hand = || format!("An administrator has to set up this node. {AS_ADMIN}");
    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    let mut args: Vec<String> = vec!["allow-setup".into(), hash.into()];
    if let Some(c) = config {
        let c = std::path::absolute(c).map_err(|e| e.to_string())?;
        args.extend(["--config".into(), c.display().to_string()]);
    }
    let mut cmd = if cfg!(target_os = "macos") {
        // The script gets its words as arguments, and quotes them for the shell itself.
        let mut c = Command::new("/usr/bin/osascript");
        c.args([
            "-e",
            "on run argv",
            "-e",
            "set c to \"\"",
            "-e",
            "repeat with a in argv",
            "-e",
            "set c to c & quoted form of a & \" \"",
            "-e",
            "end repeat",
            "-e",
            "do shell script c with prompt \"AegisMANET needs your permission to set up this node.\" with administrator privileges",
            "-e",
            "end run",
        ]);
        c.arg(&exe).args(&args);
        c
    } else if cfg!(windows) {
        // Windows joins the arguments with spaces without quoting them.
        let quote = |s: &str| format!("'{}'", s.replace('\'', "''"));
        let list: Vec<String> = args.iter().map(|a| quote(&format!("\"{a}\""))).collect();
        let mut c = Command::new("powershell.exe");
        c.args(["-NoProfile", "-NonInteractive", "-Command"]);
        c.arg(format!(
            "$ErrorActionPreference = 'Stop'; $p = Start-Process -FilePath {} -ArgumentList {} -Verb RunAs -WindowStyle Hidden -Wait -PassThru; exit $p.ExitCode",
            quote(&exe.display().to_string()),
            list.join(",")
        ));
        c
    } else if has_screen() {
        let mut c = Command::new("pkexec");
        c.arg(&exe).args(&args);
        c
    } else {
        return Err(by_hand());
    };
    match cmd.status() {
        Ok(s) if s.success() => Ok(()),
        _ => Err(by_hand()),
    }
}

/// Whether this session has a screen that can show a window (Linux).
fn has_screen() -> bool {
    ["DISPLAY", "WAYLAND_DISPLAY"]
        .iter()
        .any(|v| std::env::var_os(v).is_some_and(|x| !x.is_empty()))
}

/// Open `url` in the user's browser. False if there is no way to.
fn browse(url: &str) -> bool {
    let mut cmd = if cfg!(target_os = "macos") {
        let mut c = Command::new("/usr/bin/open");
        c.arg(url);
        c
    } else if cfg!(windows) {
        let mut c = Command::new("rundll32.exe");
        c.args(["url.dll,FileProtocolHandler", url]);
        c
    } else if has_screen() && std::env::var_os("SUDO_USER").is_none() {
        let mut c = Command::new("xdg-open");
        c.arg(url);
        c
    } else {
        // Over SSH or under sudo there is no browser of the user's to open.
        return false;
    };
    cmd.status().is_ok_and(|s| s.success())
}

/// Whether the user opened the app on macOS, which starts the program in it with no
/// arguments. The command `am-node` is a link to that program, so it has another path.
pub fn from_app_icon() -> bool {
    cfg!(target_os = "macos")
        && std::env::args_os().len() == 1
        && std::env::current_exe()
            .is_ok_and(|p| p.to_string_lossy().contains(".app/Contents/MacOS/"))
}

/// Show why opening the app failed: an app has no terminal to print to.
pub fn alert(why: &str) {
    let _ = Command::new("/usr/bin/osascript")
        .args(["-e", "on run argv", "-e"])
        .arg("display alert \"AegisMANET\" message (item 1 of argv) as warning")
        .args(["-e", "end run"])
        .arg(why)
        .status();
}
