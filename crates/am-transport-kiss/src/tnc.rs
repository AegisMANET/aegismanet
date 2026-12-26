//! What kind of TNC a `kiss` link talks to, and the settings of the software TNCs the node
//! can start itself.
//!
//! A software TNC is always a separate program that the operator installs. The node starts
//! it with the operator's command, never through a shell. For Direwolf it also makes a
//! settings file on first use and keeps one marked block in it in step with the web UI;
//! everything else in that file is the operator's, and so is the block once they edit it.

use std::path::{Path, PathBuf};

use am_host::audio::AudioConfig;
use am_host::registry::TncProgram;
use serde::Deserialize;

/// What is on the other end of the link.
#[derive(Debug, Clone, Copy, Default, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum TncType {
    /// A TNC program the operator starts, or a TNC on the network.
    #[default]
    Manual,
    /// Direwolf, started by the node.
    Direwolf,
    /// Graywolf, started by the node.
    Graywolf,
    /// A TNC in hardware: a box, or one built into a radio.
    Hardware,
}

/// How a software TNC keys the transmitter.
#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(tag = "line", rename_all = "kebab-case", deny_unknown_fields)]
pub enum Ptt {
    /// The RTS line of a serial port (Digirig and most interface cables).
    Rts {
        /// Port path or name.
        port: String,
    },
    /// The DTR line of a serial port.
    Dtr {
        /// Port path or name.
        port: String,
    },
    /// A pin of the USB sound chip itself (CM108 and relatives).
    Cm108,
}

/// `[drivers.config.tnc]`
#[derive(Debug, Clone, Default, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct TncConfig {
    /// What it is.
    #[serde(rename = "type", default)]
    pub kind: TncType,
    /// The startup command of a software TNC, with its arguments. Unset: the default
    /// ([`programs`]).
    #[serde(default)]
    pub command: Option<String>,
    /// How Direwolf keys the transmitter. Unset: it does not (receive only, or a radio
    /// that keys itself on sound).
    #[serde(default)]
    pub ptt: Option<Ptt>,
}

/// A software TNC the node can start.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Software {
    /// Direwolf.
    Direwolf,
    /// Graywolf.
    Graywolf,
}

impl TncType {
    /// The program to start, if the node starts one.
    #[must_use]
    pub const fn software(self) -> Option<Software> {
        match self {
            Self::Direwolf => Some(Software::Direwolf),
            Self::Graywolf => Some(Software::Graywolf),
            Self::Manual | Self::Hardware => None,
        }
    }
}

/// Direwolf offers a pseudo terminal, except on Windows. The node uses it because
/// Direwolf's network ports cannot be limited to this computer: anyone on the local
/// network could transmit through them.
pub const PTY: bool = cfg!(unix);

impl Software {
    /// Name for people, and for the event log.
    #[must_use]
    pub const fn title(self) -> &'static str {
        match self {
            Self::Direwolf => "Direwolf",
            Self::Graywolf => "Graywolf",
        }
    }

    const fn id(self) -> &'static str {
        match self {
            Self::Direwolf => "direwolf",
            Self::Graywolf => "graywolf",
        }
    }

    /// The settings file the default command names.
    #[must_use]
    pub fn settings(self, dir: &Path) -> PathBuf {
        dir.join(match self {
            Self::Direwolf => "direwolf.conf",
            Self::Graywolf => "graywolf.db",
        })
    }

    /// The default startup command.
    #[must_use]
    pub fn command(self, dir: &Path) -> String {
        let settings = quote(&self.settings(dir).to_string_lossy());
        match self {
            // No colours, and no decoding of APRS content into the log.
            Self::Direwolf => format!(
                "direwolf -t 0 -q d {}-c {settings}",
                if PTY { "-p " } else { "" }
            ),
            Self::Graywolf => format!(
                "graywolf -config {settings} -history-db {} -http 127.0.0.1:8080",
                quote(&dir.join("graywolf-history.db").to_string_lossy())
            ),
        }
    }

    const fn install(self) -> &'static str {
        match self {
            Self::Direwolf if cfg!(target_os = "macos") => "brew install direwolf",
            Self::Direwolf if cfg!(target_os = "linux") => "sudo apt install direwolf",
            Self::Direwolf => "https://github.com/wb2osz/direwolf/releases",
            Self::Graywolf => "https://github.com/chrissnell/graywolf/releases",
        }
    }
}

/// The folder a driver instance's software TNC keeps its files in.
#[must_use]
pub fn folder(state_dir: &Path, driver: &str) -> PathBuf {
    let name: String = driver
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c
            } else {
                '_'
            }
        })
        .collect();
    let dir = state_dir.join("tnc").join(name);
    // The program runs in this folder, so a relative path would mean something else to it.
    std::path::absolute(&dir).unwrap_or(dir)
}

/// The software TNCs, with their defaults for a driver instance.
#[must_use]
pub fn programs(state_dir: &Path, driver: &str) -> Vec<TncProgram> {
    let dir = folder(state_dir, driver);
    [Software::Direwolf, Software::Graywolf]
        .into_iter()
        .map(|s| TncProgram {
            id: s.id(),
            title: s.title(),
            command: s.command(&dir),
            settings: s.settings(&dir).display().to_string(),
            found: find(s.id()).map(|p| p.display().to_string()),
            install: s.install(),
            pty: PTY && s == Software::Direwolf,
        })
        .collect()
}

/// Write a word so that [`split`] reads it back.
fn quote(word: &str) -> String {
    let plain = |c: char| c.is_alphanumeric() || "/\\:._-+=,@".contains(c);
    if !word.is_empty() && word.chars().all(plain) && (cfg!(windows) || !word.contains('\\')) {
        return word.to_string();
    }
    if cfg!(windows) {
        format!("\"{word}\"")
    } else {
        format!("\"{}\"", word.replace('\\', "\\\\").replace('"', "\\\""))
    }
}

/// Split a startup command into the program and its arguments. Quotes group words, a
/// backslash takes the next character as it is (not on Windows, where it is part of
/// paths), and `~/` at the start of a word is the home folder. Nothing else is special:
/// no shell sees the command.
///
/// # Errors
/// An empty command or a quote that is not closed.
pub fn split(command: &str) -> Result<Vec<String>, String> {
    let mut words = Vec::new();
    let mut word: Option<String> = None;
    let mut quoted: Option<char> = None;
    let mut chars = command.chars().peekable();
    while let Some(c) = chars.next() {
        match (quoted, c) {
            (Some(q), c) if c == q => quoted = None,
            (None, '"' | '\'') => {
                quoted = Some(c);
                word.get_or_insert_default();
            }
            (None, c) if c.is_whitespace() => words.extend(word.take()),
            (None | Some('"'), '\\') if !cfg!(windows) => {
                let next = chars.next_if(|&n| quoted.is_none() || n == '"' || n == '\\');
                word.get_or_insert_default().push(next.unwrap_or('\\'));
            }
            (None, '~') if word.is_none() && matches!(chars.peek(), Some('/' | '\\')) => {
                let home = std::env::var(if cfg!(windows) { "USERPROFILE" } else { "HOME" });
                word = Some(home.unwrap_or_else(|_| "~".into()));
            }
            (_, c) => word.get_or_insert_default().push(c),
        }
    }
    if quoted.is_some() {
        return Err("the startup command has a quote that is not closed".into());
    }
    words.extend(word);
    if words.first().is_none_or(String::is_empty) {
        return Err("the startup command is empty".into());
    }
    Ok(words)
}

/// Find a program by name or path. Services start with a short search path, so the usual
/// places for installed programs are looked at too.
#[must_use]
pub fn find(program: &str) -> Option<PathBuf> {
    let names = if cfg!(windows) && Path::new(program).extension().is_none() {
        vec![format!("{program}.exe")]
    } else {
        vec![program.to_string()]
    };
    let is_program = |p: &PathBuf| {
        let Ok(m) = p.metadata() else { return false };
        #[cfg(unix)]
        let runs = std::os::unix::fs::PermissionsExt::mode(&m.permissions()) & 0o111 != 0;
        #[cfg(not(unix))]
        let runs = true;
        m.is_file() && runs
    };
    if program.contains('/') || program.contains('\\') {
        return names.into_iter().map(PathBuf::from).find(is_program);
    }
    let path = std::env::var_os("PATH").unwrap_or_default();
    let usual: &[&str] = if cfg!(windows) {
        &[]
    } else {
        &[
            "/opt/homebrew/bin",
            "/usr/local/bin",
            "/opt/local/bin",
            "/usr/bin",
        ]
    };
    std::env::split_paths(&path)
        .chain(usual.iter().map(PathBuf::from))
        .flat_map(|d| names.iter().map(move |n| d.join(n)).collect::<Vec<_>>())
        .find(is_program)
}

// ---- Direwolf's settings file --------------------------------------------------------

const BEGIN: &str = "# ---- begin: set from the node's web page";
const END: &str = "# ---- end: set from the node's web page ----";

/// Quote a value for Direwolf's settings file.
fn dw_quote(s: &str) -> String {
    let clean: String = s.chars().filter(|c| !c.is_control()).collect();
    if clean.contains([' ', '"', '\'']) {
        format!("\"{}\"", clean.replace('"', "\"\""))
    } else {
        clean
    }
}

/// Direwolf's `ADEVICE` for a sound input, and the output of the same card.
///
/// # Errors
/// The input cannot be named to Direwolf.
fn adevice(os: &str, sound: &AudioConfig) -> Result<String, String> {
    if os == "linux" {
        let (card, dev) = sound
            .input
            .strip_prefix("alsa:CARD=")
            .and_then(|s| s.split_once(",DEV="))
            .ok_or("choose the sound card again: it is not an ALSA one")?;
        // The input is shared, because the node measures the receive volume on it too. The
        // short form, because Direwolf cuts device names at 29 characters.
        return Ok(format!(
            "{} {}",
            dw_quote(&format!("dsnoop:{card},{dev}")),
            dw_quote(&format!("plughw:{card},{dev}"))
        ));
    }
    if sound.name.trim().is_empty() {
        return Err("choose the sound card again: its name is not known".into());
    }
    if os == "windows" {
        // Windows puts the direction first, "Microphone (USB Audio Device)", and gives
        // programs like Direwolf only 31 characters. Direwolf looks for a part of that.
        let name = sound.name.trim();
        let card = name
            .rsplit_once('(')
            .map_or(name, |(_, c)| c.trim_end_matches(')'));
        let part: String = card.chars().take(19).collect();
        return Ok(dw_quote(part.trim()));
    }
    Ok(dw_quote(&sound.name))
}

/// The lines the node sets.
///
/// # Errors
/// What the operator still has to choose.
pub fn block(
    os: &str,
    sound: Option<&AudioConfig>,
    callsign: Option<&str>,
    ptt: Option<&Ptt>,
    bitrate: Option<u64>,
    kiss_port: u16,
) -> Result<String, String> {
    let sound = sound.ok_or("choose the sound card this radio is connected to")?;
    // For Direwolf's own features only: the node puts the callsign in its packets itself.
    let mycall = callsign.map_or_else(String::new, |c| format!("MYCALL {}\n", dw_quote(c)));
    let ptt = match ptt {
        None => "# No push-to-talk line is chosen.".to_string(),
        Some(Ptt::Rts { port }) => format!("PTT {} RTS", dw_quote(port)),
        Some(Ptt::Dtr { port }) => format!("PTT {} DTR", dw_quote(port)),
        Some(Ptt::Cm108) => "PTT CM108".to_string(),
    };
    let modem = match bitrate {
        None => "MODEM 1200".to_string(),
        // The speeds for which Direwolf's usual modulation is the only common one.
        Some(b @ (300 | 1200 | 9600)) => format!("MODEM {b}"),
        Some(b) => format!("# Add a MODEM line for {b} bit/s below."),
    };
    let net = if kiss_port == 0 {
        "# No network ports: the node uses Direwolf's pseudo terminal.\n"
    } else {
        ""
    };
    Ok(format!(
        "ADEVICE {}\n{mycall}{ptt}\n{modem}\n{net}KISSPORT {kiss_port}\nAGWPORT 0\nDNSSD 0\n",
        adevice(os, sound)?
    ))
}

fn checksum(block: &str) -> String {
    let joined: Vec<&str> = block.lines().map(str::trim_end).collect();
    blake3::hash(joined.join("\n").as_bytes()).to_hex()[..8].to_string()
}

fn wrap(block: &str) -> String {
    format!("{BEGIN} ({}) ----\n{block}{END}\n", checksum(block))
}

/// A new settings file.
#[must_use]
pub fn new_settings(block: &str) -> String {
    format!(
        "# Direwolf settings for this node's radio. The node made this file and never\n\
         # replaces it. Add your own lines at the end: Direwolf's User Guide has them all.\n\
         #\n\
         # The marked lines follow the choices on the node's web page (Communications,\n\
         # Drivers). If you edit them, the node leaves them alone from then on. Delete this\n\
         # file to have a new one made.\n\n{}\nARATE 48000\nTXDELAY 40\nTXTAIL 10\n\
         # How long to listen between tries for a free channel. No shorter than TXDELAY,\n\
         # or two stations start at once and neither is heard.\nSLOTTIME 40\n",
        wrap(block)
    )
}

/// What to do with an existing settings file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Update {
    /// It already says what the web page says.
    Same,
    /// Write this instead: only the node's own lines differ.
    Write(String),
    /// The node's lines were edited or removed, so the file is the operator's.
    Theirs,
}

/// Bring the node's lines in a settings file up to date, if they are still the node's.
#[must_use]
pub fn update(text: &str, block: &str) -> Update {
    let Some((lines, sum)) = node_lines(text) else {
        return Update::Theirs;
    };
    let was = &text[lines.clone()];
    if checksum(was) != sum {
        return Update::Theirs;
    }
    if sum == checksum(block) {
        return Update::Same;
    }
    let begin = text[..lines.start]
        .rfind(BEGIN)
        .expect("found by node_lines");
    let after = &text[lines.end..];
    let rest = after.split_once('\n').map_or("", |(_, r)| r);
    Update::Write(format!("{}{}{rest}", &text[..begin], wrap(block)))
}

/// Whether the node's lines in a settings file are as the node wrote them.
#[must_use]
pub fn is_ours(text: &str) -> bool {
    node_lines(text).is_some_and(|(l, sum)| checksum(&text[l]) == sum)
}

/// Whether the operator's own lines, outside the node's, set a push-to-talk.
#[must_use]
pub fn has_own_ptt(text: &str) -> bool {
    let ptt = |t: &str| {
        t.lines().any(|l| {
            l.split_whitespace()
                .next()
                .is_some_and(|w| w.eq_ignore_ascii_case("PTT"))
        })
    };
    match node_lines(text) {
        Some((ours, _)) => ptt(&text[..ours.start]) || ptt(&text[ours.end..]),
        None => ptt(text),
    }
}

/// Where the node's lines are, and the checksum they were written with.
fn node_lines(text: &str) -> Option<(std::ops::Range<usize>, &str)> {
    let begin = text.find(BEGIN)?;
    let start = begin + text[begin..].find('\n')? + 1;
    let sum = text[begin + BEGIN.len()..start]
        .trim()
        .strip_prefix('(')?
        .split_once(')')?
        .0;
    let end = start + text[start..].find(END)?;
    Some((start..end, sum))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sound(input: &str, name: &str) -> AudioConfig {
        AudioConfig {
            input: input.into(),
            name: name.into(),
            auto_gain: false,
        }
    }

    #[cfg(unix)]
    #[test]
    fn commands_split_like_people_expect() {
        let s = |c: &str| split(c).unwrap();
        assert_eq!(s("  a  b\tc "), ["a", "b", "c"]);
        assert_eq!(
            s(r#"a -c "/My Files/x.conf" '' 'q"q'"#),
            ["a", "-c", "/My Files/x.conf", "", "q\"q"]
        );
        assert_eq!(s(r#"/a\ b "c\"\\\d""#), ["/a b", r#"c"\\d"#]);
        // No shell: these are plain arguments.
        assert_eq!(s("a ; b $HOME `x`"), ["a", ";", "b", "$HOME", "`x`"]);
        let home = std::env::var("HOME").unwrap();
        assert_eq!(s("a ~/x b~/y"), ["a", &format!("{home}/x"), "b~/y"]);
        assert!(split("a \"b").is_err() && split("  ").is_err() && split("''").is_err());
    }

    #[test]
    fn default_commands_name_the_settings_file() {
        let state = Path::new("/state dir/A \"q\" b");
        for s in [Software::Direwolf, Software::Graywolf] {
            let dir = folder(state, "../tnc");
            assert!(dir.ends_with("___tnc"), "{dir:?}");
            let words = split(&s.command(&dir)).unwrap();
            assert_eq!(words[0], s.id());
            if cfg!(unix) {
                let settings = s.settings(&dir).display().to_string();
                assert!(words.contains(&settings), "{words:?}");
            }
        }
    }

    #[test]
    fn sound_cards_as_direwolf_names_them() {
        let alsa = sound("alsa:CARD=Device,DEV=0", "USB Audio Device");
        assert_eq!(
            adevice("linux", &alsa).unwrap(),
            "dsnoop:Device,0 plughw:Device,0"
        );
        assert_eq!(adevice("macos", &alsa).unwrap(), "\"USB Audio Device\"");
        let odd = sound("coreaudio:x", "My \"best\"\nPTT x");
        assert_eq!(adevice("macos", &odd).unwrap(), "\"My \"\"best\"\"PTT x\"");
        assert!(adevice("linux", &odd).is_err());
        assert!(adevice("macos", &sound("x", "")).is_err());
        let win = sound("wasapi:x", "Microphone (USB PnP Sound Device)");
        assert_eq!(adevice("windows", &win).unwrap(), "\"USB PnP Sound Devic\"");
    }

    #[test]
    fn the_node_updates_only_its_own_lines() {
        let s = sound("coreaudio:x", "USB");
        let rts = Ptt::Rts {
            port: "/dev/cu.x".into(),
        };
        assert!(block("macos", None, None, None, None, 0).is_err());
        let a = block("macos", Some(&s), None, None, None, 0).unwrap();
        let b = block(
            "macos",
            Some(&s),
            Some("N0CALL"),
            Some(&rts),
            Some(9600),
            8001,
        )
        .unwrap();
        assert!(b.contains("MYCALL N0CALL\nPTT /dev/cu.x RTS\nMODEM 9600\nKISSPORT 8001\n"));
        assert!(a.contains("KISSPORT 0\nAGWPORT 0\n") && !a.contains("\nPTT"));
        assert!(!block("macos", Some(&s), None, None, Some(4800), 0)
            .unwrap()
            .contains("\nMODEM"));

        let text = new_settings(&a) + "FIX_BITS 1\n";
        assert!(is_ours(&text));
        assert_eq!(update(&text, &a), Update::Same);
        let Update::Write(new) = update(&text, &b) else {
            panic!("not updated")
        };
        assert_eq!(new, new_settings(&b) + "FIX_BITS 1\n");
        // Line endings changed by an editor are not an edit.
        assert_eq!(update(&text.replace('\n', "\r\n"), &a), Update::Same);
        // Edited, or without the marks: theirs.
        for theirs in [
            text.replace("MODEM 1200", "MODEM 300"),
            text.replace(END, ""),
            "ADEVICE x\n".to_string(),
        ] {
            assert_eq!(update(&theirs, &b), Update::Theirs);
            assert!(!is_ours(&theirs));
        }
    }
}
