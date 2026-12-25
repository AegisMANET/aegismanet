//! Linux: ALSA through the alsa-utils programs.

use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};

use am_host::audio::{SoundInput, SoundInputs};

const RATE: u32 = 48_000;

/// ALSA capture devices.
#[derive(Debug)]
pub struct Alsa {
    /// `/proc/asound`.
    proc: PathBuf,
}

impl Default for Alsa {
    fn default() -> Self {
        Self {
            proc: "/proc/asound".into(),
        }
    }
}

/// The card and device in an id such as `alsa:CARD=Device,DEV=0`. The id comes from a
/// configuration file, and ALSA would read other characters as syntax.
fn parse_id(id: &str) -> Option<(&str, u32)> {
    let (card, dev) = id.strip_prefix("alsa:CARD=")?.split_once(",DEV=")?;
    let plain = |c: char| c.is_ascii_alphanumeric() || c == '_' || c == '-';
    (!card.is_empty() && card.chars().all(plain)).then_some(())?;
    Some((card, dev.parse().ok()?))
}

fn card_of(id: &str) -> Result<(&str, u32), String> {
    parse_id(id).ok_or_else(|| format!("'{id}' is not an ALSA sound input"))
}

fn tool(name: &str, e: &std::io::Error) -> String {
    if e.kind() == std::io::ErrorKind::NotFound {
        format!("the program {name} is missing: install the package alsa-utils")
    } else {
        format!("cannot run {name}: {e}")
    }
}

/// Cards in `/proc/asound/cards`: index, id and name.
fn cards(text: &str) -> Vec<(u32, String, String)> {
    text.lines()
        .filter_map(|l| {
            let (index, rest) = l.split_once('[')?;
            let (id, rest) = rest.split_once(']')?;
            let name = rest.split_once(" - ")?.1;
            Some((
                index.trim().parse().ok()?,
                id.trim().to_string(),
                name.trim().to_string(),
            ))
        })
        .collect()
}

/// Device numbers of a card that can capture (`pcm0c` and so on).
fn capture_devices(card: &Path) -> Vec<u32> {
    let mut out: Vec<u32> = std::fs::read_dir(card)
        .into_iter()
        .flatten()
        .flatten()
        .filter_map(|e| {
            let name = e.file_name();
            let n = name.to_str()?.strip_prefix("pcm")?.strip_suffix('c')?;
            n.parse().ok()
        })
        .collect();
    out.sort_unstable();
    out
}

/// The first control of `amixer scontents` with a capture volume: its name as `amixer`
/// takes it, and its position from 0.0 to 1.0.
fn capture_control(text: &str) -> Option<(String, f32)> {
    for block in text.split("Simple mixer control ").skip(1) {
        let (name, body) = block.split_once('\n')?;
        let has = body.lines().any(|l| {
            l.trim()
                .strip_prefix("Capabilities:")
                .is_some_and(|c| c.split_whitespace().any(|w| w == "cvolume"))
        });
        if !has {
            continue;
        }
        // "  Mono: Playback 16 [52%] [off] Capture 17 [49%] [7.00dB] [on]"
        let percent = body
            .lines()
            .filter(|l| !l.trim_start().starts_with("Limits"))
            .filter_map(|l| l.split_once(": ")?.1.split_once("Capture "))
            .find_map(|(_, c)| {
                let p = c.split_once('[')?.1.split_once("%]")?.0;
                p.parse::<f32>().ok()
            });
        if let Some(p) = percent {
            return Some((name.trim().to_string(), (p / 100.0).clamp(0.0, 1.0)));
        }
    }
    None
}

/// The capture control of a card. `Ok(None)` if it has none.
fn read_control(card: &str) -> Result<Option<(String, f32)>, String> {
    let out = Command::new("amixer")
        .env("LC_ALL", "C")
        .args(["-c", card, "scontents"])
        .stdin(Stdio::null())
        .output()
        .map_err(|e| tool("amixer", &e))?;
    Ok(capture_control(&String::from_utf8_lossy(&out.stdout)))
}

/// Why `arecord` gave up, from what it printed.
fn explain(stderr: &str) -> String {
    if stderr.contains("Device or resource busy") {
        return "another program holds this sound card. For Direwolf, open the input through \
                dsnoop (see docs/quick-start.md), then restart Direwolf"
            .into();
    }
    if stderr.contains("Permission denied") {
        return "no permission to use the sound card: add the node's user to the group audio"
            .into();
    }
    let line = stderr
        .lines()
        .rev()
        .find(|l| !l.trim().is_empty())
        .unwrap_or("no reason given");
    format!("arecord stopped: {}", line.trim())
}

/// Kills `arecord` when listening ends for any reason.
struct Running(Child);
impl Drop for Running {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

impl SoundInputs for Alsa {
    fn list(&self) -> Result<Vec<SoundInput>, String> {
        // No sound support at all is an empty list.
        let text = std::fs::read_to_string(self.proc.join("cards")).unwrap_or_default();
        let mut out = Vec::new();
        for (index, id, name) in cards(&text) {
            for dev in capture_devices(&self.proc.join(format!("card{index}"))) {
                out.push(SoundInput {
                    id: format!("alsa:CARD={id},DEV={dev}"),
                    name: if dev == 0 {
                        name.clone()
                    } else {
                        format!("{name}, input {dev}")
                    },
                });
            }
        }
        Ok(out)
    }

    fn listen(
        &self,
        id: &str,
        stop: &dyn Fn() -> bool,
        heard: &mut dyn FnMut(&[f32], u32),
    ) -> Result<(), String> {
        let (card, dev) = card_of(id)?;
        let mut child = Running(
            Command::new("arecord")
                .env("LC_ALL", "C")
                .args(["-q", "-t", "raw", "-f", "S16_LE", "-c", "1", "-r"])
                .arg(RATE.to_string())
                .arg("-D")
                .arg(format!("plug:'dsnoop:CARD={card},DEV={dev}'"))
                .stdin(Stdio::null())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .map_err(|e| tool("arecord", &e))?,
        );
        let mut out = child.0.stdout.take().ok_or("arecord has no output")?;
        // A tenth of a second at a time.
        let mut bytes = vec![0u8; RATE as usize / 10 * 2];
        let mut samples = Vec::with_capacity(bytes.len() / 2);
        while !stop() {
            if out.read_exact(&mut bytes).is_err() {
                let mut why = String::new();
                if let Some(mut e) = child.0.stderr.take() {
                    let _ = e.read_to_string(&mut why);
                }
                return Err(explain(&why));
            }
            samples.clear();
            samples.extend(
                bytes
                    .chunks_exact(2)
                    .map(|b| f32::from(i16::from_le_bytes([b[0], b[1]])) / 32_768.0),
            );
            heard(&samples, RATE);
        }
        Ok(())
    }

    fn gain(&self, id: &str) -> Option<f32> {
        read_control(parse_id(id)?.0).ok()?.map(|(_, g)| g)
    }

    fn set_gain(&self, id: &str, gain: f32) -> Result<(), String> {
        let (card, _) = card_of(id)?;
        let (name, _) =
            read_control(card)?.ok_or("this sound card has no input gain that can be set")?;
        let out = Command::new("amixer")
            .env("LC_ALL", "C")
            .args(["-q", "-c", card, "sset", &name, "capture"])
            .arg(format!("{:.0}%", gain.clamp(0.0, 1.0) * 100.0))
            .stdin(Stdio::null())
            .output()
            .map_err(|e| tool("amixer", &e))?;
        if out.status.success() {
            Ok(())
        } else {
            Err(format!(
                "amixer: {}",
                String::from_utf8_lossy(&out.stderr).trim()
            ))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lists_cards_that_capture() {
        let d = std::env::temp_dir().join(format!("am-audio-{}", std::process::id()));
        std::fs::create_dir_all(d.join("card1/pcm0c")).unwrap();
        std::fs::create_dir_all(d.join("card1/pcm0p")).unwrap();
        std::fs::create_dir_all(d.join("card0/pcm0p")).unwrap();
        std::fs::write(
            d.join("cards"),
            " 0 [vc4hdmi0       ]: vc4-hdmi - vc4-hdmi-0\n                      vc4-hdmi-0\n \
             1 [Device         ]: USB-Audio - USB Audio Device\n                      \
             C-Media Electronics Inc. USB Audio Device at usb-xhci-hcd.0-1, full speed\n",
        )
        .unwrap();
        let l = Alsa { proc: d.clone() }.list().unwrap();
        std::fs::remove_dir_all(&d).unwrap();
        assert_eq!(l.len(), 1);
        assert_eq!(l[0].id, "alsa:CARD=Device,DEV=0");
        assert_eq!(l[0].name, "USB Audio Device");
        assert_eq!(parse_id(&l[0].id), Some(("Device", 0)));
        assert!(Alsa {
            proc: "/nonexistent".into()
        }
        .list()
        .unwrap()
        .is_empty());
    }

    #[test]
    fn ids_cannot_carry_alsa_syntax() {
        for bad in [
            "alsa:CARD=x',DEV=0",
            "alsa:CARD=,DEV=0",
            "alsa:CARD=a b,DEV=0",
            "alsa:CARD=a,DEV=0,FILE=/x",
            "Device",
        ] {
            assert_eq!(parse_id(bad), None, "{bad}");
        }
    }

    #[test]
    fn finds_the_capture_control() {
        let usb = "Simple mixer control 'Speaker',0\n  Capabilities: pvolume pswitch pswitch-joined\n  \
            Playback channels: Front Left - Front Right\n  Limits: Playback 0 - 37\n  Mono:\n  \
            Front Left: Playback 20 [54%] [-17.00dB] [on]\n\
            Simple mixer control 'Mic',0\n  Capabilities: pvolume pvolume-joined cvolume cvolume-joined pswitch pswitch-joined cswitch cswitch-joined\n  \
            Playback channels: Mono\n  Capture channels: Mono\n  Limits: Playback 0 - 31 Capture 0 - 35\n  \
            Mono: Playback 16 [52%] [-7.00dB] [off] Capture 17 [49%] [7.00dB] [on]\n\
            Simple mixer control 'Auto Gain Control',0\n  Capabilities: pswitch pswitch-joined\n  Mono: Playback [off]\n";
        assert_eq!(capture_control(usb), Some(("'Mic',0".into(), 0.49)));
        let pc = "Simple mixer control 'Capture',0\n  Capabilities: cvolume cswitch\n  \
            Capture channels: Front Left - Front Right\n  Limits: Capture 0 - 63\n  \
            Front Left: Capture 39 [62%] [12.00dB] [on]\n  Front Right: Capture 39 [62%] [12.00dB] [on]\n";
        assert_eq!(capture_control(pc), Some(("'Capture',0".into(), 0.62)));
        assert_eq!(capture_control(""), None);
    }

    #[test]
    fn says_what_to_do_about_a_busy_card() {
        assert!(
            explain("arecord: main:831: audio open error: Device or resource busy\n")
                .contains("dsnoop")
        );
        assert!(
            explain("x\narecord: main:831: audio open error: No such device\n")
                .contains("No such device")
        );
        assert!(!explain("").is_empty());
    }
}
