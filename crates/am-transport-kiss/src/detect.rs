//! Finding TNCs attached to the host: serial ports (with their USB ids where the OS
//! reports them) and a Direwolf KISS port on localhost.
//!
//! Detection only reads what the OS already knows about each port. It never opens a
//! serial port or sends anything to it, so it cannot upset a radio that is busy.

use std::net::{SocketAddr, TcpStream};
use std::time::Duration;

use am_host::config::DriverConfig;
use am_host::registry::{Confidence, DetectedDevice};

/// Direwolf's default KISS TCP port.
pub const DIREWOLF_KISS: &str = "127.0.0.1:8001";

/// What the OS says about a serial port.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PortInfo {
    /// Device path or COM name.
    pub path: String,
    /// How it is attached.
    pub attach: Attach,
}

/// How a serial port is attached.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub enum Attach {
    /// USB, with what the device reports about itself.
    Usb {
        /// Vendor id.
        vid: u16,
        /// Product id.
        pid: u16,
        /// Manufacturer string.
        manufacturer: Option<String>,
        /// Product string.
        product: Option<String>,
    },
    /// A Bluetooth serial port the OS has paired.
    Bluetooth,
    /// An on-board or PCI UART.
    Board,
    /// The OS did not say.
    #[default]
    Unknown,
}

/// Classify one serial port. `None` for ports that are never a TNC (the macOS
/// `tty.*` twins of `cu.*` ports, the debug console, the Bluetooth incoming port).
#[must_use]
pub fn classify(port: &PortInfo) -> Option<DetectedDevice> {
    let path = &port.path;
    let name = path.rsplit('/').next().unwrap_or(path);
    if name.starts_with("tty.")
        || name.contains("Bluetooth-Incoming-Port")
        || name.contains("debug-console")
    {
        return None;
    }
    const KISS_MENU: &str =
        "Turn on the radio's KISS mode in its menu first, and set your callsign.";
    let (label, confidence, note, suggest) = match &port.attach {
        Attach::Usb {
            vid,
            pid,
            manufacturer,
            product,
        } => {
            let text = format!(
                "{} {}",
                manufacturer.as_deref().unwrap_or(""),
                product.as_deref().unwrap_or("")
            )
            .to_ascii_lowercase();
            let named = product
                .clone()
                .unwrap_or_else(|| "USB serial device".into());
            match (*vid, *pid) {
                (0x2166, 0x600b) => (
                    "Kenwood TH-D74".into(),
                    Confidence::Likely,
                    Some(KISS_MENU.into()),
                    true,
                ),
                (0x2166, 0x9023) => (
                    "Kenwood TH-D75".into(),
                    Confidence::Likely,
                    Some(KISS_MENU.into()),
                    true,
                ),
                (0x2166, _) => (
                    format!("JVCKENWOOD {named}"),
                    Confidence::Possible,
                    Some("A Kenwood radio; only models with a built-in TNC speak KISS.".into()),
                    true,
                ),
                _ if (*vid, *pid) == (0x1209, 0x7388) || text.contains("all-in-one-cable") => (
                    "AIOC (all-in-one cable)".into(),
                    Confidence::Likely,
                    Some(
                        "A sound-card and PTT interface, not a TNC. Run Direwolf on it; am-node \
                         then finds Direwolf's KISS port on 127.0.0.1:8001."
                            .into(),
                    ),
                    false,
                ),
                _ if text.contains("tnc")
                    || text.contains("mobilinkd")
                    || text.contains("nino") =>
                {
                    (
                        named,
                        Confidence::Likely,
                        Some("Set your callsign.".into()),
                        true,
                    )
                }
                (0x0403, _) | (0x10c4, _) | (0x1a86, _) | (0x067b, _) | (0x04d8, 0x00dd) => {
                    let chip = match vid {
                        0x0403 => "FTDI",
                        0x10c4 => "Silicon Labs",
                        0x1a86 => "WCH",
                        0x067b => "Prolific",
                        _ => "Microchip MCP2221",
                    };
                    (
                        format!("USB serial adapter ({chip})"),
                        Confidence::Possible,
                        Some(
                            "Could be a TNC, or a radio programming cable (those usually do not \
                             speak KISS). Test before relying on it."
                                .into(),
                        ),
                        true,
                    )
                }
                _ => (named, Confidence::Possible, None, true),
            }
        }
        Attach::Bluetooth => (
            "Bluetooth serial port".into(),
            Confidence::Possible,
            Some("A paired Bluetooth device; radios with a Bluetooth TNC appear here.".into()),
            true,
        ),
        Attach::Board | Attach::Unknown => ("Serial port".into(), Confidence::Unlikely, None, true),
    };
    let ids = match &port.attach {
        Attach::Usb { vid, pid, .. } => format!(", USB {vid:04x}:{pid:04x}"),
        _ => String::new(),
    };
    Some(DetectedDevice {
        label,
        detail: format!("{path}{ids}"),
        confidence,
        note,
        driver: suggest.then(|| serial_driver(path)),
    })
}

fn serial_driver(path: &str) -> DriverConfig {
    let mut link = toml::Table::new();
    link.insert("type".into(), "serial".into());
    link.insert("path".into(), path.into());
    link.insert("baud".into(), 9600.into());
    driver(link)
}

fn tcp_driver(address: &str) -> DriverConfig {
    let mut link = toml::Table::new();
    link.insert("type".into(), "tcp".into());
    link.insert("address".into(), address.into());
    driver(link)
}

fn driver(link: toml::Table) -> DriverConfig {
    let mut config = toml::Table::new();
    config.insert("link".into(), link.into());
    config.insert("profile".into(), "amateur-tnc".into());
    DriverConfig {
        name: "tnc".into(),
        kind: "kiss".into(),
        enabled: true,
        config,
    }
}

/// Serial ports as the OS reports them.
#[cfg(feature = "serial")]
#[must_use]
pub fn serial_ports() -> Vec<PortInfo> {
    use tokio_serial::SerialPortType as T;
    // serialport panics if /sys/class/tty is missing (containers); treat that as none.
    let ports = std::panic::catch_unwind(tokio_serial::available_ports)
        .ok()
        .and_then(Result::ok)
        .unwrap_or_default();
    ports
        .into_iter()
        .map(|p| PortInfo {
            path: p.port_name,
            attach: match p.port_type {
                T::UsbPort(u) => Attach::Usb {
                    vid: u.vid,
                    pid: u.pid,
                    manufacturer: u.manufacturer,
                    product: u.product,
                },
                T::BluetoothPort => Attach::Bluetooth,
                T::PciPort => Attach::Board,
                T::Unknown => Attach::Unknown,
            },
        })
        .collect()
}

/// Serial ports as the OS reports them (none: built without the `serial` feature).
#[cfg(not(feature = "serial"))]
#[must_use]
pub fn serial_ports() -> Vec<PortInfo> {
    Vec::new()
}

/// Is something accepting connections on `address` (within 300 ms)?
#[must_use]
pub fn tcp_listening(address: &str) -> bool {
    address
        .parse::<SocketAddr>()
        .is_ok_and(|a| TcpStream::connect_timeout(&a, Duration::from_millis(300)).is_ok())
}

/// The detector registered with the node: serial ports plus Direwolf on localhost.
#[must_use]
pub fn detect() -> Vec<DetectedDevice> {
    let mut out: Vec<DetectedDevice> = serial_ports().iter().filter_map(classify).collect();
    if tcp_listening(DIREWOLF_KISS) {
        out.push(DetectedDevice {
            label: "KISS over TCP (Direwolf's default port)".into(),
            detail: DIREWOLF_KISS.into(),
            confidence: Confidence::Likely,
            note: Some("Set your callsign.".into()),
            driver: Some(tcp_driver(DIREWOLF_KISS)),
        });
    }
    out
}
