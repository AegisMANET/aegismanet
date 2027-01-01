//! # am-ble
//!
//! GATT peripheral backends for the `ble` driver in `am-host-iface`: advertise one
//! service and carry raw fragments to and from each connected central (a phone running
//! the leaf app).
//!
//! - macOS: CoreBluetooth ([`Peripheral`] from the `mac` module).
//! - Linux: BlueZ over D-Bus (the `bluez` module), with an extra LE Coded PHY
//!   advertisement where the controller supports it.
//! - Any Unix, used on macOS: another process (the [`remote`] module).
//!
//! This crate only moves bytes. The leaf protocol, fragmentation and links live in
//! `am-leaf` and `am-host-iface::ble`. It is a crate of its own because talking to
//! Objective-C needs `unsafe`, which the other crates forbid.
//!
//! On macOS, CoreBluetooth runs every callback on a private serial dispatch queue. All
//! CoreBluetooth objects stay on that queue; the rest of the program sees only
//! [`Peripheral`] (which is `Send`) and a channel of [`BleEvent`]s.
//!
//! Limits of CoreBluetooth on macOS: LE 1M only (no PHY control, so no Coded PHY), and
//! the advertisement holds at most the service UUID and a short local name. The process
//! needs Bluetooth permission (an `NSBluetoothAlwaysUsageDescription` in its embedded
//! Info.plist and the user's consent), or the adapter reports `Unauthorized`.

use serde::{Deserialize, Serialize};
#[cfg(not(any(target_os = "macos", target_os = "linux")))]
use tokio::sync::mpsc::UnboundedSender;

#[cfg(unix)]
pub mod remote;

/// A GATT peripheral that runs, in this process or another. Dropping it stops it.
pub trait Gatt: Send {
    /// Notify one fragment to a central that subscribed.
    fn notify(&self, central: &str, fragment: Vec<u8>);
}

impl Gatt for Peripheral {
    fn notify(&self, central: &str, fragment: Vec<u8>) {
        Self::notify(self, central, fragment);
    }
}

/// The adapter's state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum AdapterState {
    /// Not known yet.
    Unknown,
    /// Restarting; links are gone.
    Resetting,
    /// No BLE peripheral support.
    Unsupported,
    /// The user or policy has not allowed this process to use Bluetooth.
    Unauthorized,
    /// Bluetooth is off.
    PoweredOff,
    /// Nobody is logged in whose session could run Bluetooth (see [`remote`]).
    NoSession,
    /// Ready.
    PoweredOn,
}

/// Events from the backend.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum BleEvent {
    /// The adapter changed state. Anything but `PoweredOn` drops every central.
    State(AdapterState),
    /// Advertising started, or failed with a reason.
    Advertising(Result<Advertising, String>),
    /// A central subscribed to the TX characteristic: it is connected and ready.
    Subscribed {
        /// The central's identifier (stable per central and host, not a MAC address).
        central: String,
        /// Largest notification value it accepts (ATT MTU minus 3).
        max_update: usize,
    },
    /// A central unsubscribed or disconnected.
    Unsubscribed {
        /// The central.
        central: String,
    },
    /// A central wrote to the RX characteristic.
    Write {
        /// The central.
        central: String,
        /// The written value: one fragment.
        data: Vec<u8>,
    },
}

/// What is being advertised.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Advertising {
    /// An LE Coded PHY (long range) advertisement runs beside the 1M one.
    pub coded: bool,
}

/// What to advertise.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PeripheralConfig {
    /// Service UUID.
    pub service: String,
    /// RX characteristic UUID (central writes).
    pub rx: String,
    /// TX characteristic UUID (peripheral notifies).
    pub tx: String,
    /// INFO characteristic UUID (read-only).
    pub info: String,
    /// INFO value.
    pub info_value: Vec<u8>,
    /// Advertised local name.
    pub local_name: String,
    /// Also advertise on LE Coded PHY where the controller and stack support it.
    pub coded: bool,
    /// Adapter to use (Linux: `hci0`); default: the first.
    pub adapter: Option<String>,
}

#[cfg(target_os = "macos")]
mod mac;
#[cfg(target_os = "macos")]
pub use mac::Peripheral;

#[cfg(target_os = "linux")]
mod bluez;
#[cfg(target_os = "linux")]
pub use bluez::Peripheral;

/// Placeholder where there is no backend.
#[cfg(not(any(target_os = "macos", target_os = "linux")))]
#[derive(Debug)]
pub struct Peripheral;

#[cfg(not(any(target_os = "macos", target_os = "linux")))]
impl Peripheral {
    /// Always fails: no BLE peripheral backend on this platform yet.
    ///
    /// # Errors
    /// Always.
    pub fn start(
        _cfg: PeripheralConfig,
        _events: UnboundedSender<BleEvent>,
    ) -> Result<Self, String> {
        Err("no BLE peripheral backend on this platform yet".into())
    }

    /// Does nothing.
    pub fn notify(&self, _central: &str, _fragment: Vec<u8>) {}
}
