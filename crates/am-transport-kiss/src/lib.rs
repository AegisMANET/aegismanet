//! # am-transport-kiss
//!
//! The `kiss` driver: a radio attached to the host and reached through a KISS TNC. That
//! covers handhelds and base stations with a built-in TNC (USB, Bluetooth serial), a
//! hardware TNC, Direwolf running as its own process (KISS over TCP, so its GPL code is
//! never linked), and an AegisMANET reference node acting as a radio modem over USB.
//!
//! The byte path ([`LinkConfig`]) and the radio profile are independent choices:
//!
//! | Profile | Carrier | Framing | Transmit |
//! | --- | --- | --- | --- |
//! | `amateur-tnc` | amateur | AX.25 UI frames from the operator's callsign (amateur mode), with an optional SSID; a full-form ID frame where AX.25 cannot carry it | only in amateur mode (callsign and licence declaration), attended, and if the policy allows |
//! | `reference-node` | licence-free | raw KISS data frames | yes (certified module, licence-free limits enforced on the node) |
//!
//! On receive the `amateur-tnc` profile keeps only AX.25 UI frames addressed to
//! `AEGIS`; other people's traffic is dropped, never logged (see the interception notes
//! in docs/design/host-radio-drivers.md).
//!
//! With a `[drivers.config.rig]` table ([`rig`]), the driver reads the radio back over
//! `rigctld` or FLRig before it transmits, and holds frames while the dial, mode or
//! signal is off the configured plan.

#![forbid(unsafe_code)]

pub mod ax25;
pub mod detect;
pub mod driver;
pub mod kiss;
pub mod rig;

pub use driver::{KissConfig, LinkConfig, RadioProfile};

use std::sync::Arc;

use am_host::caps::InterfaceKind;
use am_host::Registry;

/// Register the `kiss` driver.
pub fn register(r: &mut Registry) {
    r.add_driver(
        "kiss",
        InterfaceKind::AttachedRadio,
        "Handheld, base station, TNC or reference node via KISS over TCP, serial (USB/UART) or BLE",
        Arc::new(driver::KissDriver::from_config),
    );
    r.add_detector(Arc::new(detect::detect));
}
