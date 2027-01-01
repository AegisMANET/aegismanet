//! # am-host-iface
//!
//! Drivers for a host's own interfaces on macOS, Linux and Windows:
//!
//! - [`netif`]: which network interfaces exist and whether each is Ethernet or Wi-Fi.
//! - [`lan`]: the `ethernet`, `wifi` and `lan-udp` drivers, which carry frames over UDP
//!   on a local network, with multicast discovery of other nodes or a fixed peer list.
//! - [`wifi`]: the Wi-Fi control seam (status now; hotspot, Wi-Fi Direct and Wi-Fi Aware
//!   later), per platform.
//! - [`wifi_adhoc`]: the `wifi-adhoc` driver: Wi-Fi with no access point (IBSS on
//!   Linux), carrying the LAN layer.
//! - [`backbone`]: the `backbone` driver: QUIC links to other gateways over the internet,
//!   through NAT (IPv6 rendezvous, relays, hole punching, port mapping).
//! - [`ble`]: the `ble` driver seam, the GATT service phone leaf nodes connect to, and
//!   the fragmentation that carries frames over it.
//!
//! Platform-specific code sits behind `cfg(target_os)` in each module, so every module
//! compiles everywhere and reports `unsupported` where a backend is missing.

#![forbid(unsafe_code)]

#[cfg(feature = "backbone")]
pub mod backbone;
pub mod ble;
#[cfg(feature = "backbone")]
pub mod discovery;
pub mod election;
#[cfg(feature = "backbone")]
pub mod gwticket;
#[cfg(feature = "backbone")]
pub mod invite;
#[cfg(feature = "backbone")]
mod keepers;
pub mod lan;
#[cfg(feature = "backbone")]
mod neighbours;
pub mod netif;
pub mod wifi;
pub mod wifi_adhoc;
pub mod wifi_ctl;

use std::sync::Arc;

use am_host::caps::InterfaceKind;
use am_host::Registry;

/// Register this crate's drivers.
pub fn register(r: &mut Registry) {
    #[cfg(feature = "backbone")]
    r.add_driver(
        "backbone",
        InterfaceKind::Other,
        "Internet links to other nodes over QUIC, through NAT and firewalls",
        Arc::new(backbone::BackboneDriver::from_config),
    );
    r.add_driver(
        "ethernet",
        InterfaceKind::Ethernet,
        "UDP over a wired interface, with multicast discovery",
        Arc::new(|c| lan::LanDriver::from_config(c, Some(InterfaceKind::Ethernet))),
    );
    r.add_driver(
        "wifi",
        InterfaceKind::Wifi,
        "UDP over the onboard Wi-Fi network, with multicast discovery",
        Arc::new(|c| lan::LanDriver::from_config(c, Some(InterfaceKind::Wifi))),
    );
    r.add_driver(
        "lan-udp",
        InterfaceKind::Other,
        "UDP over every network interface, or one you name, with multicast discovery",
        Arc::new(|c| lan::LanDriver::from_config(c, None)),
    );
    r.add_driver(
        "wifi-adhoc",
        InterfaceKind::Wifi,
        "Wi-Fi with no access point: IBSS on Linux, carrying UDP with discovery",
        Arc::new(wifi_adhoc::AdhocDriver::from_config),
    );
    r.add_driver(
        "ble",
        InterfaceKind::Ble,
        "Onboard Bluetooth LE: GATT service for phone leaf nodes",
        Arc::new(ble::BleDriver::from_config),
    );
    // These use whatever network or adapter there is, and wait where there is none. Not
    // `wifi-adhoc`: it takes the Wi-Fi interface away from the network it is on.
    for kind in ["ethernet", "wifi", "lan-udp", "ble", "backbone"] {
        r.run_automatically(kind);
    }
}

/// Interfaces, Wi-Fi and BLE state as JSON, for the management API.
#[must_use]
pub fn platform_info() -> serde_json::Value {
    serde_json::json!({
        "os": std::env::consts::OS,
        "interfaces": netif::list(),
        "wifi": netif::list().iter().filter(|i| i.kind == InterfaceKind::Wifi).map(|i| {
            match wifi::status(&i.name) {
                Ok(s) => serde_json::json!({ "interface": i.name, "status": s }),
                Err(e) => serde_json::json!({ "interface": i.name, "error": e.to_string() }),
            }
        }).collect::<Vec<_>>(),
        "ble": ble::adapter_info(),
    })
}
