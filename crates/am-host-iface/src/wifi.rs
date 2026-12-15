//! Wi-Fi control seam. Today a node uses Wi-Fi as an ordinary IP network (the `wifi`
//! driver in [`crate::lan`]). Later work goes here, per platform: hosting a hotspot for
//! a shelter, Wi-Fi Direct and Wi-Fi Aware links to phones, and signal reporting.
//! Candidate backends: CoreWLAN on macOS (`objc2-core-wlan`), nl80211 or NetworkManager
//! over D-Bus on Linux, the Native Wifi (WLAN) API on Windows (`windows` crate).

use am_host::HostError;
use serde::Serialize;

/// Wi-Fi state of one interface.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct WifiStatus {
    /// Associated network name.
    pub ssid: Option<String>,
    /// Can host an access point.
    pub can_host_ap: bool,
    /// Supports Wi-Fi Direct.
    pub wifi_direct: bool,
    /// Supports Wi-Fi Aware (NAN).
    pub wifi_aware: bool,
}

/// Status of a Wi-Fi interface.
///
/// # Errors
/// [`HostError::Unsupported`] until the platform backend exists.
pub fn status(_iface: &str) -> Result<WifiStatus, HostError> {
    let backend = if cfg!(target_os = "macos") {
        "CoreWLAN"
    } else if cfg!(target_os = "linux") {
        "nl80211"
    } else if cfg!(windows) {
        "WLAN API"
    } else {
        "any"
    };
    Err(HostError::Unsupported(format!(
        "Wi-Fi control via {backend} is not implemented yet"
    )))
}
