//! Link capability matrix: what a driver's hardware and path can do, never what the law
//! allows. See docs/design/host-radio-drivers.md, "The capability matrix".
//!
//! These types will move to the shared types crate once the `dtn-core-sim` branch is
//! merged; [`CarrierClass`] mirrors `am_types::CarrierClass` on that branch.

use serde::{Deserialize, Serialize};

/// Carrier class, from docs/design/carriers-and-encryption.md.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum CarrierClass {
    /// UDP, TCP or MQTT over fixed or mobile data, and IP LANs.
    Internet,
    /// Voice-band modem, SMS gateway.
    Telephony,
    /// ISM / SRD bands at licence-free power.
    LicenceFree,
    /// Amateur bands under a licence.
    Amateur,
    /// UART, CAN, SPI.
    Wired,
    /// Short-range licence-free personal links: Bluetooth LE, Wi-Fi Direct, Wi-Fi Aware.
    Proximity,
}

impl CarrierClass {
    /// Every class, in index order.
    pub const ALL: [Self; 6] = [
        Self::Internet,
        Self::Telephony,
        Self::LicenceFree,
        Self::Amateur,
        Self::Wired,
        Self::Proximity,
    ];

    /// The key used for this class in profile tables.
    #[must_use]
    pub const fn key(self) -> &'static str {
        match self {
            Self::Internet => "internet",
            Self::Telephony => "telephony",
            Self::LicenceFree => "licence-free",
            Self::Amateur => "amateur",
            Self::Wired => "wired",
            Self::Proximity => "proximity",
        }
    }

    /// Whether any law could permit encrypted payloads on this class. Amateur never does.
    #[must_use]
    pub const fn permits_encryption(self) -> bool {
        !matches!(self, Self::Amateur)
    }
}

/// Which directions the link can carry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Direction {
    /// Receive only, for example an RTL-SDR or a build without transmit support.
    RxOnly,
    /// Transmit only.
    TxOnly,
    /// Both, one at a time.
    HalfDuplex,
    /// Both at once.
    FullDuplex,
}

impl Direction {
    /// The hardware can transmit.
    #[must_use]
    pub const fn can_tx(self) -> bool {
        !matches!(self, Self::RxOnly)
    }

    /// The hardware can receive.
    #[must_use]
    pub const fn can_rx(self) -> bool {
        !matches!(self, Self::TxOnly)
    }
}

/// Who sets the frequency.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Tuning {
    /// Software sets and reads it.
    Software,
    /// A person turns the knob; software cannot read it.
    Operator,
    /// Fixed by the hardware or not applicable (wired, IP).
    Fixed,
}

/// Type approval of the transmitter as used.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Certification {
    /// A type-approved radio used as approved (Wi-Fi, BLE, a certified LoRa module).
    Certified,
    /// Legal only under an amateur licence.
    Amateur,
    /// Not type-approved (TX-capable SDR, homebrew).
    Unverified,
    /// Not a radio.
    NotApplicable,
}

/// How the capability fields are known.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Attestation {
    /// Queried from the device.
    Reported,
    /// Stated by the operator in configuration.
    Declared,
    /// Verified on air, for example by a co-located SDR.
    Measured,
}

/// The physical interface family, for display and for choosing drivers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum InterfaceKind {
    /// Onboard or USB Ethernet.
    Ethernet,
    /// Onboard Wi-Fi.
    Wifi,
    /// Onboard Bluetooth LE.
    Ble,
    /// A handheld, base station, TNC or reference node attached over USB, UART,
    /// Ethernet or BLE.
    AttachedRadio,
    /// In-process simulated medium for tests.
    Simulated,
    /// The internet backbone between gateways (the `backbone` driver).
    Backbone,
    /// Anything else.
    Other,
}

/// An inclusive frequency range in hertz.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct FrequencyRange {
    /// Lowest frequency.
    pub low_hz: u64,
    /// Highest frequency.
    pub high_hz: u64,
}

/// What a link can do. Returned by every driver for every link it brings up.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LinkCapabilities {
    /// Interface family.
    pub interface: InterfaceKind,
    /// Carrier class the link belongs to.
    pub carrier: CarrierClass,
    /// Directions the hardware supports.
    pub direction: Direction,
    /// Who sets the frequency.
    pub tuning: Tuning,
    /// Frequencies in use or tunable; empty for non-radio links.
    #[serde(default)]
    pub frequencies: Vec<FrequencyRange>,
    /// Largest frame the link carries, in bytes.
    pub mtu: usize,
    /// Nominal net bit rate, if known.
    #[serde(default)]
    pub bitrate_bps: Option<u64>,
    /// Type approval.
    pub certification: Certification,
    /// The driver can identify the station (callsign) on air as amateur rules require.
    pub station_id: bool,
    /// How these fields are known.
    pub attestation: Attestation,
    /// The far end is a leaf (a phone on the BLE leaf service): it originates and
    /// receives its own bundles, never relays, and does not run the router's contact
    /// protocol, so the node opens and keeps the contact for it.
    #[serde(default)]
    pub leaf: bool,
    /// Working slots the driver can move to besides the calling channel (slot 0), on
    /// the router's [`crate::forwarder::Action::Tune`]; 0 for one shared channel. See
    /// the router's "Calling channel and working slots".
    #[serde(default)]
    pub slots: u8,
    /// The most of any hour the link may spend transmitting, in permille, where the
    /// band it is on sets a limit (see [`srd_duty_cycle_permille`]) or the driver's
    /// configuration does. `None`: no limit known.
    #[serde(default)]
    pub duty_cycle_permille: Option<u16>,
    /// Segments the driver's own configuration gives this radio, used instead of the
    /// mode profile's frequency table, and the width of its signal.
    #[serde(default)]
    pub segments: crate::frequencies::RadioSegments,
}

/// The duty-cycle limit, in permille, of a licence-free transmitter on `hz` in the
/// 863-870 MHz short-range-device band, by the sub-bands of CEPT ERC Recommendation
/// 70-03 Annex 1 for non-specific devices without listen-before-talk: 1 % in 865-868.6
/// and 869.7-870 MHz, 10 % in 869.4-869.65 MHz, 0.1 % elsewhere in the band. `None`
/// outside 863-870 MHz, where this table says nothing. The power limit of each
/// sub-band is not checked here.
#[must_use]
pub fn srd_duty_cycle_permille(hz: u64) -> Option<u16> {
    const MHZ: u64 = 1_000_000;
    const KHZ: u64 = 1_000;
    if !(863 * MHZ..=870 * MHZ).contains(&hz) {
        return None;
    }
    Some(match hz {
        h if (865 * MHZ..868 * MHZ + 600 * KHZ).contains(&h) => 10,
        h if (869 * MHZ + 400 * KHZ..=869 * MHZ + 650 * KHZ).contains(&h) => 100,
        h if (869 * MHZ + 700 * KHZ..=870 * MHZ).contains(&h) => 10,
        _ => 1,
    })
}

impl LinkCapabilities {
    /// A full-duplex IP link (Ethernet or Wi-Fi LAN).
    #[must_use]
    pub fn ip_lan(interface: InterfaceKind) -> Self {
        Self {
            interface,
            carrier: CarrierClass::Internet,
            direction: Direction::FullDuplex,
            tuning: Tuning::Fixed,
            frequencies: Vec::new(),
            mtu: 1200,
            bitrate_bps: None,
            certification: Certification::Certified,
            station_id: false,
            attestation: Attestation::Reported,
            leaf: false,
            slots: 0,
            duty_cycle_permille: None,
            segments: Default::default(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::srd_duty_cycle_permille;

    #[test]
    fn the_868_band_has_its_sub_band_limits() {
        assert_eq!(srd_duty_cycle_permille(869_525_000), Some(100));
        assert_eq!(srd_duty_cycle_permille(868_100_000), Some(10));
        assert_eq!(srd_duty_cycle_permille(867_500_000), Some(10));
        assert_eq!(srd_duty_cycle_permille(869_000_000), Some(1));
        assert_eq!(srd_duty_cycle_permille(864_000_000), Some(1));
        assert_eq!(srd_duty_cycle_permille(869_850_000), Some(10));
        assert_eq!(srd_duty_cycle_permille(915_000_000), None);
        assert_eq!(srd_duty_cycle_permille(433_775_000), None);
    }
}
