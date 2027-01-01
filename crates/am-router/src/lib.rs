//! # am-router
//!
//! The live router for `am-node`: a `dtn-core` store-carry-forward engine behind the
//! host's [`Forwarder`](am_host::Forwarder) seam, registered as the forwarder kind `dtn`.
//!
//! - Every link the drivers bring up (Ethernet, Wi-Fi, ad-hoc Wi-Fi, BLE, attached
//!   radios, simulated media) carries the same router frames ([`wire`]).
//! - Peers find each other with `Ident`, open a contact with `Hello`s that carry a Bloom
//!   summary of what each side holds (summary-vector anti-entropy), and then offer each
//!   other, best first, what the other lacks. Every bundle is acknowledged hop by hop, so
//!   a copy is released only when the next node has it.
//! - Bundles and cancels are signed with the node key; a node id is the start of its
//!   public key, so every bundle proves its origin. Bad signatures are dropped.
//! - Lifetimes are per class, with shorter caps for fan-out (see [`RouterConfig`]).
//! - Held bundles are kept on disk in the state folder, so a restart loses nothing.
//!
//! See `docs/design/live-router.md`.

#![forbid(unsafe_code)]

pub mod linkstats;
mod payload;
pub mod radiolog;
pub mod router;
pub mod slots;
pub mod wire;

use std::collections::BTreeMap;
use std::sync::Arc;

use am_host::config::Enabled;
use am_host::driver::parse_config;
use am_host::message::MessageClass;
use am_host::{Forwarder, HostError, Registry};
use serde::{Deserialize, Serialize};

pub use router::Router;

/// Forwarding policy for unicast bundles (fan-out always uses its copy budget).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum PolicyKind {
    /// Every peer that lacks a bundle gets a copy. Best for small meshes.
    Epidemic,
    /// Binary spray-and-wait with `copies` tokens, renewed every `renew_copies_s`.
    #[default]
    SprayAndWait,
}

/// `[components.forwarder.config]` for `kind = "dtn"`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct RouterConfig {
    /// Unicast policy.
    #[serde(default)]
    pub policy: PolicyKind,
    /// Initial tokens for `spray-and-wait`.
    #[serde(default = "d_copies")]
    pub copies: u16,
    /// With `spray-and-wait`: a bundle still under way at this age, and at twice, four
    /// times, eight times it and so on, gets `copies` tokens again at every node that
    /// holds it (a gateway leaves this to the nodes around it). 0: never.
    #[serde(default = "d_renew")]
    pub renew_copies_s: u64,
    /// Copy budget of a fan-out (channel, role) bundle among non-members.
    #[serde(default = "d_fanout")]
    pub fanout_copies: u16,
    /// Open channels this node subscribes to (bundles to them are delivered here).
    #[serde(default)]
    pub channels: Vec<String>,
    /// Roles this node receives for (`role` destinations).
    #[serde(default)]
    pub roles: Vec<String>,
    /// Lifetime caps in seconds per class for unicast, overriding the class defaults
    /// (never longer than them). Keys are class names (`chat`, `sos`, ...).
    #[serde(default)]
    pub lifetime_s: BTreeMap<String, u32>,
    /// Lifetime caps in seconds per class for fan-out (channel, role, neighbourhood).
    /// Defaults: chat 6 h, bulletin 24 h, otherwise the class default.
    #[serde(default)]
    pub fanout_lifetime_s: BTreeMap<String, u32>,
    /// Most bundles held for forwarding.
    #[serde(default = "d_store")]
    pub store_limit: usize,
    /// Keep held bundles on disk across restarts.
    #[serde(default = "yes")]
    pub persist: bool,
    /// Seconds between refresh hellos on an open contact.
    #[serde(default = "d_refresh")]
    pub hello_refresh_s: u64,
    /// This node's key holds a responder credential (until credentials exist, the
    /// operator's say-so): responder classes keep their tier.
    #[serde(default)]
    pub credentialed: bool,
    /// Run as a leaf: send and receive own bundles only, carry nothing for others.
    #[serde(default)]
    pub leaf: bool,
    /// Whether this node is an internet gateway (a backbone "super node"). `"auto"`: it
    /// becomes one by itself once it has a radio, a position and a connection over the
    /// internet. `false`: never. `true`: also without a radio, to keep the shared person
    /// directory. Its hellos say so. It serves as one only while the backbone driver
    /// reports a working uplink and a published catalog record; until then its hellos
    /// also say it is out of service, and neighbours hand it no distant bundles.
    #[serde(default = "d_gateway")]
    pub gateway: Enabled,
    /// Where this node is, `[latitude, longitude]` in degrees. Gives its region for
    /// backbone routing (where the backbone delivers to, and the hint on replies); a
    /// gateway needs it to publish its record. Coarse is enough: the region is about
    /// 12,400 km².
    #[serde(default)]
    pub position: Option<[f64; 2]>,
    /// Size caps for messages on radio links (`[components.forwarder.config.radio_caps]`).
    #[serde(default)]
    pub radio_caps: RadioCaps,
    /// Most bundles sent to a neighbour in one go on a slow radio channel, answered with
    /// one ack (1 to 4; 1: each on its own). See "Batches on radio channels" in the
    /// router module.
    #[serde(default = "d_radio_batch")]
    pub radio_batch: u8,
    /// Most neighbours on a shared radio channel that one bundle is sent to in one frame
    /// (1 to 4; 1: each gets its own). See "One frame for several neighbours" in the
    /// router module.
    #[serde(default = "d_radio_receivers")]
    pub radio_receivers: u8,
}

/// Size caps for messages on licence-free and amateur links, so one big message does
/// not hold a slow shared channel for minutes, and this node's share of such a
/// channel. A message over the cap is not refused: it is held for a contact on a
/// carrier it fits (a LAN, Wi-Fi, the backbone, or a faster radio). SOS messages are
/// never capped or held, though their airtime counts towards the share.
///
/// The airtime caps count the estimated time on air (issue 77): the message, about 200
/// bytes of bundle fields and signature, every frame it is cut into for the link's MTU
/// with its headers and framing, and each frame's key-up.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct RadioCaps {
    /// Longest airtime one message may take at the link's bit rate, in seconds, in
    /// normal mode (0: no cap). Links that do not report a bit rate use `max_bytes`
    /// alone.
    #[serde(default = "d_airtime")]
    pub airtime_s: u32,
    /// The same in emergency mode, when longer messages are worth the channel time.
    #[serde(default = "d_emergency_airtime")]
    pub emergency_airtime_s: u32,
    /// Largest message in bytes in normal mode, whatever the bit rate (0: no cap).
    #[serde(default)]
    pub max_bytes: u32,
    /// The same in emergency mode (0: no cap).
    #[serde(default)]
    pub emergency_max_bytes: u32,
    /// Largest message in bytes on radio links that report no bit rate, where the
    /// airtime cap cannot be checked, in normal mode (0: no cap).
    #[serde(default = "d_unknown_rate_bytes")]
    pub unknown_rate_max_bytes: u32,
    /// The same in emergency mode.
    #[serde(default = "d_emergency_unknown_rate_bytes")]
    pub emergency_unknown_rate_max_bytes: u32,
    /// Most of any hour this node may spend transmitting on a shared radio channel, in
    /// permille, in normal mode (0: no limit). Beyond it only SOS bundles are offered
    /// there until the hour's airtime falls back under the share.
    #[serde(default = "d_share")]
    pub airtime_share_permille: u16,
    /// The same in emergency mode.
    #[serde(default = "d_emergency_share")]
    pub emergency_airtime_share_permille: u16,
}

impl Default for RadioCaps {
    fn default() -> Self {
        Self {
            airtime_s: d_airtime(),
            emergency_airtime_s: d_emergency_airtime(),
            max_bytes: 0,
            emergency_max_bytes: 0,
            unknown_rate_max_bytes: d_unknown_rate_bytes(),
            emergency_unknown_rate_max_bytes: d_emergency_unknown_rate_bytes(),
            airtime_share_permille: d_share(),
            emergency_airtime_share_permille: d_emergency_share(),
        }
    }
}

impl RadioCaps {
    /// The routing matrix that applies these caps.
    #[must_use]
    pub fn routing_matrix(&self) -> dtn_core::RoutingMatrix {
        use am_types::{CarrierClass, MeshMode, Priority};
        let mut m = dtn_core::RoutingMatrix::NEUTRAL;
        for (mode, air, bytes, unknown) in [
            (
                MeshMode::Normal,
                self.airtime_s,
                self.max_bytes,
                self.unknown_rate_max_bytes,
            ),
            (
                MeshMode::Emergency,
                self.emergency_airtime_s,
                self.emergency_max_bytes,
                self.emergency_unknown_rate_max_bytes,
            ),
        ] {
            for carrier in [CarrierClass::LicenceFree, CarrierClass::Amateur] {
                for tier in [Priority::Responder, Priority::Civilian] {
                    let r = m.rule_mut(mode, carrier, tier);
                    r.max_airtime_ms = air.saturating_mul(1000);
                    r.max_bytes = bytes;
                    r.max_bytes_unknown_rate = unknown;
                }
            }
        }
        m
    }
}

const fn d_airtime() -> u32 {
    60
}
const fn d_emergency_airtime() -> u32 {
    240
}
const fn d_unknown_rate_bytes() -> u32 {
    2048
}
const fn d_emergency_unknown_rate_bytes() -> u32 {
    4096
}
const fn d_share() -> u16 {
    250
}
const fn d_emergency_share() -> u16 {
    500
}

impl RadioCaps {
    /// This node's share of a shared radio channel in `mode`, permille (0: none).
    #[must_use]
    pub const fn share_permille(&self, mode: am_types::MeshMode) -> u16 {
        match mode {
            am_types::MeshMode::Normal => self.airtime_share_permille,
            am_types::MeshMode::Emergency => self.emergency_airtime_share_permille,
        }
    }
}

const fn d_copies() -> u16 {
    8
}
const fn d_renew() -> u64 {
    2 * 3600
}
const fn d_fanout() -> u16 {
    32
}
const fn d_store() -> usize {
    router::STORE
}
const fn d_gateway() -> Enabled {
    Enabled::Auto
}
fn d_refresh() -> u64 {
    30
}
const fn d_radio_receivers() -> u8 {
    4
}
const fn d_radio_batch() -> u8 {
    dtn_core::BATCH as u8
}
const fn yes() -> bool {
    true
}

impl Default for RouterConfig {
    fn default() -> Self {
        toml::from_str("").expect("defaults")
    }
}

/// Default fan-out lifetime cap for a class, in seconds (docs/design/fanout-delivery.md).
#[must_use]
pub const fn default_fanout_lifetime_s(c: MessageClass) -> u32 {
    match c {
        MessageClass::Chat => 6 * 3600,
        MessageClass::Bulletin | MessageClass::ResponderOps => 24 * 3600,
        other => other.default_lifetime_s(),
    }
}

impl RouterConfig {
    /// Check names and limits.
    ///
    /// # Errors
    /// [`HostError::Config`] naming the problem.
    pub fn validate(&self) -> Result<(), HostError> {
        for k in self.lifetime_s.keys().chain(self.fanout_lifetime_s.keys()) {
            if MessageClass::parse(k).is_none() {
                return Err(HostError::Config(format!(
                    "dtn: unknown message class '{k}' in lifetimes"
                )));
            }
        }
        // A gateway also joins the `gateway` role.
        let n = self.channels.len() + self.roles.len() + usize::from(self.gateway != Enabled::Off);
        if n > dtn_core::CHANNELS - 1 {
            return Err(HostError::Config(format!(
                "dtn: at most {} channels and roles together (one slot is the neighbourhood)",
                dtn_core::CHANNELS - 1
            )));
        }
        if self.store_limit == 0 || self.store_limit > router::STORE {
            return Err(HostError::Config(format!(
                "dtn: store_limit must be 1 to {}",
                router::STORE
            )));
        }
        if let Some([lat, lng]) = self.position {
            if !(-90.0..=90.0).contains(&lat) || !(-180.0..=180.0).contains(&lng) {
                return Err(HostError::Config(
                    "dtn: position is [latitude, longitude] in degrees".into(),
                ));
            }
        }
        if !(1..=dtn_core::BATCH).contains(&usize::from(self.radio_batch)) {
            return Err(HostError::Config(format!(
                "dtn: radio_batch must be 1 to {}",
                dtn_core::BATCH
            )));
        }
        if !(1..=wire::ALSO_MAX + 1).contains(&usize::from(self.radio_receivers)) {
            return Err(HostError::Config(format!(
                "dtn: radio_receivers must be 1 to {}",
                wire::ALSO_MAX + 1
            )));
        }
        if self.copies == 0 || self.fanout_copies == 0 {
            return Err(HostError::Config(
                "dtn: copy budgets must be at least 1".into(),
            ));
        }
        Ok(())
    }

    /// The lifetime cap for a class, in seconds.
    #[must_use]
    pub fn lifetime_cap_s(&self, class: MessageClass, fanout: bool) -> u32 {
        let (table, default) = if fanout {
            (&self.fanout_lifetime_s, default_fanout_lifetime_s(class))
        } else {
            (&self.lifetime_s, class.default_lifetime_s())
        };
        table
            .get(class.name())
            .copied()
            .unwrap_or(default)
            .min(class.default_lifetime_s())
    }
}

/// Register the `dtn` forwarder.
pub fn register(r: &mut Registry) {
    r.add_forwarder(
        "dtn",
        Arc::new(|c| {
            let cfg: RouterConfig = parse_config(c.config)?;
            cfg.validate()?;
            let key = am_host::identity::load_or_create(&c.state_dir)?;
            let dir = cfg.persist.then(|| c.state_dir.join("router"));
            Ok(Box::new(Router::new(key, cfg, dir)?) as Box<dyn Forwarder>)
        }),
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn config_defaults_and_caps() {
        let c = RouterConfig::default();
        assert_eq!(c.policy, PolicyKind::SprayAndWait);
        assert_eq!((c.copies, c.renew_copies_s), (8, 7200));
        assert_eq!(c.fanout_copies, 32);
        assert_eq!(c.lifetime_cap_s(MessageClass::Chat, true), 6 * 3600);
        assert_eq!(c.lifetime_cap_s(MessageClass::Chat, false), 7 * 24 * 3600);
        assert_eq!(
            c.lifetime_cap_s(MessageClass::ResponderOps, true),
            24 * 3600
        );
        let c: RouterConfig =
            toml::from_str("lifetime_s = { chat = 600, sos = 999999999 }").unwrap();
        assert_eq!(c.lifetime_cap_s(MessageClass::Chat, false), 600);
        // Never longer than the class allows.
        assert_eq!(c.lifetime_cap_s(MessageClass::Sos, false), 7 * 24 * 3600);
        assert_eq!(c.radio_caps, RadioCaps::default());
        let m = c.radio_caps.routing_matrix();
        let none = dtn_core::AirCost::NONE;
        let rule = |mode, tier| {
            m.rule(mode, am_types::CarrierClass::Amateur, tier)
                .size_cap(1_200, &none)
        };
        use am_types::{MeshMode, Priority};
        // 60 s at 1200 bit/s; four times that in an emergency; SOS never capped.
        assert_eq!(rule(MeshMode::Normal, Priority::Civilian), Some(9_000));
        assert_eq!(rule(MeshMode::Emergency, Priority::Civilian), Some(36_000));
        assert_eq!(rule(MeshMode::Normal, Priority::Sos), None);
        // A link with no known rate gets a byte cap.
        assert_eq!(
            m.rule(
                MeshMode::Normal,
                am_types::CarrierClass::Amateur,
                Priority::Civilian
            )
            .size_cap(0, &none),
            Some(2_048)
        );
        assert_eq!(c.radio_caps.share_permille(MeshMode::Normal), 250);
        assert_eq!(
            m.rule(
                MeshMode::Normal,
                am_types::CarrierClass::Wired,
                Priority::Civilian
            )
            .size_cap(1_200, &none),
            None
        );
        let bad: RouterConfig = toml::from_str("lifetime_s = { gossip = 1 }").unwrap();
        assert!(bad.validate().is_err());
    }
}
