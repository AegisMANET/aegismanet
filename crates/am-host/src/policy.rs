//! The legal envelope of a link, and admission of a message to a link.
//!
//! ```text
//! envelope = driver capabilities
//!          ∩ legal rules of the active mode profile (regional tables later: am-regulatory)
//!          ∩ operator licence (amateur mode: callsign and self-declaration)
//!          ∩ attended / automatic operation
//! ```
//!
//! The runtime checks every transmission against the envelope before a driver sees it,
//! whatever the forwarder asked for. Policies are pluggable so a region, a deployment or
//! an experiment can bring its own; none of them can be bypassed by a driver.

use am_types::ThirdPartyTraffic;
use serde::{Deserialize, Serialize};

use crate::caps::{CarrierClass, Certification, LinkCapabilities};
use crate::message::{MessageRecord, Protection};
use crate::profile::ModeProfile;

/// What a link may be used for right now.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct Envelope {
    /// May transmit on this link.
    pub may_transmit: bool,
    /// May receive on this link.
    pub may_receive: bool,
    /// Encrypted payloads may leave on it.
    pub allows_encrypted: bool,
    /// Public broadcasts (bulletins) may leave on it.
    pub allows_public_broadcast: bool,
    /// Which messages of people without a licence may leave on it. `always` on links that
    /// are not amateur; the operator's choice, with this node's emergency mode taken into
    /// account, on those that are.
    #[serde(default)]
    pub third_party: ThirdPartyTraffic,
    /// Every transmission must identify the station.
    pub station_id_required: bool,
    /// Unattended operation, and the link runs respond-only (issue 73): nothing to
    /// everyone and nothing unsolicited; only answers to stations that called this node.
    #[serde(default)]
    pub respond_only: bool,
    /// Duty-cycle cap in permille.
    pub duty_cycle_cap_permille: u16,
    /// Why anything is restricted, for the operator.
    pub reasons: Vec<String>,
}

/// Facts about the operator and the build that the policy needs.
#[derive(Debug, Clone, Copy)]
pub struct PolicyContext<'a> {
    /// Active profile.
    pub profile: &'a ModeProfile,
    /// Operator callsign, if any.
    pub callsign: Option<&'a str>,
    /// Attended operation, as the operator chose.
    pub attended: bool,
    /// The operator has declared a licence for `callsign` (amateur mode).
    pub licence_declared: bool,
    /// What this link does in unattended operation (issue 73).
    pub unattended: crate::config::UnattendedMode,
    /// Whether amateur links carry messages for people without a licence.
    pub third_party: ThirdPartyTraffic,
    /// The frequency ranges in use in the active profile.
    pub ranges: &'a crate::frequencies::AllowedRanges,
}

/// Computes envelopes and admits messages to links.
pub trait PolicyProvider: Send + Sync {
    /// Short name.
    fn kind(&self) -> &'static str;

    /// The envelope for a link with these capabilities.
    fn envelope(&self, ctx: &PolicyContext<'_>, caps: &LinkCapabilities) -> Envelope;

    /// Whether `msg` may leave on a link with envelope `env`.
    ///
    /// # Errors
    /// The reason it may not.
    fn admit(&self, env: &Envelope, msg: &MessageRecord) -> Result<(), String> {
        if !env.may_transmit {
            return Err("link may not transmit".into());
        }
        if msg.message.protection == Protection::Encrypted && !env.allows_encrypted {
            return Err("encrypted payloads are not allowed on this link".into());
        }
        if msg.message.class == crate::message::MessageClass::Bulletin
            && !env.allows_public_broadcast
        {
            return Err("public broadcasts are not allowed on this link".into());
        }
        let label = crate::message::effective_label(msg.label, &msg.message);
        if !env.third_party.carries(label, false) {
            return Err("this amateur link does not carry messages for people without a licence (Communications > Radio Policy)".into());
        }
        Ok(())
    }
}

/// The default policy: the profile's legal table, intersected with capabilities,
/// licence and operation (attended or not). Unknowns take the most restrictive reading.
#[derive(Debug, Default)]
pub struct BaselinePolicy;

impl PolicyProvider for BaselinePolicy {
    fn kind(&self) -> &'static str {
        "baseline"
    }

    fn envelope(&self, ctx: &PolicyContext<'_>, caps: &LinkCapabilities) -> Envelope {
        let rule = ctx.profile.legal_rule(caps.carrier);
        let mut reasons = Vec::new();
        let mut tx = caps.direction.can_tx();
        if !tx {
            reasons.push("hardware is receive-only".into());
        }
        if tx && !rule.permitted {
            tx = false;
            reasons.push(format!(
                "profile '{}' does not permit {} transmission",
                ctx.profile.id,
                caps.carrier.key()
            ));
        }
        let amateur =
            caps.carrier == CarrierClass::Amateur || caps.certification == Certification::Amateur;
        let needs_licence = rule.requires_licence || amateur;
        if tx && needs_licence {
            if ctx.callsign.is_none() {
                tx = false;
                reasons.push("amateur transmission needs an operator callsign".into());
            } else if !ctx.licence_declared {
                tx = false;
                reasons.push("amateur mode is off: no licence declaration".into());
            }
        }
        if tx
            && caps.certification == Certification::Unverified
            && caps.carrier != CarrierClass::Amateur
        {
            tx = false;
            reasons.push("unverified transmitters may only be used on amateur bands".into());
        }
        let mut respond_only = false;
        if tx && amateur && !ctx.attended {
            // Unattended operation: the link's unattended mode decides (issue 73).
            // Which ranges it may then use is checked below.
            match ctx.unattended {
                crate::config::UnattendedMode::Off => {
                    tx = false;
                    reasons.push(
                        "unattended operation, and this link's unattended setting is off".into(),
                    );
                }
                crate::config::UnattendedMode::RespondOnly => {
                    respond_only = true;
                    reasons.push("unattended operation: respond-only".into());
                }
                crate::config::UnattendedMode::Full => {}
            }
        }
        if tx && ctx.ranges.covers(caps, ctx.attended) == Some(false) {
            tx = false;
            let hz = caps.frequencies.first().map_or(0, |f| f.low_hz);
            #[allow(clippy::cast_precision_loss)] // for display
            let mhz = hz as f64 / 1e6;
            reasons.push(format!(
                "{mhz} MHz is not in a range switched on for {} (Communications > Frequencies){}",
                if amateur && !ctx.attended {
                    "unattended operation"
                } else {
                    "this mode"
                },
                if !amateur && ctx.ranges.region.is_none() {
                    "; no region is chosen there"
                } else {
                    ""
                }
            ));
        }
        if tx && amateur && !caps.station_id {
            tx = false;
            reasons.push("driver cannot identify the station on air".into());
        }
        let allows_encrypted =
            rule.allows_encrypted && caps.carrier.permits_encryption() && !amateur;
        Envelope {
            may_transmit: tx,
            may_receive: caps.direction.can_rx(),
            allows_encrypted,
            allows_public_broadcast: rule.allows_public_broadcast,
            third_party: match ctx.third_party {
                _ if !amateur => ThirdPartyTraffic::Always,
                // This node's own emergency opens its links to everyone's messages.
                ThirdPartyTraffic::Emergency
                    if ctx.profile.mesh_mode == crate::profile::MeshMode::Emergency =>
                {
                    ThirdPartyTraffic::Always
                }
                chosen => chosen,
            },
            station_id_required: amateur,
            respond_only: respond_only && tx,
            // The tighter of the profile's rule and what the link reports for its band.
            duty_cycle_cap_permille: caps
                .duty_cycle_permille
                .map_or(rule.duty_cycle_cap_permille, |d| {
                    d.min(rule.duty_cycle_cap_permille)
                }),
            reasons,
        }
    }
}

/// Listen-only: nothing transmits. For a listener or witness node, and for testing what
/// a node hears without putting anything on air.
#[derive(Debug, Default)]
pub struct ReceiveOnlyPolicy;

impl PolicyProvider for ReceiveOnlyPolicy {
    fn kind(&self) -> &'static str {
        "receive-only"
    }

    fn envelope(&self, _ctx: &PolicyContext<'_>, caps: &LinkCapabilities) -> Envelope {
        Envelope {
            may_transmit: false,
            may_receive: caps.direction.can_rx(),
            reasons: vec!["receive-only policy".into()],
            ..Envelope::default()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::caps::{Attestation, Direction, InterfaceKind, Tuning};
    use crate::profile::ProfileSet;

    fn handheld() -> LinkCapabilities {
        LinkCapabilities {
            interface: InterfaceKind::AttachedRadio,
            carrier: CarrierClass::Amateur,
            direction: Direction::HalfDuplex,
            tuning: Tuning::Operator,
            frequencies: vec![],
            mtu: 256,
            bitrate_bps: Some(1200),
            certification: Certification::Amateur,
            station_id: true,
            attestation: Attestation::Declared,
            leaf: false,
            slots: 0,
            duty_cycle_permille: None,
            segments: Default::default(),
        }
    }

    fn ctx<'a>(p: &'a ModeProfile, call: Option<&'a str>, build: bool) -> PolicyContext<'a> {
        let ranges = Box::leak(Box::new(crate::frequencies::AllowedRanges::new(
            p, None, None,
        )));
        PolicyContext {
            ranges,
            profile: p,
            callsign: call,
            attended: true,
            licence_declared: build,
            third_party: ThirdPartyTraffic::Emergency,
            unattended: crate::config::UnattendedMode::Off,
        }
    }

    #[test]
    fn amateur_needs_profile_callsign_and_build() {
        let set = ProfileSet::builtin();
        let free = set.get("unlicensed").unwrap();
        let ham = set.get("licensed").unwrap();
        let p = BaselinePolicy;
        assert!(
            !p.envelope(&ctx(free, Some("EA4XX"), true), &handheld())
                .may_transmit
        );
        assert!(!p.envelope(&ctx(ham, None, true), &handheld()).may_transmit);
        assert!(
            !p.envelope(&ctx(ham, Some("EA4XX"), false), &handheld())
                .may_transmit
        );
        let env = p.envelope(&ctx(ham, Some("EA4XX"), true), &handheld());
        assert!(env.may_transmit && !env.allows_encrypted && env.station_id_required);
        let mut away = ctx(ham, Some("EA4XX"), true);
        away.attended = false;
        assert!(!p.envelope(&away, &handheld()).may_transmit);
        // Unattended operation: the link's unattended mode decides (issue 73).
        away.unattended = crate::config::UnattendedMode::RespondOnly;
        let env = p.envelope(&away, &handheld());
        assert!(env.may_transmit && env.respond_only, "{env:?}");
        away.unattended = crate::config::UnattendedMode::Full;
        let env = p.envelope(&away, &handheld());
        assert!(env.may_transmit && !env.respond_only, "{env:?}");
    }

    #[test]
    fn the_frequency_table_decides_where_a_radio_transmits() {
        let set = ProfileSet::builtin();
        let ham = set.get("licensed").unwrap();
        let on = |hz: u64| {
            let mut c = handheld();
            c.frequencies = vec![crate::caps::FrequencyRange {
                low_hz: hz,
                high_hz: hz,
            }];
            c
        };
        let mut x = ctx(ham, Some("EA4XX"), true);
        x.unattended = crate::config::UnattendedMode::Full;
        let p = BaselinePolicy;
        assert!(p.envelope(&x, &on(144_937_500)).may_transmit);
        assert!(p.envelope(&x, &on(7_050_000)).may_transmit);
        let env = p.envelope(&x, &on(146_520_000));
        assert!(!env.may_transmit && env.reasons[0].contains("146.52 MHz"));
        // Unattended: only ranges marked for it, HF included.
        x.attended = false;
        assert!(p.envelope(&x, &on(14_105_000)).may_transmit);
        assert!(!p.envelope(&x, &on(7_050_000)).may_transmit);
        // The driver's own segments replace the table.
        let mut own = on(146_520_000);
        own.segments.allowed = vec![crate::caps::FrequencyRange {
            low_hz: 144_000_000,
            high_hz: 148_000_000,
        }];
        assert!(p.envelope(&x, &own).may_transmit);
    }

    #[test]
    fn other_peoples_messages_follow_the_operators_choice() {
        use crate::message::{Destination, MessageClass, MessageId, OriginLabel, Submission};
        let set = ProfileSet::builtin();
        let msg = |label, class| MessageRecord {
            id: MessageId([0; 16]),
            seq: 0,
            flow: crate::message::Flow::Outbound,
            source_node: String::new(),
            owner: None,
            sender_name: None,
            from_person: None,
            message: Submission {
                class,
                priority: None,
                destination: Destination::Neighbourhood { hops: 1 },
                lifetime_s: None,
                protection: Protection::Signed,
                content_type: "text/plain".into(),
                body: "hi".into(),
                region: None,
            },
            label,
            created_ms: 0,
            updated_ms: 0,
            state: crate::message::Lifecycle::Queued,
        };
        let chat = msg(OriginLabel::Unlabelled, MessageClass::Chat);
        let sos = msg(OriginLabel::Unlabelled, MessageClass::Sos);
        let ham = msg(OriginLabel::Amateur, MessageClass::Chat);
        let mut directory = chat.clone();
        directory.message.content_type = crate::dirmsg::CONTENT_TYPE.into();
        let p = BaselinePolicy;
        let sent = |profile, choice, m: &MessageRecord| {
            let mut c = ctx(set.get(profile).unwrap(), Some("N0CALL"), true);
            c.third_party = choice;
            p.admit(&p.envelope(&c, &handheld()), m).is_ok()
        };
        use ThirdPartyTraffic as T;
        assert!(!sent("licensed", T::Emergency, &chat));
        assert!(sent("licensed", T::Emergency, &sos));
        assert!(sent("licensed-emergency", T::Emergency, &chat));
        assert!(sent("licensed", T::Always, &chat));
        assert!(!sent("licensed-emergency", T::Never, &sos));
        for m in [&ham, &directory] {
            assert!(sent("licensed", T::Never, m));
        }
        let lan = p.envelope(
            &ctx(set.get("licensed").unwrap(), None, false),
            &LinkCapabilities::ip_lan(InterfaceKind::Ethernet),
        );
        assert!(p.admit(&lan, &chat).is_ok());
    }

    #[test]
    fn lan_open_under_unlicensed() {
        let set = ProfileSet::builtin();
        let env = BaselinePolicy.envelope(
            &ctx(set.get("unlicensed").unwrap(), None, false),
            &LinkCapabilities::ip_lan(InterfaceKind::Ethernet),
        );
        assert!(env.may_transmit && env.allows_encrypted && env.reasons.is_empty());
    }

    #[test]
    fn receive_only_never_transmits() {
        let set = ProfileSet::builtin();
        let env = ReceiveOnlyPolicy.envelope(
            &ctx(set.get("unlicensed").unwrap(), None, false),
            &LinkCapabilities::ip_lan(InterfaceKind::Wifi),
        );
        assert!(!env.may_transmit && env.may_receive);
    }
}
