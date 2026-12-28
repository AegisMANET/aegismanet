//! The legal envelope of a link, and admission of a bundle to a link.
//!
//! Admission is a hard filter that runs before any forwarding policy is consulted, so no
//! policy (baseline or otherwise) can make the engine send what the law forbids on that
//! link. Regional band, power and duty-cycle tables will come from the planned
//! `am-regulatory` crate; here the engine receives the duty cycle already resolved in the
//! [`LinkProfile`].
//!
//! The rules themselves are data: a [`LegalMatrix`] holds one [`LegalRule`] per mesh
//! mode and carrier class, so a deployment, region or mode is a different table, not
//! different code. A mode switch (for example to emergency provisions) selects other
//! rows. The matrix states what the law permits; it is separate from routing
//! preferences ([`crate::profile::RoutingMatrix`]) so that no routing configuration
//! can widen it.

use am_types::{CarrierClass, MeshMode, MessageClass, OriginLabel, Protection, ThirdPartyTraffic};

/// What the law permits on one carrier class in one mesh mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct LegalRule {
    /// The carrier may be used at all.
    pub permitted: bool,
    /// Both ends must hold an amateur licence.
    pub requires_licence: bool,
    /// Payloads encrypted to obscure their meaning may cross it.
    pub allows_encrypted: bool,
    /// One-way public broadcasts (bulletins) may cross it.
    pub allows_public_broadcast: bool,
    /// Duty-cycle cap in permille, on top of what the link reports (1000 = none).
    pub duty_cycle_cap_permille: u16,
}

impl LegalRule {
    /// Licence-free, unrestricted content.
    pub const OPEN: Self = Self {
        permitted: true,
        requires_licence: false,
        allows_encrypted: true,
        allows_public_broadcast: true,
        duty_cycle_cap_permille: 1000,
    };
}

/// The legal rules for every mesh mode and carrier class. Indexed `[mode][carrier]`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct LegalMatrix {
    /// Rules per mode (`MeshMode as usize`), then per carrier class index.
    pub rules: [[LegalRule; CarrierClass::COUNT]; 2],
}

impl LegalMatrix {
    /// The baseline rules used until regional tables arrive from `am-regulatory`:
    /// amateur links need licences at both ends and carry no encryption (US 47 CFR
    /// 97.113(a)(4) and equivalents) and no public broadcasts outside emergencies
    /// (97.113(b); to be confirmed per country); every other class is open.
    pub const BASELINE: Self = {
        let amateur_normal = LegalRule {
            permitted: true,
            requires_licence: true,
            allows_encrypted: false,
            allows_public_broadcast: false,
            duty_cycle_cap_permille: 1000,
        };
        let amateur_emergency = LegalRule {
            allows_public_broadcast: true,
            ..amateur_normal
        };
        let mut normal = [LegalRule::OPEN; CarrierClass::COUNT];
        let mut emergency = [LegalRule::OPEN; CarrierClass::COUNT];
        normal[CarrierClass::Amateur.index()] = amateur_normal;
        emergency[CarrierClass::Amateur.index()] = amateur_emergency;
        Self {
            rules: [normal, emergency],
        }
    };

    /// The rule for `carrier` in `mode`.
    #[must_use]
    pub fn rule(&self, mode: MeshMode, carrier: CarrierClass) -> &LegalRule {
        &self.rules[mode as usize][carrier.index()]
    }

    /// Mutable rule, for building a deployment's table.
    pub fn rule_mut(&mut self, mode: MeshMode, carrier: CarrierClass) -> &mut LegalRule {
        &mut self.rules[mode as usize][carrier.index()]
    }
}

impl Default for LegalMatrix {
    fn default() -> Self {
        Self::BASELINE
    }
}

use crate::bundle::BundleMeta;

/// What a node declares about itself in its hello: licence and role.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct RegProfile {
    /// Holds (self-declared) an amateur licence and was built with the `amateur` profile.
    pub amateur_licensed: bool,
    /// Acts as a Mode 2 bridge: may decrypt bridge-encrypted bundles to signed-only
    /// before an amateur hop.
    pub bridge: bool,
    /// Current mesh mode at this node.
    pub mode: MeshMode,
    /// Whether this node's amateur links carry messages for people without a licence.
    /// Local: not in a hello, and only the sender's own choice is applied.
    #[cfg_attr(feature = "serde", serde(default))]
    pub third_party: ThirdPartyTraffic,
}

/// What the link layer reports about a link: carrier, rate, and the regional duty cycle
/// already resolved for the band in use.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct LinkProfile {
    /// Carrier class.
    pub carrier: CarrierClass,
    /// Net bit rate.
    pub bitrate_bps: u32,
    /// Duty-cycle limit in permille (1000 = no limit).
    pub duty_cycle_permille: u16,
    /// What a bundle costs on the link beyond its body's bits, for the airtime caps
    /// (issue 77).
    #[cfg_attr(feature = "serde", serde(default))]
    pub air: crate::profile::AirCost,
}

impl LinkProfile {
    /// Bit rate from which a link is not slow.
    pub const FAST_BPS: u32 = 250_000;

    /// Airtime matters on this link: under [`LinkProfile::FAST_BPS`], or a long-range
    /// radio link that does not say how fast it is.
    #[must_use]
    pub const fn is_slow(&self) -> bool {
        if self.bitrate_bps == 0 {
            matches!(
                self.carrier,
                CarrierClass::LicenceFree | CarrierClass::Amateur | CarrierClass::Telephony
            )
        } else {
            self.bitrate_bps < Self::FAST_BPS
        }
    }
}

/// The legal envelope: link capabilities ∩ regulatory region ∩ licence profile ∩ mesh mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub struct Envelope {
    /// Carrier class of the link.
    pub carrier: CarrierClass,
    /// Whether this node may transmit on the link at all.
    pub usable: bool,
    /// Whether payloads encrypted to obscure meaning may cross it.
    pub allows_encrypted: bool,
    /// Whether one-way public broadcasts (bulletins) may cross it.
    pub allows_public_broadcast: bool,
    /// Duty-cycle limit in permille.
    pub duty_cycle_permille: u16,
    /// At least one end is a Mode 2 bridge.
    pub bridge_at_either_end: bool,
}

impl Envelope {
    /// What some link in a set of parallel links to one peer permits: the capability
    /// that routing protocols learn from. Admission always uses the single link's own
    /// envelope, never a union.
    #[must_use]
    pub fn union(&self, other: &Self) -> Self {
        let ok = |e: &Self, f: bool| e.usable && f;
        Self {
            carrier: self.carrier,
            usable: self.usable || other.usable,
            allows_encrypted: ok(self, self.allows_encrypted) || ok(other, other.allows_encrypted),
            allows_public_broadcast: ok(self, self.allows_public_broadcast)
                || ok(other, other.allows_public_broadcast),
            duty_cycle_permille: self.duty_cycle_permille.max(other.duty_cycle_permille),
            bridge_at_either_end: self.bridge_at_either_end || other.bridge_at_either_end,
        }
    }
}

/// Compute the envelope for a link between `local` and `peer` under the baseline
/// rules ([`LegalMatrix::BASELINE`]).
#[must_use]
pub fn envelope(link: &LinkProfile, local: &RegProfile, peer: &RegProfile) -> Envelope {
    envelope_in(&LegalMatrix::BASELINE, link, local, peer)
}

/// Compute the envelope for a link between `local` and `peer` under `legal`, using the
/// rule for the sender's current mode.
#[must_use]
pub fn envelope_in(
    legal: &LegalMatrix,
    link: &LinkProfile,
    local: &RegProfile,
    peer: &RegProfile,
) -> Envelope {
    let rule = legal.rule(local.mode, link.carrier);
    let licensed = local.amateur_licensed && peer.amateur_licensed;
    Envelope {
        carrier: link.carrier,
        usable: rule.permitted && (!rule.requires_licence || licensed),
        // Never more than the carrier class itself permits, whatever the table says.
        allows_encrypted: rule.allows_encrypted && link.carrier.permits_encryption(),
        allows_public_broadcast: rule.allows_public_broadcast,
        duty_cycle_permille: link.duty_cycle_permille.min(rule.duty_cycle_cap_permille),
        bridge_at_either_end: local.bridge || peer.bridge,
    }
}

/// Whether a bundle with `protection` can ever cross this link in some direction:
/// the per-state contact graph that law-aware routing learns over.
#[must_use]
pub fn carries(env: &Envelope, protection: Protection) -> bool {
    env.usable
        && match protection {
            Protection::SignedOnly => true,
            Protection::BridgeEncrypted => env.allows_encrypted || env.bridge_at_either_end,
            Protection::EndToEnd => env.allows_encrypted,
        }
}

/// Why a bundle may not cross a link.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub enum Refusal {
    /// The link is not usable by this pair of nodes (for example, unlicensed amateur).
    LinkUnusable,
    /// End-to-end encrypted bundle on a link that forbids encryption.
    EncryptedOnPlaintextLink,
    /// Bridge-encrypted bundle on a plaintext link at a node that is not a bridge.
    NeedsBridge,
    /// Public broadcast class on a link that forbids broadcasting.
    BroadcastForbidden,
    /// Written by someone without a licence, on an amateur link whose operator does not
    /// carry such messages now.
    ThirdParty,
}

/// Outcome of the admission check.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub enum Admission {
    /// May be sent as is.
    Allowed,
    /// May be sent after this bridge decrypts it to signed-only (Mode 2).
    AllowedAsPlaintext,
    /// Must not be sent on this link.
    Refused(Refusal),
}

impl Admission {
    /// Whether sending is permitted in some form.
    #[must_use]
    pub fn is_allowed(self) -> bool {
        !matches!(self, Self::Refused(_))
    }
}

/// Decide whether `bundle` may cross a link with envelope `env`, sent by `local`.
#[must_use]
pub fn admit(bundle: &BundleMeta, env: &Envelope, local: &RegProfile) -> Admission {
    if !env.usable {
        return Admission::Refused(Refusal::LinkUnusable);
    }
    if matches!(bundle.class, MessageClass::Bulletin) && !env.allows_public_broadcast {
        return Admission::Refused(Refusal::BroadcastForbidden);
    }
    if matches!(env.carrier, CarrierClass::Amateur) {
        let label = match bundle.label {
            OriginLabel::Unlabelled if bundle.class.is_emergency() => OriginLabel::Emergency,
            l => l,
        };
        let emergency = matches!(local.mode, MeshMode::Emergency);
        if !local.third_party.carries(label, emergency) {
            return Admission::Refused(Refusal::ThirdParty);
        }
    }
    match (bundle.protection, env.allows_encrypted) {
        (Protection::SignedOnly, _) | (_, true) => Admission::Allowed,
        (Protection::EndToEnd, false) => Admission::Refused(Refusal::EncryptedOnPlaintextLink),
        (Protection::BridgeEncrypted, false) if local.bridge => Admission::AllowedAsPlaintext,
        (Protection::BridgeEncrypted, false) => Admission::Refused(Refusal::NeedsBridge),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bundle::{BundleId, Destination};
    use am_types::{NodeId, Priority, Timestamp};

    fn bundle(protection: Protection, class: MessageClass) -> BundleMeta {
        BundleMeta {
            id: BundleId {
                src: NodeId::from_index(1),
                seq: 0,
            },
            dst: Destination::Node(NodeId::from_index(2)),
            class,
            tier: Priority::Civilian,
            protection,
            created: Timestamp(0),
            lifetime_ms: 1000,
            size: 100,
            copies: 1,
            hops: 0,
            hop_limit: 0,
            region: None,
            backboned: false,
            auth: crate::bundle::Auth::Signed,
            label: OriginLabel::Amateur,
        }
    }

    const HAM: LinkProfile = LinkProfile {
        carrier: CarrierClass::Amateur,
        bitrate_bps: 1200,
        duty_cycle_permille: 1000,
        air: crate::profile::AirCost::NONE,
    };
    const LICENSED: RegProfile = RegProfile {
        amateur_licensed: true,
        bridge: false,
        mode: MeshMode::Normal,
        third_party: ThirdPartyTraffic::Emergency,
    };

    #[test]
    fn end_to_end_never_crosses_amateur() {
        let env = envelope(&HAM, &LICENSED, &LICENSED);
        let b = bundle(Protection::EndToEnd, MessageClass::Chat);
        assert_eq!(
            admit(&b, &env, &LICENSED),
            Admission::Refused(Refusal::EncryptedOnPlaintextLink)
        );
        let bridge = RegProfile {
            bridge: true,
            ..LICENSED
        };
        assert!(
            !admit(&b, &env, &bridge).is_allowed(),
            "Mode 1 is never downgraded"
        );
    }

    #[test]
    fn bridge_encrypted_needs_bridge_on_amateur() {
        let env = envelope(&HAM, &LICENSED, &LICENSED);
        let b = bundle(Protection::BridgeEncrypted, MessageClass::Chat);
        assert_eq!(
            admit(&b, &env, &LICENSED),
            Admission::Refused(Refusal::NeedsBridge)
        );
        let bridge = RegProfile {
            bridge: true,
            ..LICENSED
        };
        assert_eq!(admit(&b, &env, &bridge), Admission::AllowedAsPlaintext);
    }

    #[test]
    fn unlicensed_peer_makes_amateur_unusable() {
        let env = envelope(&HAM, &LICENSED, &RegProfile::default());
        let b = bundle(Protection::SignedOnly, MessageClass::Sos);
        assert_eq!(
            admit(&b, &env, &LICENSED),
            Admission::Refused(Refusal::LinkUnusable)
        );
    }

    #[test]
    fn bulletins_on_amateur_only_in_emergency() {
        let b = bundle(Protection::SignedOnly, MessageClass::Bulletin);
        let env = envelope(&HAM, &LICENSED, &LICENSED);
        assert!(!admit(&b, &env, &LICENSED).is_allowed());
        let emerg = RegProfile {
            mode: MeshMode::Emergency,
            ..LICENSED
        };
        let env = envelope(&HAM, &emerg, &LICENSED);
        assert!(admit(&b, &env, &emerg).is_allowed());
    }

    #[test]
    fn amateur_links_carry_other_peoples_messages_as_the_operator_chose() {
        let with = |label, class| BundleMeta {
            label,
            ..bundle(Protection::SignedOnly, class)
        };
        let chat = with(OriginLabel::Unlabelled, MessageClass::Chat);
        let refused = Admission::Refused(Refusal::ThirdParty);
        let sent = |b: &BundleMeta, by: RegProfile| admit(b, &envelope(&HAM, &by, &LICENSED), &by);
        // The default: nothing for others on an ordinary day, except emergency traffic.
        assert_eq!(sent(&chat, LICENSED), refused);
        for b in [
            with(OriginLabel::Amateur, MessageClass::Chat),
            with(OriginLabel::Service, MessageClass::Reunification),
            with(OriginLabel::Emergency, MessageClass::Chat),
            with(OriginLabel::Unlabelled, MessageClass::Sos),
            with(OriginLabel::Unlabelled, MessageClass::Triage),
        ] {
            assert_eq!(sent(&b, LICENSED), Admission::Allowed, "{b:?}");
        }
        // This node's own emergency opens its links, whatever the label.
        let emergency = RegProfile {
            mode: MeshMode::Emergency,
            ..LICENSED
        };
        assert_eq!(sent(&chat, emergency), Admission::Allowed);
        let always = RegProfile {
            third_party: ThirdPartyTraffic::Always,
            ..LICENSED
        };
        assert_eq!(sent(&chat, always), Admission::Allowed);
        let never = RegProfile {
            third_party: ThirdPartyTraffic::Never,
            ..emergency
        };
        let sos = with(OriginLabel::Unlabelled, MessageClass::Sos);
        assert_eq!(sent(&sos, never), refused);
        // Other carriers take everything.
        let lf = LinkProfile {
            carrier: CarrierClass::LicenceFree,
            ..HAM
        };
        assert!(admit(&chat, &envelope(&lf, &never, &never), &never).is_allowed());
    }

    #[test]
    fn baseline_matrix_matches_the_rules_in_code_and_can_be_tightened() {
        let mut m = LegalMatrix::BASELINE;
        let lf = LinkProfile {
            carrier: CarrierClass::LicenceFree,
            bitrate_bps: 5000,
            duty_cycle_permille: 10,
            air: crate::profile::AirCost::NONE,
        };
        let open = RegProfile::default();
        assert_eq!(
            envelope_in(&m, &lf, &open, &open),
            envelope(&lf, &open, &open)
        );
        // A deployment where licence-free radio is off in normal mode.
        m.rule_mut(MeshMode::Normal, CarrierClass::LicenceFree)
            .permitted = false;
        assert!(!envelope_in(&m, &lf, &open, &open).usable);
        let emerg = RegProfile {
            mode: MeshMode::Emergency,
            ..open
        };
        assert!(envelope_in(&m, &lf, &emerg, &open).usable);
        // A table cannot permit encryption where the carrier class forbids it.
        m.rule_mut(MeshMode::Normal, CarrierClass::Amateur)
            .allows_encrypted = true;
        assert!(!envelope_in(&m, &HAM, &LICENSED, &LICENSED).allows_encrypted);
    }
}
