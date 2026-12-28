//! Per-message records, counters, and the run summary written to result files.

use std::collections::BTreeMap;

use am_types::{Priority, Protection};
use serde::Serialize;

use crate::config::{LawMode, Scenario};

/// One originated message.
#[derive(Debug, Clone, Copy)]
pub struct Msg {
    /// Creation time (ms).
    pub created_ms: u64,
    /// Tier after clamping.
    pub tier: Priority,
    /// Protection.
    pub protection: Protection,
    /// First delivery time (ms).
    pub delivered_ms: Option<u64>,
    /// Hops of the first delivered copy.
    pub hops: u8,
    /// The first delivered copy crossed at least one hop the law forbids.
    pub illegal_path: bool,
    /// The first delivered copy crossed at least one internet (backbone) hop.
    pub via_backbone: bool,
    /// Source and destination have different home regions.
    pub cross: bool,
    /// Neither end is an adversary (only these count in delivery statistics).
    pub honest: bool,
    /// Injected by an adversary.
    pub attack: bool,
    /// The destination left for good (departed, or a flat battery never recharged)
    /// before the message reached it and before it expired.
    pub dst_left: bool,
    /// The destination was relocated (see `config::Relocate`) before the message
    /// reached it and before it expired.
    pub dst_moved: bool,
}

/// One message sent to the channel.
#[derive(Debug, Clone)]
pub struct FanMsg {
    /// Creation time (ms).
    pub created_ms: u64,
    /// Lifetime (ms).
    pub lifetime_ms: u64,
    /// Members other than the sender.
    pub audience: u32,
    /// Times (ms) at which members received it, in order.
    pub reached_ms: Vec<u64>,
    /// When the sender cancelled it, if it did.
    pub cancelled_ms: Option<u64>,
}

/// Reach and cost of channel traffic.
#[derive(Debug, Clone, Default, Serialize)]
pub struct Fanout {
    /// Channel messages sent.
    pub created: u64,
    /// Mean members per message (excluding the sender).
    pub audience_mean: f64,
    /// Mean fraction of the audience reached.
    pub reach_mean: f64,
    /// Fraction of messages that reached at least half the audience.
    pub reached_half: f64,
    /// Fraction that reached at least 90 %.
    pub reached_90: f64,
    /// Median time to reach half the audience, over messages that did (s).
    pub t50_median_s: f64,
    /// Median time to reach 90 %, over messages that did (s).
    pub t90_median_s: f64,
    /// Mean fraction of the audience reached within one hour.
    pub reach_1h: f64,
    /// Mean fraction reached within six hours.
    pub reach_6h: f64,
    /// Member deliveries after the sender cancelled, per cancelled message.
    pub after_cancel_mean: f64,
    /// Transmissions of channel bundles.
    pub transmissions: u64,
    /// Transmissions per member reached.
    pub tx_per_reach: f64,
    /// Bytes of channel bundles sent, with frame headers.
    pub data_bytes: u64,
    /// Store occupancy by channel bundles, in copy-hours.
    pub copy_hours: f64,
    /// Channel copies still held at the end of the run.
    pub copies_at_end: u64,
}

impl Fanout {
    fn from(msgs: &[FanMsg], c: &Counters) -> Option<Self> {
        if msgs.is_empty() {
            return None;
        }
        let n = msgs.len() as f64;
        let mut f = Self {
            created: msgs.len() as u64,
            transmissions: c.channel_transmissions,
            data_bytes: c.channel_data_bytes,
            copy_hours: c.channel_copy_minutes as f64 / 60.0,
            copies_at_end: c.channel_copies_at_end,
            ..Self::default()
        };
        let (mut t50, mut t90) = (Vec::new(), Vec::new());
        let (mut reached, mut cancelled, mut late) = (0u64, 0u64, 0u64);
        for m in msgs {
            let a = f64::from(m.audience.max(1));
            f.audience_mean += f64::from(m.audience) / n;
            let r = m.reached_ms.len();
            reached += r as u64;
            f.reach_mean += r as f64 / a / n;
            let within = |s: u64| {
                m.reached_ms
                    .iter()
                    .filter(|&&t| t - m.created_ms <= s * 1000)
                    .count() as f64
            };
            f.reach_1h += within(3600) / a / n;
            f.reach_6h += within(6 * 3600) / a / n;
            let half = (m.audience as usize).div_ceil(2).max(1);
            let ninety = ((f64::from(m.audience) * 0.9).ceil() as usize).max(1);
            if m.audience > 0 && r >= half {
                f.reached_half += 1.0 / n;
                t50.push((m.reached_ms[half - 1] - m.created_ms) as f64 / 1000.0);
            }
            if m.audience > 0 && r >= ninety {
                f.reached_90 += 1.0 / n;
                t90.push((m.reached_ms[ninety - 1] - m.created_ms) as f64 / 1000.0);
            }
            if let Some(cx) = m.cancelled_ms {
                cancelled += 1;
                late += m.reached_ms.iter().filter(|&&t| t > cx).count() as u64;
            }
        }
        t50.sort_by(f64::total_cmp);
        t90.sort_by(f64::total_cmp);
        if !t50.is_empty() {
            f.t50_median_s = quantile(&t50, 0.5);
        }
        if !t90.is_empty() {
            f.t90_median_s = quantile(&t90, 0.5);
        }
        if cancelled > 0 {
            f.after_cancel_mean = late as f64 / cancelled as f64;
        }
        if reached > 0 {
            f.tx_per_reach = f.transmissions as f64 / reached as f64;
        }
        Some(f)
    }
}

/// Event counters.
#[derive(Debug, Clone, Default, Serialize)]
pub struct Counters {
    /// Contacts that came up.
    pub contacts: u64,
    /// Contacts refused because a node had no free peer slot.
    pub contacts_refused: u64,
    /// Completed bundle transmissions.
    pub transmissions: u64,
    /// Of those, transmissions to or from a handset.
    pub handset_transmissions: u64,
    /// Bundle bytes sent, including frame headers.
    pub data_bytes: u64,
    /// Hello bytes sent.
    pub control_bytes: u64,
    /// Of those, delivery receipts.
    pub receipt_bytes: u64,
    /// Hello broadcasts sent.
    #[serde(default)]
    pub hellos: u64,
    /// Bundle transmissions over internet (backbone) links.
    pub backbone_transmissions: u64,
    /// Bundle bytes over internet links, including frame headers.
    pub backbone_data_bytes: u64,
    /// Catalog reconciliation and record bytes between gateways.
    pub catalog_sync_bytes: u64,
    /// Gateway records a catalog replica refused.
    pub catalog_refused: u64,
    /// With `[backbone.split]`: seconds from the end of the cut (or the start) until
    /// every gateway with an uplink held a record of every other; `None`: never.
    #[serde(default)]
    pub backbone_heal_s: Option<u64>,
    /// With `[backbone.split]`: minutes after that point with the backbone not one.
    #[serde(default)]
    pub backbone_split_minutes: u64,
    /// Backbone beacon frames sent over radio.
    #[serde(default)]
    pub beacons_sent: u64,
    /// Bytes of those frames, including the router frame header.
    #[serde(default)]
    pub beacon_bytes: u64,
    /// Beacons that showed a gateway a split and made it dial.
    #[serde(default)]
    pub beacon_splits_seen: u64,
    /// With `[discovery]`: discovery beacons sent.
    #[serde(default)]
    pub disc_beacons: u64,
    /// Their bytes.
    #[serde(default)]
    pub disc_beacon_bytes: u64,
    /// Their airtime in milliseconds.
    #[serde(default)]
    pub disc_beacon_airtime_ms: u64,
    /// Beacons skipped because the node had sent another frame within the interval.
    #[serde(default)]
    pub disc_suppressed: u64,
    /// Beacons that had to wait for the duty-cycle budget.
    #[serde(default)]
    pub disc_waits: u64,
    /// Beacon airtime as a share of fitted radio time (nodes x radios x duration).
    #[serde(default)]
    pub disc_airtime_share: f64,
    /// Pairs in range that found each other.
    #[serde(default)]
    pub disc_found: u64,
    /// Of those, found by overhearing a frame other than a beacon.
    #[serde(default)]
    pub disc_found_overheard: u64,
    /// Pairs that were in range but parted before either heard the other.
    #[serde(default)]
    pub disc_missed: u64,
    /// Seconds those pairs spent in range.
    #[serde(default)]
    pub disc_missed_s: u64,
    /// Discovery latency in seconds: mean, median, 90th percentile.
    #[serde(default)]
    pub disc_latency_s: Option<[f64; 3]>,
    /// Lazy radios: heard neighbours with no exchange opened (nothing to say).
    #[serde(default)]
    pub disc_declined: u64,
    /// Lazy radios: exchanges opened because a hint or own store named the peer.
    #[serde(default)]
    pub disc_hint_opens: u64,
    /// Lazy radios: exchanges closed once both sides had nothing more to send.
    #[serde(default)]
    pub disc_closes: u64,
    /// With `[air]`: data frames lost to another sender near the receiver.
    #[serde(default)]
    pub ch_collisions: u64,
    /// Data frames lost because the receiver was sending or on another channel.
    #[serde(default)]
    pub ch_deaf: u64,
    /// Beacon receptions lost to collisions.
    #[serde(default)]
    pub ch_beacon_collisions: u64,
    /// Beacon receptions missed by listeners that were sending or on a slot.
    #[serde(default)]
    pub ch_beacon_deaf: u64,
    /// Frames (data and beacons) that waited for a busy channel or node.
    #[serde(default)]
    pub ch_waits: u64,
    /// QSY requests sent on the calling channel.
    #[serde(default)]
    pub ch_qsy: u64,
    /// Airtime on calling channels (beacons, hellos, QSY, and data with no slots), ms.
    #[serde(default)]
    pub ch_calling_airtime_ms: u64,
    /// Airtime on working slots, ms.
    #[serde(default)]
    pub ch_slot_airtime_ms: u64,
    /// Per radio (scenario order): data frames delivered over it.
    #[serde(default)]
    pub frames_by_radio: Vec<u64>,
    /// Per radio: data frames lost to collisions or a deaf receiver.
    #[serde(default)]
    pub ch_lost_by_radio: Vec<u64>,
    /// Transient nodes that arrived.
    pub arrivals: u64,
    /// Nodes that left for good (transients and evacuees).
    pub departures: u64,
    /// Times a node's battery went flat.
    pub battery_flat: u64,
    /// Times a flat node was recharged.
    pub recharged: u64,
    /// Evacuees who set off for another town (`config::Relocate`).
    pub relocated: u64,
    /// Relocated people who signed in at their new node.
    pub signed_in: u64,
    /// Attach notices sent.
    pub notices_sent: u64,
    /// Attach notices delivered to the contact's node.
    pub notices_delivered: u64,
    /// Directory registrations sent by radio to a gateway (`Relocate::directory`).
    #[serde(default)]
    pub registrations_sent: u64,
    /// People entered in the gateways' directory.
    #[serde(default)]
    pub registered: u64,
    /// Bundles a gateway re-addressed from the directory.
    #[serde(default)]
    pub redirected: u64,
    /// Nodes present, summed over each minute (divide by run minutes for the mean).
    pub present_node_minutes: u64,
    /// Transmissions the true link's law forbids (only non-zero when law-oblivious).
    pub violations: u64,
    /// Relayed copies the receiver already held.
    pub duplicates: u64,
    /// Repeat deliveries to the destination.
    pub duplicate_deliveries: u64,
    /// Arrivals dropped because the store was full of more valuable bundles.
    pub rejections: u64,
    /// Bundles evicted to make room.
    pub evictions: u64,
    /// Copies expired in stores.
    pub expired_in_store: u64,
    /// Copies that arrived already expired.
    pub expired_in_transit: u64,
    /// Transfers cut off by the contact ending.
    pub aborted: u64,
    /// Frames lost to channel conditions.
    pub frames_lost: u64,
    /// Times a link waited for duty-cycle budget.
    pub duty_cycle_waits: u64,
    /// Attack bundles injected.
    pub attack_bundles: u64,
    /// Bundles dropped by blackhole or greyhole nodes.
    pub dropped_by_adversary: u64,
    /// SOS lowered for a missing or invalid signature.
    pub demoted_unsigned: u64,
    /// Responder-class bundles lowered for a missing credential.
    pub demoted_uncredentialed: u64,
    /// SOS lowered by the per-sender rate cap.
    pub demoted_rate: u64,
    /// Evictions enforcing per-sender quotas.
    pub quota_evictions: u64,
    /// Messages the originator could not store.
    pub originate_failed: u64,
    /// Bundles held across all stores at the end.
    pub final_store_occupancy: usize,
    /// Node-minutes spent in emergency mode (sampled each minute).
    pub emergency_node_minutes: u64,
    /// Of those, node-minutes in a local switch on SOS senders.
    pub local_sos_node_minutes: u64,
    /// First time half of all nodes were in emergency mode.
    pub emergency_t50_s: Option<u64>,
    /// First time 90 % of all nodes were.
    pub emergency_t90_s: Option<u64>,
    /// Nodes in emergency mode at the last sample.
    pub emergency_final: usize,
    /// Tombstones refused for lacking the originator's signature.
    pub tombstones_refused: u64,
    /// Completed transmissions of channel bundles (included in `transmissions`).
    pub channel_transmissions: u64,
    /// Bytes of channel bundles sent, with frame headers.
    pub channel_data_bytes: u64,
    /// Channel bundles held across all stores, summed over minute samples.
    pub channel_copy_minutes: u64,
    /// Channel bundles held across all stores at the end.
    pub channel_copies_at_end: u64,
}

/// Delivery statistics for a group of messages.
#[derive(Debug, Clone, Default, Serialize)]
pub struct Group {
    /// Messages created.
    pub created: u64,
    /// Messages delivered.
    pub delivered: u64,
    /// delivered / created.
    pub delivery_ratio: f64,
    /// Messages whose first delivered copy took only legal hops.
    pub legal_delivered: u64,
    /// legal_delivered / created.
    pub legal_delivery_ratio: f64,
    /// Mean latency of delivered messages (s).
    pub latency_mean_s: f64,
    /// Median latency (s).
    pub latency_median_s: f64,
    /// 95th-percentile latency (s).
    pub latency_p95_s: f64,
    /// Mean hop count of delivered messages.
    pub hops_mean: f64,
    /// Delivered messages whose first copy crossed the internet backbone.
    pub via_backbone: u64,
}

impl Group {
    fn from<'a>(msgs: impl Iterator<Item = &'a Msg>) -> Self {
        let mut g = Self::default();
        let mut lat: Vec<f64> = Vec::new();
        let mut hops = 0u64;
        for m in msgs {
            g.created += 1;
            if let Some(d) = m.delivered_ms {
                g.delivered += 1;
                if !m.illegal_path {
                    g.legal_delivered += 1;
                }
                if m.via_backbone {
                    g.via_backbone += 1;
                }
                lat.push((d - m.created_ms) as f64 / 1000.0);
                hops += u64::from(m.hops);
            }
        }
        if g.created > 0 {
            g.delivery_ratio = g.delivered as f64 / g.created as f64;
            g.legal_delivery_ratio = g.legal_delivered as f64 / g.created as f64;
        }
        if !lat.is_empty() {
            lat.sort_by(f64::total_cmp);
            g.latency_mean_s = lat.iter().sum::<f64>() / lat.len() as f64;
            g.latency_median_s = quantile(&lat, 0.5);
            g.latency_p95_s = quantile(&lat, 0.95);
            g.hops_mean = hops as f64 / g.delivered as f64;
        }
        g
    }
}

fn quantile(sorted: &[f64], q: f64) -> f64 {
    let idx = ((sorted.len() - 1) as f64 * q).round() as usize;
    sorted[idx]
}

/// Everything a run reports.
#[derive(Debug, Clone, Serialize)]
pub struct Summary {
    /// Scenario name.
    pub scenario: String,
    /// Seed of this run.
    pub seed: u64,
    /// Routing policy name.
    pub routing: String,
    /// Law mode.
    pub law: LawMode,
    /// All honest messages (neither end an adversary).
    pub all: Group,
    /// Attack bundles injected by adversaries.
    pub attack: Group,
    /// By tier.
    pub by_tier: BTreeMap<String, Group>,
    /// By protection.
    pub by_protection: BTreeMap<String, Group>,
    /// Within one home region ("local") or between regions ("cross").
    pub by_reach: BTreeMap<String, Group>,
    /// Cross-region messages by protection.
    pub cross_by_protection: BTreeMap<String, Group>,
    /// Whether the destination stayed ("stayed") or left for good before delivery
    /// ("left"); only with churn.
    pub by_presence: BTreeMap<String, Group>,
    /// (unicast transmissions − delivered) / delivered.
    pub overhead_ratio: f64,
    /// Channel traffic, if any was sent.
    pub fanout: Option<Fanout>,
    /// Counters.
    pub counters: Counters,
    /// Wall-clock run time (s).
    pub wall_time_s: f64,
    /// Version of the simulator that produced this.
    pub sim_version: String,
    /// Git commit, if known.
    pub git_commit: Option<String>,
    /// Hash of the scenario as run.
    pub scenario_hash: String,
    /// The scenario as run.
    pub scenario_config: Scenario,
}

fn label<T: Serialize>(v: &T) -> String {
    serde_json::to_value(v)
        .ok()
        .and_then(|x| x.as_str().map(str::to_owned))
        .unwrap_or_default()
}

/// FNV-1a over the canonical JSON of the scenario.
#[must_use]
pub fn scenario_hash(sc: &Scenario) -> String {
    let json = serde_json::to_string(sc).unwrap_or_default();
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for b in json.bytes() {
        h ^= u64::from(b);
        h = h.wrapping_mul(0x0000_0100_0000_01b3);
    }
    format!("{h:016x}")
}

/// Build the summary of a finished run.
#[must_use]
pub fn summarise(
    sc: Scenario,
    seed: u64,
    routing: &str,
    msgs: &[Msg],
    fan: &[FanMsg],
    counters: Counters,
    wall_time_s: f64,
) -> Summary {
    let fanout = Fanout::from(fan, &counters);
    let attack = Group::from(msgs.iter().filter(|m| m.attack));
    let msgs: Vec<Msg> = msgs.iter().filter(|m| m.honest).copied().collect();
    let msgs = &msgs[..];
    let all = Group::from(msgs.iter());
    let mut by_tier = BTreeMap::new();
    for t in [Priority::Sos, Priority::Responder, Priority::Civilian] {
        let g = Group::from(msgs.iter().filter(|m| m.tier == t));
        if g.created > 0 {
            by_tier.insert(label(&t), g);
        }
    }
    let mut by_protection = BTreeMap::new();
    for p in [
        Protection::SignedOnly,
        Protection::BridgeEncrypted,
        Protection::EndToEnd,
    ] {
        let g = Group::from(msgs.iter().filter(|m| m.protection == p));
        if g.created > 0 {
            by_protection.insert(label(&p), g);
        }
    }
    let mut by_reach = BTreeMap::new();
    for (name, cross) in [("local", false), ("cross", true)] {
        let g = Group::from(msgs.iter().filter(|m| m.cross == cross));
        if g.created > 0 {
            by_reach.insert(name.to_owned(), g);
        }
    }
    let mut cross_by_protection = BTreeMap::new();
    for p in [
        Protection::SignedOnly,
        Protection::BridgeEncrypted,
        Protection::EndToEnd,
    ] {
        let g = Group::from(msgs.iter().filter(|m| m.cross && m.protection == p));
        if g.created > 0 {
            cross_by_protection.insert(label(&p), g);
        }
    }
    let mut by_presence = BTreeMap::new();
    if msgs.iter().any(|m| m.dst_left || m.dst_moved) {
        let kind = |m: &Msg| match (m.dst_left, m.dst_moved) {
            (true, _) => "left",
            (_, true) => "moved",
            _ => "stayed",
        };
        for name in ["stayed", "left", "moved"] {
            let g = Group::from(msgs.iter().filter(|m| kind(m) == name));
            if g.created > 0 || name != "moved" {
                by_presence.insert(name.to_owned(), g);
            }
        }
    }
    let overhead_ratio = if all.delivered > 0 {
        ((counters.transmissions - counters.channel_transmissions) as f64 - all.delivered as f64)
            / all.delivered as f64
    } else {
        f64::NAN
    };
    Summary {
        scenario: sc.name.clone(),
        seed,
        routing: routing.to_owned(),
        law: sc.law,
        all,
        attack,
        by_tier,
        by_protection,
        by_reach,
        cross_by_protection,
        by_presence,
        overhead_ratio,
        fanout,
        counters,
        wall_time_s,
        sim_version: env!("CARGO_PKG_VERSION").to_owned(),
        git_commit: None,
        scenario_hash: scenario_hash(&sc),
        scenario_config: sc,
    }
}
