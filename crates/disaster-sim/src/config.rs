//! Scenario configuration, read from TOML.

use am_types::{CarrierClass, MeshMode, MessageClass, Priority, Protection};
use serde::{Deserialize, Serialize};

/// A complete scenario. One scenario plus one seed gives exactly one run.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Scenario {
    /// Name used in result files.
    pub name: String,
    /// Simulated duration in seconds.
    pub duration_s: u64,
    /// Mobility and contact-detection step in seconds.
    #[serde(default = "one")]
    pub step_s: f64,
    /// Width and height of the area in metres.
    pub area_m: [f64; 2],
    /// Number of nodes.
    pub nodes: u32,
    /// Bundles each node can store (at most the compiled capacity).
    pub store_bundles: usize,
    /// A message's destination answers with a delivery receipt, and nodes that carry a
    /// copy drop it when a neighbour hands them that receipt.
    #[serde(default)]
    pub receipts: bool,
    /// Charge airtime and duty cycle for hellos (summary vectors and routing gossip).
    #[serde(default = "yes")]
    pub control_airtime: bool,
    /// Hellos are broadcasts: a node sends at most one per carrier in this interval,
    /// and every contact that comes up meanwhile waits for (and shares) the next one.
    #[serde(default = "sixty")]
    pub hello_interval_s: f64,
    /// Mesh mode for every node.
    #[serde(default)]
    pub mesh_mode: MeshMode,
    /// Fraction of nodes that are licensed amateurs with an amateur radio.
    #[serde(default)]
    pub amateur_fraction: f64,
    /// Fraction of nodes that act as Mode 2 bridges.
    #[serde(default)]
    pub bridge_fraction: f64,
    /// Fraction of nodes whose keys hold a responder credential. Responder-only
    /// classes are originated by these nodes.
    #[serde(default = "five_percent")]
    pub responder_fraction: f64,
    /// Apply tier policing (signature and credential checks, SOS rate cap, sender
    /// quotas). Off only to measure what the defences are worth.
    #[serde(default = "yes")]
    pub policing: bool,
    /// With policing, evict by fair share per radio neighbour.
    #[serde(default = "yes")]
    pub fair_share: bool,
    /// Misbehaving nodes.
    #[serde(default)]
    pub adversaries: Vec<Adversary>,
    /// Changes to the baseline legal rules (dtn-core `LegalMatrix::BASELINE`), applied
    /// to every node and to the judging of hops.
    #[serde(default)]
    pub legal_rules: Vec<LegalOverride>,
    /// Routing preferences per mode, carrier and tier (default: all on, neutral).
    #[serde(default)]
    pub route_rules: Vec<RouteOverride>,
    /// Phones taking part over Bluetooth LE / Wi-Fi, on top of `nodes`; none if absent.
    #[serde(default)]
    pub handsets: Option<Handsets>,
    /// Shared radio channels (`[air]`): collisions, carrier sense, calling channel and
    /// slots; absent:
    /// links never interfere (see [`crate::channel`]).
    #[serde(default)]
    pub air: Option<crate::channel::ChannelCfg>,
    /// Neighbour discovery by beacons; absent: contacts come up when in range
    /// (see [`crate::discovery`]).
    #[serde(default)]
    pub discovery: Option<crate::discovery::DiscoveryCfg>,
    /// Threshold emergency declarations and the local SOS switch; none if absent.
    #[serde(default)]
    pub emergency: Option<Emergency>,
    /// A fan-out channel some nodes subscribe to; none if absent.
    #[serde(default)]
    pub channel: Option<Channel>,
    /// Backbone routing with gateway catalogs (see `docs/design/backbone-super-nodes.md`).
    /// When present, every node's router is wrapped in `dtn_core::policy::Backbone`,
    /// and nodes fitted with the `internet` radio are gateways. Absent: internet links,
    /// if any, are ordinary links for the router.
    #[serde(default)]
    pub backbone: Option<BackboneCfg>,
    /// Membership churn: people passing through, evacuations and flat batteries.
    /// Absent: every node is present for the whole run.
    #[serde(default)]
    pub churn: Option<Churn>,
    /// Node movement.
    pub mobility: Mobility,
    /// Radio classes. A pair of nodes in range on several uses the fastest.
    pub radios: Vec<Radio>,
    /// Time-varying propagation and channel conditions (empty = static unit disc).
    #[serde(default)]
    pub conditions: Vec<Condition>,
    /// Offered traffic.
    pub traffic: Traffic,
    /// Routing scheme.
    pub routing: Routing,
    /// How law is applied.
    pub law: LawMode,
}

fn one() -> f64 {
    1.0
}

fn five_percent() -> f64 {
    0.05
}

fn sixty() -> f64 {
    60.0
}

fn yes() -> bool {
    true
}

/// Membership churn. Only mobile nodes (not handsets, not static sites) churn, and
/// each is one of: **resident** (present from the start), **evacuee** (a resident
/// who leaves for good) or **transient** (arrives during the run, stays a while and
/// leaves, as people moving through do). Any mobile node may also go dark when its
/// battery runs flat, and come back if it is recharged; its store survives, as a
/// device's flash does. A departed node is out of range of everyone. Traffic is only
/// sent from and to nodes present at the time, or to a relocated person (see
/// [`Relocate`]).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Churn {
    /// Fraction of mobile nodes that are transients.
    #[serde(default)]
    pub transient_fraction: f64,
    /// Window in which transients arrive, uniformly (s).
    #[serde(default = "whole_day")]
    pub arrive_s: [f64; 2],
    /// How long a transient stays, uniform between the two (s).
    #[serde(default = "six_hours")]
    pub dwell_s: [f64; 2],
    /// Transients arrive at the edge of their group's box (otherwise anywhere in it).
    #[serde(default = "yes")]
    pub arrive_at_edge: bool,
    /// Fraction of resident mobile nodes evacuated.
    #[serde(default)]
    pub evacuate_fraction: f64,
    /// Window in which evacuees leave, uniformly (s).
    #[serde(default = "first_half_day")]
    pub evacuate_s: [f64; 2],
    /// Battery life from full, uniform between the two (s). Absent: batteries last.
    #[serde(default)]
    pub battery_s: Option<[f64; 2]>,
    /// Fraction of flat nodes that get recharged (at a shelter, from a car).
    #[serde(default)]
    pub recharge_fraction: f64,
    /// Time from flat to recharged, uniform between the two (s).
    #[serde(default = "recharge_time")]
    pub recharge_s: [f64; 2],
    /// Evacuees are taken to another town and sign in at a fixed node there, instead
    /// of leaving the run. Absent: evacuees leave for good.
    #[serde(default)]
    pub relocate: Option<Relocate>,
}

/// Where evacuees go and how their correspondents learn the new address (care-of
/// addressing, see aegis-docs `person-identity.md`). People are counted apart from
/// nodes: person `i` starts at node `i`. An evacuee's own node leaves with them and
/// does not come back (left behind, or flat on the way); on arrival they sign in at a
/// fixed node in another town, chosen uniformly, which then holds their mail.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Relocate {
    /// Time from leaving to signing in at the new node, uniform between the two (s).
    #[serde(default = "travel_time")]
    pub travel_s: [f64; 2],
    /// Reply-via: a message carries the node it was sent from, and its recipient
    /// addresses the sender there from then on.
    #[serde(default = "yes")]
    pub reply_via: bool,
    /// Attach notice: on signing in, the person sends a short notice with the new
    /// address to each of their contacts.
    #[serde(default = "yes")]
    pub notice: bool,
    /// Upper bound: every sender knows where the person is going from the moment
    /// they leave, and the new node holds early mail until they sign in.
    #[serde(default)]
    pub oracle: bool,
    /// People sign in at a gateway site (a node with an internet uplink) rather than
    /// at any fixed node.
    #[serde(default)]
    pub at_gateway: bool,
    /// A directory held by the gateways: on signing in, the person registers their new
    /// node (a small bundle to a gateway of that town, or at once at a gateway site),
    /// the directory is shared over the backbone, and any working gateway that holds
    /// mail for the person addressed elsewhere re-addresses it to the new node.
    #[serde(default)]
    pub directory: bool,
}

fn travel_time() -> [f64; 2] {
    [1_800.0, 7_200.0]
}

fn whole_day() -> [f64; 2] {
    [0.0, 86_400.0]
}

fn six_hours() -> [f64; 2] {
    [3_600.0, 21_600.0]
}

fn first_half_day() -> [f64; 2] {
    [3_600.0, 43_200.0]
}

fn recharge_time() -> [f64; 2] {
    [1_800.0, 7_200.0]
}

/// Backbone gateways and their catalog.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BackboneCfg {
    /// Latitude and longitude of the plane's origin (x runs east, y north), so that
    /// positions fall in real H3 cells.
    #[serde(default = "origin")]
    pub origin_lat_lng: [f64; 2],
    /// Originators put the destination's region in unicast bundles.
    #[serde(default = "yes")]
    pub hints: bool,
    /// Catalogs refuse records without a `gateway.operate` credential.
    #[serde(default)]
    pub require_credential: bool,
    /// Record validity (minutes).
    #[serde(default = "ttl")]
    pub ttl_min: u32,
    /// Interval between a gateway's records (minutes).
    #[serde(default = "refresh")]
    pub refresh_min: u32,
    /// Fake gateways per mobility group: further static nodes with an internet uplink
    /// that publish records and then drop every bundle they receive.
    #[serde(default)]
    pub fake_per_group: u32,
    /// Fake gateways hold a valid credential (a compromised operator).
    #[serde(default)]
    pub fake_credentialed: bool,
    /// Fake gateways claim their home region's whole ring, not just their own.
    #[serde(default = "yes")]
    pub fake_claims_ring: bool,
    /// Radio nodes hand distant bundles only to gateways they meet, instead of
    /// climbing the backbone predictability through other nodes.
    #[serde(default = "yes")]
    pub direct_only: bool,
    /// Distant bundles do not also spread by the inner router over radio.
    #[serde(default = "yes")]
    pub exclusive: bool,
    /// Rings away a non-sealed bundle's region must be to use the backbone.
    #[serde(default = "one_ring")]
    pub open_min_rings: u32,
    /// Rings away an end-to-end bundle's region must be to use the backbone.
    #[serde(default = "one_ring")]
    pub sealed_min_rings: u32,
    /// Seconds after creation before a bundle may use the backbone.
    #[serde(default)]
    pub patience_s: u64,
    /// Split the gateways' knowledge of each other, and measure healing
    /// (see [`crate::split`]).
    #[serde(default)]
    pub split: Option<crate::split::SplitCfg>,
}

fn one_ring() -> u32 {
    1
}

fn origin() -> [f64; 2] {
    [41.5, -7.5]
}

fn ttl() -> u32 {
    30
}

fn refresh() -> u32 {
    10
}

/// Random waypoint with a fraction of static nodes.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Mobility {
    /// Fraction of nodes that never move (shelters, fixed relays).
    #[serde(default)]
    pub static_fraction: f64,
    /// Mobility hint static nodes give their routing policy (they know they are
    /// parked, from GNSS); 1 means no hint.
    #[serde(default = "one")]
    pub static_hint: f64,
    /// Speed range in m/s.
    pub speed_mps: [f64; 2],
    /// Pause range at each waypoint in seconds.
    pub pause_s: [f64; 2],
    /// Optional home regions. Nodes are assigned in index order by `fraction`; each
    /// node picks waypoints only inside its group's box. Nodes left over roam the
    /// whole area.
    #[serde(default)]
    pub groups: Vec<Group>,
    /// Gathering points (shelters, water and food distribution, clinics); none if
    /// absent. People cluster at them, which uniform random waypoints do not capture
    /// and which matters for short-range links.
    #[serde(default)]
    pub hotspots: Option<Hotspots>,
}

/// Gathering points inside each group's box.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Hotspots {
    /// Points per group box. Roamers pick among all of them.
    pub per_group: u32,
    /// Waypoints at a hotspot fall uniformly within this radius of it.
    pub radius_m: f64,
    /// Probability that a waypoint is at a hotspot rather than anywhere in the box.
    pub prob: f64,
    /// Place static nodes at the hotspots (a node at each shelter), round-robin.
    #[serde(default)]
    pub static_at: bool,
}

/// A group of nodes confined to a box (a town, a camp, a valley).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Group {
    /// Share of all nodes in this group.
    pub fraction: f64,
    /// `[x0, y0, x1, y1]` in metres.
    pub area_m: [f64; 4],
}

/// One radio class.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Radio {
    /// Carrier class.
    pub carrier: CarrierClass,
    /// Communication range in metres (unit-disc model).
    pub range_m: f64,
    /// Net bit rate.
    pub bitrate_bps: u32,
    /// Duty-cycle limit in permille (1000 = none).
    #[serde(default = "full")]
    pub duty_cycle_permille: u16,
    /// Fraction of nodes fitted with this radio. Ignored for amateur radios, which are
    /// fitted exactly to licensed nodes.
    #[serde(default = "all")]
    pub fraction: f64,
    /// Whether handsets have this radio (they have no others).
    #[serde(default)]
    pub handsets: bool,
    /// Amateur radios only: the share of licensed nodes fitted with this radio (operators
    /// favour bands by their equipment and antennas). Absent: every licensed node.
    #[serde(default)]
    pub licensed_fraction: Option<f64>,
    /// Airtime budget on handsets, standing in for their battery budget; defaults to
    /// `duty_cycle_permille`.
    #[serde(default)]
    pub handset_duty_cycle_permille: Option<u16>,
    /// Fit this radio to exactly this many fixed sites in each mobility group (the
    /// group's first static nodes, in index order) instead of by `fraction`. Used for
    /// backbone ("super") nodes: shelters, town halls or clinics that kept an internet
    /// uplink. Each group needs at least this many static nodes.
    #[serde(default)]
    pub per_group: Option<u32>,
    /// Each fitted node's link on this radio fails and recovers on its own:
    /// `[mean up s, mean down s]`, exponentially distributed (an uplink that comes and
    /// goes with power and congestion). Absent: always up, apart from `conditions`.
    #[serde(default)]
    pub availability_s: Option<[f64; 2]>,
}

fn full() -> u16 {
    1000
}

fn all() -> f64 {
    1.0
}

/// A share of nodes that misbehave in one way. The threat model is civilian:
/// abusive users and compromised or broken nodes, not jamming.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Adversary {
    /// What they do.
    pub behaviour: Behaviour,
    /// Share of all nodes.
    pub fraction: f64,
    /// Attack bundles per node per hour (floods).
    #[serde(default = "thirty")]
    pub rate_per_hour: f64,
    /// Probability of dropping a received bundle (greyhole).
    #[serde(default = "half")]
    pub drop_prob: f64,
}

/// One change to the legal matrix. Unset fields keep the baseline value.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LegalOverride {
    /// Mesh mode the rule applies in.
    pub mode: MeshMode,
    /// Carrier class.
    pub carrier: CarrierClass,
    /// The carrier may be used at all.
    #[serde(default)]
    pub permitted: Option<bool>,
    /// Both ends need an amateur licence.
    #[serde(default)]
    pub requires_licence: Option<bool>,
    /// Encrypted payloads allowed (never beyond what the carrier class permits).
    #[serde(default)]
    pub allows_encrypted: Option<bool>,
    /// Public broadcasts allowed.
    #[serde(default)]
    pub allows_public_broadcast: Option<bool>,
    /// Duty-cycle cap in permille.
    #[serde(default)]
    pub duty_cycle_cap_permille: Option<u16>,
}

/// One routing preference.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RouteOverride {
    /// Mesh mode.
    pub mode: MeshMode,
    /// Carrier class.
    pub carrier: CarrierClass,
    /// Priority tier.
    pub tier: Priority,
    /// Use the carrier for this tier.
    #[serde(default = "yes")]
    pub enabled: bool,
    /// Lower is preferred.
    #[serde(default)]
    pub preference: u8,
    /// Largest bundle offered on the carrier, bytes (0: no cap).
    #[serde(default)]
    pub max_bytes: u32,
    /// Longest airtime per bundle at the link's bit rate, ms (0: no cap).
    #[serde(default)]
    pub max_airtime_ms: u32,
}

impl Scenario {
    /// The legal matrix this scenario runs under.
    #[must_use]
    pub fn legal_matrix(&self) -> dtn_core::LegalMatrix {
        let mut m = dtn_core::LegalMatrix::BASELINE;
        for o in &self.legal_rules {
            let r = m.rule_mut(o.mode, o.carrier);
            r.permitted = o.permitted.unwrap_or(r.permitted);
            r.requires_licence = o.requires_licence.unwrap_or(r.requires_licence);
            r.allows_encrypted = o.allows_encrypted.unwrap_or(r.allows_encrypted);
            r.allows_public_broadcast = o
                .allows_public_broadcast
                .unwrap_or(r.allows_public_broadcast);
            r.duty_cycle_cap_permille = o
                .duty_cycle_cap_permille
                .unwrap_or(r.duty_cycle_cap_permille);
        }
        m
    }

    /// The routing matrix this scenario runs under.
    #[must_use]
    pub fn routing_matrix(&self) -> dtn_core::RoutingMatrix {
        let mut m = dtn_core::RoutingMatrix::NEUTRAL;
        for o in &self.route_rules {
            *m.rule_mut(o.mode, o.carrier, o.tier) = dtn_core::RouteRule {
                enabled: o.enabled,
                preference: o.preference,
                max_bytes: o.max_bytes,
                max_airtime_ms: o.max_airtime_ms,
                max_bytes_unknown_rate: 0,
            };
        }
        m
    }
}

/// Phone handsets. They move like the people carrying nodes (same mobility groups,
/// in the same proportions), use only radios marked `handsets = true`, and have no
/// licence or bridge role.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Handsets {
    /// Number of handsets.
    pub count: u32,
    /// Relay (a full DTN node) or leaf (sends and receives only its own messages).
    #[serde(default)]
    pub role: HandsetRole,
    /// Share of handsets running iOS. Two backgrounded iOS apps cannot practically
    /// discover each other over BLE, so iOS-iOS proximity contacts are not formed.
    #[serde(default = "thirty_percent")]
    pub ios_fraction: f64,
    /// Store capacity in bundles.
    #[serde(default = "two_thousand")]
    pub store_bundles: usize,
    /// Who originates and receives traffic.
    #[serde(default)]
    pub endpoints: Endpoints,
}

/// Traffic endpoints when handsets are present.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Endpoints {
    /// Only nodes, as without handsets.
    #[default]
    Nodes,
    /// Nodes and handsets alike.
    All,
    /// Only handsets: people use their phones, nodes are infrastructure.
    Handsets,
}

/// What a handset does for the mesh.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum HandsetRole {
    /// Stores and forwards bundles for others.
    #[default]
    Relay,
    /// Hands its own bundles to the first relay it meets and receives its own.
    Leaf,
}

fn thirty_percent() -> f64 {
    0.3
}

fn two_thousand() -> usize {
    2000
}

/// Mode declarations: `k` of `declarers` signatures switch the mesh. Declarers are
/// drawn at random among honest credentialed nodes; `compromised` of them are
/// controlled by an attacker, who signs a false declaration at `forge_at_s`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Emergency {
    /// Number of declarer keys, `n` (at most 32).
    pub declarers: u8,
    /// Signatures needed, `k`.
    pub k: u8,
    /// When the honest declarers learn of the disaster; none for no real emergency.
    #[serde(default)]
    pub declare_at_s: Option<u64>,
    /// Each honest declarer signs at a uniform delay up to this after `declare_at_s`.
    #[serde(default = "ten_minutes")]
    pub react_s: f64,
    /// Declarers under attacker control.
    #[serde(default)]
    pub compromised: u8,
    /// When the compromised declarers sign a false declaration.
    #[serde(default)]
    pub forge_at_s: Option<u64>,
    /// Distinct signed SOS senders in 30 minutes that switch a node locally; 0 off.
    #[serde(default)]
    pub auto_sos_senders: u8,
    /// Count SOS witnesses (direct radio neighbours, credentialed senders) instead of
    /// sender keys.
    #[serde(default = "yes")]
    pub auto_by_neighbour: bool,
}

fn ten_minutes() -> f64 {
    600.0
}

fn thirty() -> f64 {
    30.0
}

fn half() -> f64 {
    0.5
}

/// Misbehaviours.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Behaviour {
    /// Floods SOS bundles signed with its own key.
    SosFlood,
    /// Floods SOS bundles claiming other nodes as source (signatures fail).
    SpoofedSos,
    /// Floods SOS bundles from many self-made identities, each validly signed.
    SybilSos,
    /// Accepts bundles and silently drops them.
    Blackhole,
    /// Drops each accepted bundle with probability `drop_prob`.
    Greyhole,
    /// Advertises maximal delivery predictability to attract traffic, then drops it.
    ProphetLiar,
    /// Claims in its hellos to hold every bundle, so nobody forwards to it.
    SummaryLiar,
    /// Puts tombstones in its hellos for every bundle it holds, signed with its own
    /// key, to make others drop them.
    ForgedCancel,
}

/// A propagation or channel condition on one carrier class: a change of range, a
/// frame-loss rate, or a complete band outage, optionally limited to a region and a
/// (possibly repeating) time window. Covers natural effects such as tropospheric
/// ducting (range up), daytime HF absorption, space-weather blackouts, congestion
/// after a disaster, terrain and foliage, and passive band-outage zones.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Condition {
    /// Free-text label for result files.
    #[serde(default)]
    pub label: String,
    /// Carrier class affected.
    pub carrier: CarrierClass,
    /// `[x0, y0, x1, y1]`; applies to a link when either end is inside. Default: all.
    #[serde(default)]
    pub region_m: Option<[f64; 4]>,
    /// Window start (s), within each period if `period_s` is set.
    #[serde(default)]
    pub start_s: u64,
    /// Window end (s); default: forever.
    #[serde(default)]
    pub end_s: Option<u64>,
    /// Repeat the window with this period (s), e.g. 86400 for a daily cycle.
    #[serde(default)]
    pub period_s: Option<u64>,
    /// Multiply the radio range by this (0 = outage, above 1 = enhanced propagation).
    #[serde(default = "one")]
    pub range_factor: f64,
    /// Probability that a frame on an affected link is lost.
    #[serde(default)]
    pub loss: f64,
}

impl Condition {
    /// Whether the condition is active at `t_ms`.
    #[must_use]
    pub fn active(&self, t_ms: u64) -> bool {
        let t = t_ms / 1000;
        let t = self.period_s.filter(|p| *p > 0).map_or(t, |p| t % p);
        t >= self.start_s && self.end_s.is_none_or(|e| t < e)
    }

    /// Whether a point lies in the condition's region.
    #[must_use]
    pub fn covers(&self, p: [f64; 2]) -> bool {
        self.region_m
            .is_none_or(|[x0, y0, x1, y1]| p[0] >= x0 && p[0] <= x1 && p[1] >= y0 && p[1] <= y1)
    }
}

/// One fan-out channel (a group, area or role address with no single destination).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Channel {
    /// Fraction of all participants (nodes and handsets) that subscribe.
    pub member_fraction: f64,
}

/// Offered load.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Traffic {
    /// Mesh-wide message rate (Poisson).
    pub msgs_per_hour: f64,
    /// Generation starts at this time (s).
    #[serde(default)]
    pub start_s: u64,
    /// Generation stops at this time (s).
    pub end_s: u64,
    /// Message mix.
    pub mix: Vec<TrafficClass>,
    /// Probability that a message's destination is in the sender's own mobility group
    /// (its town). Absent: destinations are drawn uniformly from everyone.
    #[serde(default)]
    pub local_fraction: Option<f64>,
    /// Each node gets this many contacts (drawn with `local_fraction`, if given), and
    /// people write only to their contacts. Absent: any node may write to any other.
    #[serde(default)]
    pub contacts: Option<u32>,
}

/// One entry of the message mix.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TrafficClass {
    /// Message class.
    pub class: MessageClass,
    /// Requested tier (defaults to the class default).
    #[serde(default)]
    pub tier: Option<Priority>,
    /// Payload protection.
    pub protection: Protection,
    /// Payload size in bytes.
    pub size: u32,
    /// Lifetime in seconds (defaults to the class default).
    #[serde(default)]
    pub lifetime_s: Option<u64>,
    /// Relative weight in the mix.
    pub weight: f64,
    /// Send to the scenario's channel instead of to one node; the sender is a member.
    #[serde(default)]
    pub to_channel: bool,
    /// Most hops a copy may travel (0 = no limit).
    #[serde(default)]
    pub hop_limit: u8,
    /// Replication tokens, overriding the default (unlimited for channel bundles).
    #[serde(default)]
    pub copies: Option<u16>,
    /// The originator cancels the bundle this long after sending it.
    #[serde(default)]
    pub cancel_after_s: Option<u64>,
}

/// Routing scheme.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "kebab-case", deny_unknown_fields)]
pub enum Routing {
    /// Epidemic.
    Epidemic,
    /// Binary spray-and-wait.
    SprayAndWait {
        /// Initial tokens L.
        copies: u16,
        /// Split tokens by encounter value (EBR) instead of halving.
        #[serde(default)]
        encounter: bool,
    },
    /// Spray-and-focus: binary spray, then single-copy handoff by PRoPHET utility
    /// (law-aware when `law_aware`).
    SprayAndFocus {
        /// Initial tokens L.
        copies: u16,
        /// Use per-protection-state predictability.
        #[serde(default)]
        law_aware: bool,
        /// Spray only to peers the utility router rates better carriers for the
        /// destination, instead of to every peer met.
        #[serde(default)]
        gated: bool,
        /// Split tokens by encounter value (EBR) instead of halving.
        #[serde(default)]
        encounter: bool,
    },
    /// PRoPHET with GRTR, one predictability per protection state, learned only over
    /// links that state may use.
    LawAwareProphet {
        /// P_init.
        #[serde(default = "p_init")]
        p_init: f32,
        /// beta.
        #[serde(default = "beta")]
        beta: f32,
        /// gamma.
        #[serde(default = "gamma")]
        gamma: f32,
        /// Seconds per ageing unit.
        #[serde(default = "unit")]
        time_unit_s: u64,
    },
    /// PRoPHET with GRTR.
    Prophet {
        /// P_init.
        #[serde(default = "p_init")]
        p_init: f32,
        /// beta.
        #[serde(default = "beta")]
        beta: f32,
        /// gamma.
        #[serde(default = "gamma")]
        gamma: f32,
        /// Seconds per ageing unit.
        #[serde(default = "unit")]
        time_unit_s: u64,
    },
}

fn p_init() -> f32 {
    0.75
}
fn beta() -> f32 {
    0.25
}
fn gamma() -> f32 {
    0.98
}
fn unit() -> u64 {
    30
}

/// How the law is applied.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum LawMode {
    /// Engines see every link as licence-free; the simulator counts what would have been
    /// illegal on the true link. A reference point only: firmware cannot run this way.
    Oblivious,
    /// Engines see true links and the admission filter applies.
    Filtered,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cond(start_s: u64, end_s: Option<u64>, period_s: Option<u64>) -> Condition {
        Condition {
            label: String::new(),
            carrier: CarrierClass::Amateur,
            region_m: Some([0.0, 0.0, 10.0, 10.0]),
            start_s,
            end_s,
            period_s,
            range_factor: 0.0,
            loss: 0.0,
        }
    }

    #[test]
    fn daily_window_repeats() {
        // 08:00-18:00 every day.
        let c = cond(8 * 3600, Some(18 * 3600), Some(86_400));
        assert!(!c.active(7 * 3_600_000));
        assert!(c.active(12 * 3_600_000));
        assert!(c.active((86_400 + 12 * 3600) * 1000));
        assert!(!c.active((86_400 + 20 * 3600) * 1000));
    }

    #[test]
    fn region_and_open_end() {
        let c = cond(100, None, None);
        assert!(c.active(1_000_000_000));
        assert!(c.covers([5.0, 5.0]));
        assert!(!c.covers([11.0, 5.0]));
    }
}
