//! The discrete-event world: mobility, contacts, links, traffic, and one `dtn-core`
//! engine per node, run unchanged.
//!
//! Model, stated so results can be read correctly:
//! - Unit-disc radios per radio class. A pair in range on several radios has one
//!   link per radio, each half-duplex with one frame in flight.
//! - No MAC contention or interference between pairs (as in the ONE simulator).
//! - Duty cycle per node and carrier class as a token bucket with a one-hour window.
//! - Hellos (summary vectors plus routing gossip) cost airtime when `control_airtime`.
//!   They are modelled as broadcasts, at most one per node and carrier per
//!   `hello_interval_s`, shared by every contact that comes up while one is pending.
//! - Determinism: ordered maps, a sequence number on every event, and seeded streams.

use std::cmp::Reverse;
use std::collections::{BTreeMap, BinaryHeap, HashMap, HashSet};

use am_types::{CarrierClass, NodeId};
use dtn_core::{
    admit, envelope_in, BundleId, Destination, Engine, ForwardingPolicy, Hello, LinkProfile, Offer,
    Originate, Received, RegProfile,
};

/// The channel every member of the scenario's channel joins.
const CHANNEL: u32 = 1;

use crate::config::{Behaviour, LawMode, Scenario};
use crate::metrics::{Counters, FanMsg, Msg};
use crate::rng::Rng;

/// Compiled store capacity per node, in bundles.
pub const STORE_CAP: usize = 2048;
/// Compiled limit on concurrent contacts per node.
pub const PEER_CAP: usize = 96;
/// Bytes of per-frame header charged on top of each bundle payload.
pub const FRAME_HEADER: u32 = 48;
/// Bytes of a delivery receipt (kind and secret), and of the header and count of the
/// frame that carries some.
const RECEIPT_BYTES: usize = 17;
const RECEIPT_HEADER: usize = 13;
/// Payload of an attach notice (signed, encrypted "reach me via node Y until T").
const NOTICE_BYTES: u32 = 160;

/// The engine type every simulated node runs.
pub type SimEngine<P> = Engine<P, STORE_CAP, PEER_CAP>;

/// A change in whether a node is present (see `config::Churn`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Change {
    Arrive,
    Leave,
    /// An evacuee leaves: as `Leave`, and with `Churn::relocate` they later sign in
    /// elsewhere.
    Evacuate,
    Flat,
    Recharge,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Ev {
    /// A node arrives, leaves, goes flat or is recharged.
    Presence {
        node: u32,
        change: Change,
    },
    /// A relocated person signs in at `node`.
    SignIn {
        person: u32,
        node: u32,
    },
    Step,
    Tick,
    Generate,
    Attack {
        node: u32,
    },
    Declare {
        node: u32,
    },
    Cancel {
        k: u32,
    },
    /// A node's link on a radio with `availability_s` fails or recovers.
    Flip {
        node: u32,
        r: usize,
    },
    Hello {
        a: u32,
        b: u32,
        r: usize,
        gen: u64,
        from_a: bool,
    },
    TxDone {
        a: u32,
        b: u32,
        r: usize,
        gen: u64,
    },
    Refresh {
        a: u32,
        b: u32,
        r: usize,
        gen: u64,
    },
    Retry {
        a: u32,
        b: u32,
        r: usize,
        gen: u64,
    },
    /// A node's discovery beacon on a radio is due (`[discovery]`).
    Beacon {
        node: u32,
        r: usize,
    },
    /// A beacon that found the channel busy tries again.
    BeaconRetry {
        node: u32,
        r: usize,
    },
    /// A beacon has been on the air from `start` to now: who heard it.
    BeaconEnd {
        node: u32,
        r: usize,
        start: u64,
    },
    /// A node sent a frame on a radio; nodes in range may now know it.
    Heard {
        node: u32,
        r: usize,
    },
    /// A lazy exchange has nothing more to send: close it.
    Close {
        a: u32,
        b: u32,
        r: usize,
        gen: u64,
    },
}

struct Conn<G> {
    gen: u64,
    /// The true link.
    link: LinkProfile,
    /// The carrier class the engines were told (differs only when law-oblivious).
    seen: CarrierClass,
    refused: bool,
    hello_a: Option<Hello<G>>,
    hello_b: Option<Hello<G>>,
    hellos_left: u8,
    busy: bool,
    in_flight: Option<(bool, Offer)>,
    a_next: bool,
    retry_pending: bool,
    /// With `[air]`: the working slot the pair is on (0: none) and the frame in
    /// flight as (start, end, channel).
    slot: u8,
    tx: Option<(u64, u64, u8)>,
}

#[derive(Debug, Clone, Copy)]
struct Bucket {
    tokens_ms: f64,
    last_ms: u64,
    rate: f64,
    cap_ms: f64,
}

impl Bucket {
    fn new(duty_cycle_permille: u16) -> Self {
        let rate = f64::from(duty_cycle_permille) / 1000.0;
        let cap_ms = rate * 3_600_000.0;
        Self {
            tokens_ms: cap_ms,
            last_ms: 0,
            rate,
            cap_ms,
        }
    }

    fn refill(&mut self, now: u64) {
        let dt = now.saturating_sub(self.last_ms) as f64;
        self.tokens_ms = (self.tokens_ms + dt * self.rate).min(self.cap_ms);
        self.last_ms = self.last_ms.max(now);
    }

    /// Take `cost` ms of airtime, or say how long to wait.
    fn take(&mut self, now: u64, cost: f64, force: bool) -> Result<(), u64> {
        if self.rate >= 1.0 {
            return Ok(());
        }
        self.refill(now);
        if force || self.tokens_ms >= cost {
            self.tokens_ms -= cost;
            Ok(())
        } else {
            Err(((cost - self.tokens_ms) / self.rate).ceil() as u64 + 1)
        }
    }
}

/// Add one to `v[i]`, growing `v` as needed.
fn bump(v: &mut Vec<u64>, i: usize) {
    if v.len() <= i {
        v.resize(i + 1, 0);
    }
    v[i] += 1;
}

fn airtime_ms(bytes: usize, bitrate_bps: u32) -> f64 {
    bytes as f64 * 8.0 * 1000.0 / f64::from(bitrate_bps.max(1))
}

/// Next waypoint: inside the home box, or near a gathering point with the configured
/// probability. Without hotspots this draws exactly what plain random waypoint does.
fn pick_waypoint(
    r: &mut Rng,
    home: [f64; 4],
    group: Option<usize>,
    hotspots: &[Vec<[f64; 2]>],
    sc: &Scenario,
) -> [f64; 2] {
    if let Some(hc) = &sc.mobility.hotspots {
        if r.chance(hc.prob) {
            let pool: Vec<[f64; 2]> = match group {
                Some(g) if g < hotspots.len() => hotspots[g].clone(),
                _ => hotspots.iter().flatten().copied().collect(),
            };
            if !pool.is_empty() {
                let c = pool[r.below(pool.len() as u32) as usize];
                let a = r.range(0.0, std::f64::consts::TAU);
                let d = hc.radius_m * r.f64().sqrt();
                let [w, h] = sc.area_m;
                return [
                    (c[0] + d * a.cos()).clamp(0.0, w),
                    (c[1] + d * a.sin()).clamp(0.0, h),
                ];
            }
        }
    }
    [r.range(home[0], home[2]), r.range(home[1], home[3])]
}

fn id(i: u32) -> NodeId {
    NodeId::from_index(i)
}

/// One simulation run.
pub struct World<P: ForwardingPolicy> {
    sc: Scenario,
    now: u64,
    engines: Vec<SimEngine<P>>,
    pos: Vec<[f64; 2]>,
    waypoint: Vec<[f64; 2]>,
    speed: Vec<f64>,
    pause_until: Vec<u64>,
    mobile: Vec<bool>,
    home: Vec<[f64; 4]>,
    group: Vec<Option<usize>>,
    fitted: Vec<Vec<bool>>,
    buckets: Vec<[Bucket; CarrierClass::COUNT]>,
    /// Per node and carrier: (time of the pending or last hello broadcast, its start).
    hello_at: Vec<Vec<(u64, Option<u64>)>>,
    conns: BTreeMap<(u32, u32, usize), Conn<P::Gossip>>,
    adj: Vec<Vec<(u32, usize)>>,
    queue: BinaryHeap<Reverse<(u64, u64, Ev)>>,
    seq: u64,
    next_gen: u64,
    rng_mob: Rng,
    /// Mobility of handsets, kept apart so they do not perturb the nodes.
    rng_mob_h: Rng,
    /// Per node: an iOS handset.
    ios: Vec<bool>,
    /// Gathering points per group box.
    hotspots: Vec<Vec<[f64; 2]>>,
    rng_traffic: Rng,
    rng_loss: Rng,
    msgs: Vec<Msg>,
    /// Per message in `msgs`: its destination person and when it expires (ms).
    msg_dst: Vec<(u32, u64)>,
    /// Per message in `msgs`: its sender (a person) and the node it was sent from.
    msg_src: Vec<(u32, u32)>,
    /// Per person (person `i` starts at node `i`): the node they are signed in at, or
    /// `None` while travelling.
    person_at: Vec<Option<u32>>,
    /// Per person: when they left to be relocated.
    moved_at: Vec<Option<u64>>,
    /// Per relocated person: the node they will sign in at.
    heading: Vec<Option<u32>>,
    /// Per relocated person: messages that reached their new node before they did.
    held: HashMap<u32, Vec<usize>>,
    /// Per person: the people they write to, with `traffic.contacts`.
    contacts: Vec<Vec<u32>>,
    /// (sender, person) -> (node the sender addresses the person at, as of when).
    /// Absent: the person's own node.
    belief: HashMap<(u32, u32), (u32, u64)>,
    /// Attach notices in flight: bundle -> (contact, person, node, sign-in time).
    notices: HashMap<BundleId, (u32, u32, u32, u64)>,
    /// Directory registrations in flight: bundle to (person, node).
    registrations: HashMap<BundleId, (u32, u32)>,
    /// The gateways' directory: person to the node they signed in at.
    directory: HashMap<u32, u32>,
    /// Contacts, relocation and notices.
    rng_people: Rng,
    msg_index: HashMap<BundleId, usize>,
    /// Per node: subscribed to the channel.
    members: Vec<u32>,
    fan: Vec<FanMsg>,
    /// Per channel message: its sender and id.
    fan_ids: Vec<(u32, BundleId)>,
    fan_index: HashMap<BundleId, usize>,
    tainted: HashSet<(u32, BundleId)>,
    /// Copies whose path crossed an internet (backbone) hop.
    via_backbone: HashSet<(u32, BundleId)>,
    /// Per node and radio: the node's link on that radio is up (see `availability_s`).
    up: Vec<Vec<bool>>,
    rng_avail: Rng,
    /// Per node: present (see `config::Churn`).
    present: Vec<bool>,
    /// Per node: when it left for good, if it did.
    gone_at: Vec<Option<u64>>,
    /// Battery lives and recharges, with churn.
    rng_battery: Rng,
    /// Nodes (not handsets) per mobility group; the last entry holds roamers.
    by_group: Vec<Vec<u32>>,
    /// Backbone gateways and their catalogs, with `sc.backbone`.
    gw: Option<crate::backbone::Gateways>,
    /// Split gateway knowledge and radio beacons, with `[backbone.split]`.
    split: Option<crate::split::Split>,
    /// Index of the internet radio, if any.
    net_radio: Option<usize>,
    /// Region (H3 resolution 3) of each group's box centre, for region hints.
    group_region: Vec<u64>,
    /// Misbehaviour of each node, if any (index into `sc.adversaries`).
    role: Vec<Option<usize>>,
    responders: Vec<u32>,
    rng_attack: Rng,
    attack_seq: u32,
    /// Declarer nodes, honest ones first; the last `compromised` are attacker-held.
    declarers: Vec<u32>,
    seed: u64,
    /// Beacon discovery state, with `[discovery]`.
    disc: Option<crate::discovery::Discovery>,
    rng_disc: Rng,
    /// Frames on the air, with `[air]`.
    air: Option<crate::channel::Air>,
    rng_ch: Rng,
    pub(crate) m: Counters,
}

impl<P: ForwardingPolicy> World<P> {
    /// Build a world. `make_policy` creates each node's routing policy.
    pub fn new(sc: Scenario, seed: u64, mut make_policy: impl FnMut(NodeId) -> P) -> Self {
        // Roles and credentials use their own stream so that adding adversaries does
        // not change anything else about the run.
        let mut rng_roles = Rng::new(seed, 5);
        let mut role = Vec::with_capacity(sc.nodes as usize);
        let mut credentialed = Vec::with_capacity(sc.nodes as usize);
        for _ in 0..sc.nodes {
            let mut r = None;
            let mut x = rng_roles.f64();
            for (k, a) in sc.adversaries.iter().enumerate() {
                if x < a.fraction {
                    r = Some(k);
                    break;
                }
                x -= a.fraction;
            }
            role.push(r);
            credentialed.push(rng_roles.chance(sc.responder_fraction));
        }
        let hs = sc.handsets.clone();
        let handsets = hs.as_ref().map_or(0, |h| h.count);
        // Handsets come after the nodes; they have no adversary role or credential.
        role.resize(role.len() + handsets as usize, None);
        credentialed.resize(credentialed.len() + handsets as usize, false);
        let n = (sc.nodes + handsets) as usize;
        assert!(
            sc.store_bundles <= STORE_CAP
                && hs.as_ref().is_none_or(|h| h.store_bundles <= STORE_CAP),
            "store_bundles above the compiled STORE_CAP"
        );
        for (i, r) in sc.radios.iter().enumerate() {
            assert!(
                sc.radios[..i].iter().all(|q| q.carrier != r.carrier),
                "each radio in a scenario needs its own carrier class"
            );
        }
        let mut setup = Rng::new(seed, 1);
        let legal = sc.legal_matrix();
        let routing = sc.routing_matrix();
        let mut rng_mob = Rng::new(seed, 2);
        let rng_traffic = Rng::new(seed, 3);
        let rng_loss = Rng::new(seed, 4);
        let mut engines = Vec::with_capacity(n);
        let mut mobile = Vec::with_capacity(n);
        let mut fitted: Vec<Vec<bool>> = Vec::with_capacity(n);
        let mut buckets = Vec::with_capacity(n);
        for i in 0..sc.nodes {
            let reg = RegProfile {
                amateur_licensed: setup.chance(sc.amateur_fraction),
                bridge: setup.chance(sc.bridge_fraction),
                mode: sc.mesh_mode,
                // Scenarios measure routing over amateur links open to all senders.
                third_party: am_types::ThirdPartyTraffic::Always,
            };
            mobile.push(!setup.chance(sc.mobility.static_fraction));
            fitted.push(
                sc.radios
                    .iter()
                    .map(|r| match r.carrier {
                        CarrierClass::Amateur => {
                            reg.amateur_licensed
                                && r.licensed_fraction.is_none_or(|f| setup.chance(f))
                        }
                        _ => setup.chance(r.fraction),
                    })
                    .collect(),
            );
            let mut b = [Bucket::new(1000); CarrierClass::COUNT];
            for r in &sc.radios {
                b[r.carrier.index()] = Bucket::new(r.duty_cycle_permille);
            }
            buckets.push(b);
            let mut e = Engine::new(id(i), reg, make_policy(id(i)));
            e.set_legal_matrix(legal);
            e.set_routing_matrix(routing);
            e.set_store_limit(sc.store_bundles, am_types::Timestamp(0));
            e.set_credentialed(credentialed[i as usize]);
            e.set_policing(dtn_core::Policing {
                enabled: sc.policing,
                per_neighbour: sc.fair_share,
                ..dtn_core::Policing::default()
            });
            if !mobile[i as usize] && sc.mobility.static_hint < 1.0 {
                e.policy_mut()
                    .set_mobility_hint(sc.mobility.static_hint as f32);
            }
            if role[i as usize].map(|k| sc.adversaries[k].behaviour) == Some(Behaviour::ProphetLiar)
            {
                e.policy_mut().overclaim();
            }
            engines.push(e);
        }
        // Handsets draw from their own streams, so adding them leaves the nodes' world
        // (licences, radios, mobility) exactly as it was.
        let mut setup_h = Rng::new(seed, 9);
        let mut ios = vec![false; sc.nodes as usize];
        if let Some(hc) = &hs {
            for i in sc.nodes..sc.nodes + hc.count {
                let reg = RegProfile {
                    amateur_licensed: false,
                    bridge: false,
                    mode: sc.mesh_mode,
                    // Scenarios measure routing over amateur links open to all senders.
                    third_party: am_types::ThirdPartyTraffic::Always,
                };
                mobile.push(!setup_h.chance(sc.mobility.static_fraction));
                ios.push(setup_h.chance(hc.ios_fraction));
                fitted.push(sc.radios.iter().map(|r| r.handsets).collect());
                let mut b = [Bucket::new(1000); CarrierClass::COUNT];
                for r in &sc.radios {
                    b[r.carrier.index()] = Bucket::new(
                        r.handset_duty_cycle_permille
                            .unwrap_or(r.duty_cycle_permille),
                    );
                }
                buckets.push(b);
                let mut e = Engine::new(id(i), reg, make_policy(id(i)));
                e.set_legal_matrix(legal);
                e.set_routing_matrix(routing);
                e.set_store_limit(hc.store_bundles, am_types::Timestamp(0));
                e.set_policing(dtn_core::Policing {
                    enabled: sc.policing,
                    per_neighbour: sc.fair_share,
                    ..dtn_core::Policing::default()
                });
                e.set_leaf(hc.role == crate::config::HandsetRole::Leaf);
                engines.push(e);
            }
        }
        // Channel membership from its own stream.
        let mut members = Vec::new();
        if let Some(ch) = &sc.channel {
            let mut rng_ch = Rng::new(seed, 12);
            for (i, e) in engines.iter_mut().enumerate() {
                if rng_ch.chance(ch.member_fraction) && e.join_channel(CHANNEL).is_ok() {
                    members.push(i as u32);
                }
            }
        }
        let [w, h] = sc.area_m;
        let mut home = Vec::with_capacity(n);
        let mut acc = 0.0;
        let mut bounds = Vec::new();
        for g in &sc.mobility.groups {
            acc += g.fraction;
            bounds.push((acc, g.area_m));
        }
        // Groups are filled in index order within each kind, nodes then handsets.
        let mut group = Vec::with_capacity(n);
        for i in 0..n {
            let (k, size) = if i < sc.nodes as usize {
                (i, sc.nodes as usize)
            } else {
                (i - sc.nodes as usize, handsets as usize)
            };
            let g = bounds
                .iter()
                .position(|(frac, _)| k < (frac * size as f64).round() as usize);
            group.push(g);
            home.push(g.map_or([0.0, 0.0, w, h], |k| bounds[k].1));
        }
        // Radios fitted per group go to each group's first static nodes.
        let mut by_group = vec![Vec::new(); bounds.len() + 1];
        for i in 0..sc.nodes as usize {
            by_group[group[i].unwrap_or(bounds.len())].push(i as u32);
        }
        let (mut honest_gw, mut fake_gw) = (Vec::new(), Vec::new());
        for (ri, r) in sc.radios.iter().enumerate() {
            let Some(k) = r.per_group else { continue };
            // With backbone routing, fake gateways are the next static sites.
            let f = match (&sc.backbone, r.carrier) {
                (Some(b), CarrierClass::Internet) => b.fake_per_group,
                _ => 0,
            };
            for fv in &mut fitted {
                fv[ri] = false;
            }
            for (g, members) in by_group[..bounds.len()].iter().enumerate() {
                let sites: Vec<u32> = members
                    .iter()
                    .copied()
                    .filter(|&i| !mobile[i as usize])
                    .take((k + f) as usize)
                    .collect();
                assert!(
                    sites.len() == (k + f) as usize,
                    "group {g} has fewer than {} static nodes for per_group",
                    k + f
                );
                for (j, i) in sites.into_iter().enumerate() {
                    fitted[i as usize][ri] = true;
                    if r.carrier == CarrierClass::Internet {
                        if j < k as usize {
                            honest_gw.push(i);
                        } else {
                            fake_gw.push(i);
                        }
                    }
                }
            }
        }
        let net_radio = sc
            .radios
            .iter()
            .position(|r| r.carrier == CarrierClass::Internet);
        if let Some(ri) = net_radio.filter(|&ri| sc.radios[ri].per_group.is_none()) {
            for (i, f) in fitted.iter().enumerate().take(sc.nodes as usize) {
                if f[ri] {
                    honest_gw.push(i as u32);
                }
            }
        }
        let mut pos = Vec::with_capacity(n);
        let mut waypoint = Vec::with_capacity(n);
        let mut speed = Vec::with_capacity(n);
        let [s0, s1] = sc.mobility.speed_mps;
        let mut rng_mob_h = Rng::new(seed, 10);
        // Hotspot centres, per group box, from their own stream.
        let mut hotspots: Vec<Vec<[f64; 2]>> = Vec::new();
        if let Some(hc) = &sc.mobility.hotspots {
            let mut rng_hs = Rng::new(seed, 11);
            for g in &sc.mobility.groups {
                let b = g.area_m;
                hotspots.push(
                    (0..hc.per_group)
                        .map(|_| [rng_hs.range(b[0], b[2]), rng_hs.range(b[1], b[3])])
                        .collect(),
                );
            }
            if hotspots.is_empty() {
                hotspots.push(
                    (0..hc.per_group)
                        .map(|_| [rng_hs.range(0.0, w), rng_hs.range(0.0, h)])
                        .collect(),
                );
            }
        }
        for (i, b) in home.iter().enumerate() {
            let r = if i < sc.nodes as usize {
                &mut rng_mob
            } else {
                &mut rng_mob_h
            };
            let mut p = [r.range(b[0], b[2]), r.range(b[1], b[3])];
            if !mobile[i]
                && i < sc.nodes as usize
                && sc.mobility.hotspots.as_ref().is_some_and(|h| h.static_at)
            {
                let pool: Vec<[f64; 2]> = match group[i] {
                    Some(g) if g < hotspots.len() => hotspots[g].clone(),
                    _ => hotspots.iter().flatten().copied().collect(),
                };
                if !pool.is_empty() {
                    p = pool[i % pool.len()];
                }
            }
            pos.push(p);
            let wp = pick_waypoint(r, *b, group[i], &hotspots, &sc);
            waypoint.push(wp);
            speed.push(r.range(s0, s1));
        }
        let mut group_region = Vec::new();
        let mut gw = None;
        let mut split = None;
        if let Some(b) = &sc.backbone {
            use am_geo::Cell;
            let mut regions: Vec<Cell> = Vec::new();
            for (_, area) in &bounds {
                let c = [(area[0] + area[2]) / 2.0, (area[1] + area[3]) / 2.0];
                let r = crate::backbone::cell(b, c, Cell::REGION_RES);
                group_region.push(r.to_u64());
                if !regions.contains(&r) {
                    regions.push(r);
                }
            }
            let pos_ref = &pos;
            let g = crate::backbone::Gateways::new(
                b.clone(),
                seed,
                &honest_gw,
                &fake_gw,
                n,
                regions,
                |i| pos_ref[i as usize],
            );
            split = b.split.clone().map(|s| {
                crate::split::Split::new(s, &g.nodes, |i| pos_ref[i as usize], n, b.ttl_min)
            });
            gw = Some(g);
        }
        let responders: Vec<u32> = (0..sc.nodes)
            .filter(|&i| credentialed[i as usize] && role[i as usize].is_none())
            .collect();
        let mut declarers = Vec::new();
        if let Some(em) = &sc.emergency {
            assert!(em.declarers <= 32, "at most 32 declarers");
            assert!(em.compromised <= em.declarers, "compromised > declarers");
            let mut rng_decl = Rng::new(seed, 7);
            let mut pool: Vec<u32> = if responders.len() >= usize::from(em.declarers) {
                responders.clone()
            } else {
                (0..sc.nodes)
                    .filter(|&i| role[i as usize].is_none())
                    .collect()
            };
            for k in 0..usize::from(em.declarers).min(pool.len()) {
                let j = k + rng_decl.below((pool.len() - k) as u32) as usize;
                pool.swap(k, j);
                declarers.push(pool[k]);
            }
            for (i, e) in engines.iter_mut().enumerate() {
                e.set_mode_config(dtn_core::ModeConfig {
                    k: em.k,
                    declarer: declarers
                        .iter()
                        .position(|&d| d as usize == i)
                        .map(|p| p as u8),
                    auto_sos_senders: em.auto_sos_senders,
                    auto_by_neighbour: em.auto_by_neighbour,
                    ..dtn_core::ModeConfig::default()
                });
            }
        }
        Self {
            now: 0,
            engines,
            pos,
            waypoint,
            speed,
            pause_until: vec![0; n],
            mobile,
            home,
            group,
            fitted,
            buckets,
            hello_at: vec![vec![(0, None); sc.radios.len()]; n],
            conns: BTreeMap::new(),
            adj: vec![Vec::new(); n],
            queue: BinaryHeap::new(),
            seq: 0,
            next_gen: 0,
            rng_mob,
            rng_mob_h,
            ios,
            hotspots,
            rng_traffic,
            rng_loss,
            msgs: Vec::new(),
            msg_dst: Vec::new(),
            msg_src: Vec::new(),
            person_at: (0..n as u32).map(Some).collect(),
            moved_at: vec![None; n],
            heading: vec![None; n],
            held: HashMap::new(),
            contacts: Vec::new(),
            belief: HashMap::new(),
            notices: HashMap::new(),
            registrations: HashMap::new(),
            directory: HashMap::new(),
            rng_people: Rng::new(seed, 16),
            msg_index: HashMap::new(),
            members,
            fan: Vec::new(),
            fan_ids: Vec::new(),
            fan_index: HashMap::new(),
            tainted: HashSet::new(),
            via_backbone: HashSet::new(),
            up: vec![vec![true; sc.radios.len()]; n],
            rng_avail: Rng::new(seed, 13),
            present: vec![true; n],
            gone_at: vec![None; n],
            rng_battery: Rng::new(seed, 15),
            by_group,
            gw,
            split,
            net_radio,
            group_region,
            responders,
            role,
            rng_attack: Rng::new(seed, 6),
            attack_seq: 0,
            declarers,
            seed,
            disc: sc
                .discovery
                .as_ref()
                .map(|_| crate::discovery::Discovery::new(n, sc.radios.len())),
            rng_disc: Rng::new(seed, 21),
            air: sc
                .air
                .as_ref()
                .map(|_| crate::channel::Air::new(sc.radios.len())),
            rng_ch: Rng::new(seed, 22),
            m: Counters::default(),
            sc,
        }
    }

    fn at(&mut self, t: u64, ev: Ev) {
        self.seq += 1;
        self.queue.push(Reverse((t, self.seq, ev)));
    }

    /// Run to the end and return messages and counters.
    pub fn run(mut self) -> (Scenario, Vec<Msg>, Vec<FanMsg>, Counters) {
        let end = self.sc.duration_s * 1000;
        self.backbone_roles();
        self.churn_setup();
        self.contacts_setup();
        self.at(0, Ev::Step);
        self.at(60_000, Ev::Tick);
        let first = self.sc.traffic.start_s * 1000 + self.next_gap();
        self.at(first, Ev::Generate);
        for (ri, r) in self.sc.radios.clone().iter().enumerate() {
            let Some([mean_up, _]) = r.availability_s else {
                continue;
            };
            for i in 0..self.fitted.len() {
                if self.fitted[i][ri] {
                    let t = (self.rng_avail.exp(mean_up * 1000.0)) as u64;
                    self.at(
                        t,
                        Ev::Flip {
                            node: i as u32,
                            r: ri,
                        },
                    );
                }
            }
        }
        if let Some(d) = self.sc.discovery.clone() {
            for (ri, r) in self.sc.radios.clone().iter().enumerate() {
                if !crate::discovery::DiscoveryCfg::applies(r) {
                    continue;
                }
                let iv = d.interval_ms(r);
                for i in 0..self.fitted.len() {
                    if self.fitted[i][ri] {
                        let t = (self.rng_disc.f64() * iv) as u64;
                        self.at(
                            t,
                            Ev::Beacon {
                                node: i as u32,
                                r: ri,
                            },
                        );
                    }
                }
            }
        }
        for i in 0..self.sc.nodes {
            if let Some(gap) = self.attack_gap(i) {
                self.at(self.sc.traffic.start_s * 1000 + gap, Ev::Attack { node: i });
            }
        }
        if let Some(em) = self.sc.emergency.clone() {
            let n = self.declarers.len();
            let bad = usize::from(em.compromised).min(n);
            if let Some(t0) = em.declare_at_s {
                let mut rng_react = Rng::new(self.seed, 8);
                for k in 0..n {
                    let d = (rng_react.f64() * em.react_s * 1000.0) as u64;
                    let node = self.declarers[k];
                    self.at(t0 * 1000 + d, Ev::Declare { node });
                }
            }
            if let Some(tf) = em.forge_at_s {
                for k in n - bad..n {
                    let node = self.declarers[k];
                    self.at(tf * 1000, Ev::Declare { node });
                }
            }
        }
        while let Some(Reverse((t, _, ev))) = self.queue.pop() {
            if t > end {
                break;
            }
            self.now = t;
            match ev {
                Ev::Presence { node, change } => self.presence(node, change),
                Ev::SignIn { person, node } => self.sign_in(person, node),
                Ev::Step => self.step(),
                Ev::Tick => self.tick(),
                Ev::Generate => self.generate(),
                Ev::Attack { node } => self.attack(node),
                Ev::Flip { node, r } => {
                    let up = &mut self.up[node as usize][r];
                    *up = !*up;
                    let [mean_up, mean_down] =
                        self.sc.radios[r].availability_s.unwrap_or([1.0, 1.0]);
                    let mean = if *up { mean_up } else { mean_down };
                    let t = self.now + (self.rng_avail.exp(mean * 1000.0)) as u64;
                    self.at(t, Ev::Flip { node, r });
                    self.backbone_roles();
                }
                Ev::Declare { node } => {
                    self.engines[node as usize].declare(
                        1,
                        am_types::MeshMode::Emergency,
                        am_types::Timestamp(self.now),
                    );
                }
                Ev::Cancel { k } => {
                    let (src, bid) = self.fan_ids[k as usize];
                    let t = am_types::Timestamp(self.now);
                    if self.engines[src as usize].cancel(&bid, t) {
                        self.fan[k as usize].cancelled_ms = Some(self.now);
                    }
                }
                Ev::Hello {
                    a,
                    b,
                    r,
                    gen,
                    from_a,
                } => self.hello((a, b, r), gen, from_a),
                Ev::TxDone { a, b, r, gen } => self.tx_done((a, b, r), gen),
                Ev::Refresh { a, b, r, gen } => self.refresh((a, b, r), gen),
                Ev::Beacon { node, r } => self.beacon(node, r, true),
                Ev::BeaconRetry { node, r } => self.beacon(node, r, false),
                Ev::BeaconEnd { node, r, start } => {
                    self.discover(node, r, true, Some((start, self.now)));
                }
                Ev::Heard { node, r } => self.discover(node, r, false, None),
                Ev::Close { a, b, r, gen } => self.close((a, b, r), gen),
                Ev::Retry { a, b, r, gen } => {
                    if let Some(c) = self.conns.get_mut(&(a, b, r)) {
                        if c.gen == gen {
                            c.retry_pending = false;
                            self.pump((a, b, r));
                        }
                    }
                }
            }
        }
        self.m.final_store_occupancy = self.engines.iter().map(|e| e.store().len()).sum();
        for e in &self.engines {
            let p = e.police_stats();
            self.m.demoted_unsigned += u64::from(p.demoted_unsigned);
            self.m.demoted_uncredentialed += u64::from(p.demoted_uncredentialed);
            self.m.demoted_rate += u64::from(p.demoted_rate);
            self.m.quota_evictions += u64::from(p.quota_evictions);
            self.m.tombstones_refused += u64::from(e.tombstones_refused());
        }
        self.m.channel_copies_at_end = self.channel_copies();
        for (m, &(dst, expires)) in self.msgs.iter_mut().zip(&self.msg_dst) {
            let before = |g: u64| g < expires && m.delivered_ms.is_none_or(|d| g < d);
            if let Some(g) = self.moved_at.get(dst as usize).copied().flatten() {
                m.dst_moved = before(g);
            } else if let Some(g) = self.gone_at.get(dst as usize).copied().flatten() {
                m.dst_left = before(g);
            }
        }
        if let Some(g) = &self.gw {
            self.m.catalog_sync_bytes = g.sync_bytes;
            self.m.catalog_refused = g.refused;
        }
        if let Some(d) = self.disc.as_mut() {
            self.m.disc_latency_s = d.latency_stats();
            let fitted: u64 = self
                .sc
                .radios
                .iter()
                .enumerate()
                .filter(|(_, r)| crate::discovery::DiscoveryCfg::applies(r))
                .map(|(ri, _)| self.fitted.iter().filter(|f| f[ri]).count() as u64)
                .sum();
            self.m.disc_airtime_share =
                self.m.disc_beacon_airtime_ms as f64 / (fitted.max(1) * end) as f64;
        }
        if let Some(s) = &self.split {
            self.m.backbone_heal_s = s.healed_ms.map(|t| t.saturating_sub(s.from_ms()) / 1000);
            self.m.backbone_split_minutes = s.split_minutes;
            self.m.beacons_sent = s.beacons_sent;
            self.m.beacon_bytes = s.beacon_bytes;
            self.m.beacon_splits_seen = s.splits_seen;
        }
        (self.sc, self.msgs, self.fan, self.m)
    }

    fn next_gap(&mut self) -> u64 {
        let rate = self.sc.traffic.msgs_per_hour.max(1e-9);
        (self.rng_traffic.exp(3_600_000.0 / rate)) as u64
    }

    // ---- mobility and contacts -------------------------------------------------------

    fn step(&mut self) {
        let dt = self.sc.step_s;
        let [p0, p1] = self.sc.mobility.pause_s;
        let [s0, s1] = self.sc.mobility.speed_mps;
        for i in 0..self.pos.len() {
            if !self.mobile[i] || self.pause_until[i] > self.now {
                continue;
            }
            let [x, y] = self.pos[i];
            let [tx, ty] = self.waypoint[i];
            let (dx, dy) = (tx - x, ty - y);
            let dist = dx.hypot(dy);
            let travel = self.speed[i] * dt;
            if dist <= travel {
                self.pos[i] = [tx, ty];
                let r = if i < self.sc.nodes as usize {
                    &mut self.rng_mob
                } else {
                    &mut self.rng_mob_h
                };
                let pause = r.range(p0, p1);
                self.pause_until[i] = self.now + (pause * 1000.0) as u64;
                let b = self.home[i];
                self.waypoint[i] = pick_waypoint(r, b, self.group[i], &self.hotspots, &self.sc);
                self.speed[i] = r.range(s0, s1);
            } else {
                self.pos[i] = [x + dx / dist * travel, y + dy / dist * travel];
            }
        }
        let desired = self.detect();
        // Merge two sorted sequences: open links and links now in range.
        let mut down = Vec::new();
        let mut up = Vec::new();
        {
            let mut open = self.conns.keys().copied().peekable();
            let mut want = desired.iter().copied().peekable();
            loop {
                match (open.peek().copied(), want.peek().copied()) {
                    (None, None) => break,
                    (Some(k), None) => {
                        down.push(k);
                        open.next();
                    }
                    (None, Some(k)) => {
                        up.push(k);
                        want.next();
                    }
                    (Some(ko), Some(kw)) => match ko.cmp(&kw) {
                        std::cmp::Ordering::Less => {
                            down.push(ko);
                            open.next();
                        }
                        std::cmp::Ordering::Greater => {
                            up.push(kw);
                            want.next();
                        }
                        std::cmp::Ordering::Equal => {
                            open.next();
                            want.next();
                        }
                    },
                }
            }
        }
        for k in down {
            self.contact_down(k);
        }
        if let Some(d) = self.disc.as_mut() {
            // Pairs waiting to hear each other that are no longer in range were missed.
            let gone: Vec<((u32, u32, usize), u64)> = d
                .pending
                .iter()
                .filter(|(k, _)| desired.binary_search(k).is_err())
                .map(|(k, t)| (*k, *t))
                .collect();
            for (k, since) in gone {
                d.forget(k);
                if !d.heard.remove(&k) {
                    self.m.disc_missed += 1;
                    self.m.disc_missed_s += (self.now - since) / 1000;
                }
            }
        }
        for k in up {
            if self.beaconed(k.2) {
                let d = self.disc.as_mut().expect("beaconed");
                if !d.pending.contains_key(&k) {
                    d.wait(k, self.now);
                }
            } else {
                self.contact_up(k);
            }
        }
        self.at(self.now + (dt * 1000.0) as u64, Ev::Step);
    }

    /// Links in range as (node, node, radio index), sorted. A pair in range on several
    /// radios has one link per radio.
    fn detect(&self) -> Vec<(u32, u32, usize)> {
        let mut out: Vec<(u32, u32, usize)> = Vec::new();
        let [w, h] = self.sc.area_m;
        for (ri, r) in self.sc.radios.iter().enumerate() {
            let active: Vec<&crate::config::Condition> = self
                .sc
                .conditions
                .iter()
                .filter(|c| c.carrier == r.carrier && c.active(self.now))
                .collect();
            // Cells must cover the largest range any condition can produce.
            let max_factor = active.iter().map(|c| c.range_factor).fold(1.0f64, f64::max);
            let cell = (r.range_m * max_factor).max(1.0);
            let range_for = |p: [f64; 2], q: [f64; 2]| {
                let mut f = 1.0;
                for c in &active {
                    if c.covers(p) || c.covers(q) {
                        f *= c.range_factor;
                    }
                }
                r.range_m * f
            };
            let gw = (w / cell).ceil().max(1.0) as usize;
            let gh = (h / cell).ceil().max(1.0) as usize;
            let cell_of = |p: [f64; 2]| {
                let cx = ((p[0] / cell) as usize).min(gw - 1);
                let cy = ((p[1] / cell) as usize).min(gh - 1);
                (cx, cy)
            };
            // Counting sort of fitted nodes into a dense grid.
            let mut start = vec![0u32; gw * gh + 1];
            let on = |i: usize| self.fitted[i][ri] && self.up[i][ri] && self.present[i];
            for (i, p) in self.pos.iter().enumerate() {
                if on(i) {
                    let (cx, cy) = cell_of(*p);
                    start[cy * gw + cx + 1] += 1;
                }
            }
            for k in 1..start.len() {
                start[k] += start[k - 1];
            }
            let mut fill = start.clone();
            let mut members = vec![0u32; start[gw * gh] as usize];
            for (i, p) in self.pos.iter().enumerate() {
                if on(i) {
                    let (cx, cy) = cell_of(*p);
                    let slot = &mut fill[cy * gw + cx];
                    members[*slot as usize] = i as u32;
                    *slot += 1;
                }
            }
            for (i, p) in self.pos.iter().enumerate() {
                if !on(i) {
                    continue;
                }
                let (cx, cy) = cell_of(*p);
                for gy in cy.saturating_sub(1)..=(cy + 1).min(gh - 1) {
                    for gx in cx.saturating_sub(1)..=(cx + 1).min(gw - 1) {
                        let c = gy * gw + gx;
                        for &j in &members[start[c] as usize..start[c + 1] as usize] {
                            if j as usize <= i {
                                continue;
                            }
                            let q = self.pos[j as usize];
                            let d2 = (p[0] - q[0]).powi(2) + (p[1] - q[1]).powi(2);
                            if d2 > cell * cell {
                                continue;
                            }
                            let range = if active.is_empty() {
                                r.range_m
                            } else {
                                range_for(*p, q)
                            };
                            if d2 <= range * range
                                && !(r.carrier == CarrierClass::Proximity
                                    && self.ios[i]
                                    && self.ios[j as usize])
                            {
                                out.push((i as u32, j, ri));
                            }
                        }
                    }
                }
            }
        }
        out.sort_unstable();
        out
    }

    fn contact_up(&mut self, (a, b, radio): (u32, u32, usize)) {
        let r = &self.sc.radios[radio];
        let link = LinkProfile {
            carrier: r.carrier,
            bitrate_bps: r.bitrate_bps,
            duty_cycle_permille: r.duty_cycle_permille,
            // The simulator's caps count body bits only, as its own airtime model does.
            air: dtn_core::AirCost::NONE,
        };
        // Law-oblivious engines are told the amateur link is an encryption-permitting
        // carrier. Internet is used as the label so it stays distinct from the
        // licence-free link to the same peer.
        let seen = match (self.sc.law, link.carrier) {
            (LawMode::Oblivious, CarrierClass::Amateur) => LinkProfile {
                carrier: CarrierClass::Internet,
                ..link
            },
            _ => link,
        };
        self.backbone_sync(a, b, link.carrier);
        self.beacons_meet(a, b, link.carrier);
        let now_ts = am_types::Timestamp(self.now);
        let ha = self.engines[a as usize]
            .contact_up(id(b), seen, now_ts)
            .map(|h| self.maybe_lie(a, h));
        let hb = self.engines[b as usize]
            .contact_up(id(a), seen, now_ts)
            .map(|h| self.maybe_lie(b, h));
        self.next_gen += 1;
        let gen = self.next_gen;
        self.m.contacts += 1;
        let mut conn = Conn {
            gen,
            link,
            seen: seen.carrier,
            refused: false,
            hello_a: None,
            hello_b: None,
            hellos_left: 2,
            busy: false,
            in_flight: None,
            a_next: true,
            retry_pending: false,
            slot: 0,
            tx: None,
        };
        match (ha, hb) {
            (Ok(ha), Ok(hb)) => {
                let la = self.engines[a as usize].hello_wire_len(&ha);
                let lb = self.engines[b as usize].hello_wire_len(&hb);
                let slot = self.call_slot(a, b, radio);
                conn.slot = slot;
                let (sa, sb) = if slot > 0 {
                    (Some((b, slot)), Some((a, slot)))
                } else {
                    (None, None)
                };
                let ta = self.hello_time(a, radio, &link, la, true, sa);
                let tb = self.hello_time(b, radio, &link, lb, true, sb);
                conn.hello_a = Some(ha);
                conn.hello_b = Some(hb);
                self.at(
                    ta,
                    Ev::Hello {
                        a,
                        b,
                        r: radio,
                        gen,
                        from_a: true,
                    },
                );
                self.at(
                    tb,
                    Ev::Hello {
                        a,
                        b,
                        r: radio,
                        gen,
                        from_a: false,
                    },
                );
            }
            (ra, rb) => {
                if ra.is_ok() {
                    self.engines[a as usize].contact_down(id(b), seen.carrier, now_ts);
                }
                if rb.is_ok() {
                    self.engines[b as usize].contact_down(id(a), seen.carrier, now_ts);
                }
                conn.refused = true;
                self.m.contacts_refused += 1;
            }
        }
        self.conns.insert((a, b, radio), conn);
        self.adj[a as usize].push((b, radio));
        self.adj[b as usize].push((a, radio));
    }

    /// When node `x`'s hello reaches a new neighbour on `link`, charging airtime for a
    /// new broadcast only if none is pending.
    ///
    /// With `[discovery]` on that radio the neighbour is already known, so the first
    /// hello is a directed reply sent at once rather than a shared broadcast.
    ///
    /// With `slot`, the hello is a directed frame to the peer on that working slot
    /// (`hello_on_slot`), sent at once.
    fn hello_time(
        &mut self,
        x: u32,
        r: usize,
        link: &LinkProfile,
        len: usize,
        first: bool,
        slot: Option<(u32, u8)>,
    ) -> u64 {
        if !self.sc.control_airtime {
            return self.now;
        }
        let ci = link.carrier.index();
        let (pending, last_start) = self.hello_at[x as usize][r];
        let direct = slot.is_some()
            || first
                && self.beaconed(r)
                && self.sc.discovery.as_ref().is_some_and(|d| d.direct_hello);
        if !direct && last_start.is_some() && pending >= self.now {
            return pending;
        }
        let interval = (self.sc.hello_interval_s * 1000.0) as u64;
        let start = if direct {
            self.now.max(if last_start.is_some() { pending } else { 0 })
        } else {
            last_start.map_or(self.now, |l| self.now.max(l + interval))
        };
        self.sent_frame(x, r, start);
        let air = airtime_ms(len, link.bitrate_bps);
        let _ = self.buckets[x as usize][ci].take(start, air, true);
        let done = start + air.ceil() as u64;
        if self.shared(r) {
            let (receiver, ch) = slot.map_or((None, 0), |(y, s)| (Some(y), s));
            if ch == 0 {
                self.m.ch_calling_airtime_ms += air.ceil() as u64;
            } else {
                self.m.ch_slot_airtime_ms += air.ceil() as u64;
            }
            if let Some(a) = self.air.as_mut() {
                a.push(
                    r,
                    crate::channel::Tx {
                        sender: x,
                        receiver,
                        ch,
                        start,
                        end: done,
                    },
                );
            }
        }
        self.m.control_bytes += len as u64;
        self.m.hellos += 1;
        self.hello_at[x as usize][r] = (done, Some(start));
        done
    }

    // ---- discovery by beacons -----------------------------------------------------

    /// Whether radio `r` finds neighbours by beacons.
    fn beaconed(&self, r: usize) -> bool {
        self.sc.discovery.is_some() && crate::discovery::DiscoveryCfg::applies(&self.sc.radios[r])
    }

    /// Whether exchanges on radio `r` are lazy (opened on need, closed when idle).
    fn lazy(&self, r: usize) -> bool {
        self.beaconed(r)
            && self
                .sc
                .discovery
                .as_ref()
                .is_some_and(|d| d.lazy(&self.sc.radios[r]))
    }

    /// Node `x` sends a frame other than a beacon on radio `r` at `t`.
    fn sent_frame(&mut self, x: u32, r: usize, t: u64) {
        if !self.beaconed(r) {
            return;
        }
        if let Some(d) = self.disc.as_mut() {
            d.last_tx[x as usize][r] = Some(t);
        }
        if self.sc.discovery.as_ref().is_some_and(|d| d.overhear) {
            self.at(t, Ev::Heard { node: x, r });
        }
    }

    fn beacon(&mut self, node: u32, r: usize, regular: bool) {
        let Some(cfg) = self.sc.discovery.as_ref() else {
            return;
        };
        let radio = &self.sc.radios[r];
        let mut iv = cfg.interval_ms(radio);
        let t = am_types::Timestamp(self.now);
        if self.engines[node as usize].mode(t).0 == am_types::MeshMode::Emergency {
            iv *= cfg.emergency_factor;
        }
        let (jitter, suppress, bytes, bps) =
            (cfg.jitter, cfg.suppress, cfg.bytes(), radio.bitrate_bps);
        let ci = radio.carrier.index();
        let spread = 1.0 + jitter * (2.0 * self.rng_disc.f64() - 1.0);
        if regular {
            self.at(
                self.now + (iv * spread).max(1.0) as u64,
                Ev::Beacon { node, r },
            );
        }
        if !self.present[node as usize] || !self.up[node as usize][r] {
            return;
        }
        let last = self.disc.as_ref().and_then(|d| d.last_tx[node as usize][r]);
        if suppress && last.is_some_and(|l| (self.now.saturating_sub(l) as f64) < iv) {
            self.m.disc_suppressed += 1;
            return;
        }
        let air = airtime_ms(bytes as usize, bps);
        if self.shared(r) {
            if let Some(until) = self.busy_for(r, 0, &[node]) {
                self.m.ch_waits += 1;
                let t = until + self.backoff();
                self.at(t, Ev::BeaconRetry { node, r });
                return;
            }
        }
        if self.buckets[node as usize][ci]
            .take(self.now, air, false)
            .is_err()
        {
            self.m.disc_waits += 1;
            return;
        }
        self.m.disc_beacons += 1;
        self.m.disc_beacon_bytes += u64::from(bytes);
        self.m.disc_beacon_airtime_ms += air.ceil() as u64;
        if self.shared(r) {
            let (start, end) = (self.now, self.now + air.ceil() as u64);
            self.m.ch_calling_airtime_ms += air.ceil() as u64;
            if let Some(a) = self.air.as_mut() {
                a.push(
                    r,
                    crate::channel::Tx {
                        sender: node,
                        receiver: None,
                        ch: 0,
                        start,
                        end,
                    },
                );
            }
            self.at(end, Ev::BeaconEnd { node, r, start });
        } else {
            self.discover(node, r, true, None);
        }
    }

    // ---- shared channels ------------------------------------------------------------

    /// Whether radio `r` shares channels (`[air]`).
    fn shared(&self, r: usize) -> bool {
        self.sc.air.is_some() && crate::channel::ChannelCfg::applies(&self.sc.radios[r])
    }

    /// Whether hellos on radio `r` go on the pair's working slot.
    fn hellos_on_slot(&self, r: usize) -> bool {
        self.shared(r)
            && self.sc.air.as_ref().is_some_and(|c| c.hello_on_slot)
            && self.slots_for(r) > 0
    }

    /// Working slots on radio `r`.
    fn slots_for(&self, r: usize) -> u8 {
        match self.sc.air.as_ref() {
            Some(c) if c.slots_on_duty_cycled || self.sc.radios[r].duty_cycle_permille >= 1000 => {
                c.slots
            }
            _ => 0,
        }
    }

    /// With `hello_on_slot`: `a` calls `b` on the calling channel and they pick the
    /// first slot both hear free (slot 1 if none is). Returns the slot, or 0.
    fn call_slot(&mut self, a: u32, b: u32, r: usize) -> u8 {
        if !self.hellos_on_slot(r) {
            return 0;
        }
        let slots = self.slots_for(r);
        let slot = (1..=slots)
            .find(|&s| self.busy_for(r, s, &[a, b]).is_none())
            .unwrap_or(1);
        let qb = self.sc.air.as_ref().map_or(0, |c| c.qsy_bytes);
        let radio = &self.sc.radios[r];
        let qair = airtime_ms(qb as usize, radio.bitrate_bps);
        let ci = radio.carrier.index();
        let _ = self.buckets[a as usize][ci].take(self.now, qair, true);
        self.m.ch_qsy += 1;
        self.m.control_bytes += u64::from(qb);
        self.m.ch_calling_airtime_ms += qair.ceil() as u64;
        let now = self.now;
        if let Some(x) = self.air.as_mut() {
            x.push(
                r,
                crate::channel::Tx {
                    sender: a,
                    receiver: Some(b),
                    ch: 0,
                    start: now,
                    end: now + qair.ceil() as u64,
                },
            );
        }
        slot
    }

    /// Whether `p` and `q` are in range of each other on radio `r` now.
    fn in_range(&self, r: usize, p: u32, q: u32) -> bool {
        let (a, b) = (self.pos[p as usize], self.pos[q as usize]);
        let range = self.sc.radios[r].range_m;
        (a[0] - b[0]).powi(2) + (a[1] - b[1]).powi(2) <= range * range
    }

    /// Random back-off after a busy channel, ms.
    fn backoff(&mut self) -> u64 {
        let max = self.sc.air.as_ref().map_or(0.0, |c| c.backoff_ms);
        (self.rng_ch.f64() * max) as u64
    }

    /// Until when `nodes` can't use channel `ch` on radio `r`: one of them is sending
    /// or receiving, or (with carrier sense) hears the channel busy. `None`: free now.
    fn busy_for(&self, r: usize, ch: u8, nodes: &[u32]) -> Option<u64> {
        let air = self.air.as_ref()?;
        let cs = self.sc.air.as_ref().is_some_and(|c| c.carrier_sense);
        let mut until: Option<u64> = None;
        for &x in nodes {
            let mut b = air.node_busy_until(r, x, self.now);
            if cs {
                let heard = air.busy_until(r, ch, self.now, |z| z != x && self.in_range(r, z, x));
                b = b.max(heard);
            }
            until = until.max(b);
        }
        until
    }

    /// Whether `y` received `(sender, ch, start, end)` on radio `r`.
    fn received(
        &self,
        r: usize,
        frame: (u32, u8, u64, u64),
        y: u32,
    ) -> Result<(), crate::channel::Lost> {
        let Some(air) = self.air.as_ref() else {
            return Ok(());
        };
        if !self.sc.air.as_ref().is_some_and(|c| c.collisions) {
            return Ok(());
        }
        air.heard(r, frame, y, |z| self.in_range(r, z, y))
    }

    /// Up to `slots` nodes `x` holds bundles addressed to, SOS first ("mail waiting").
    fn hint_of(&self, x: u32, slots: usize) -> Vec<NodeId> {
        let mut out: Vec<NodeId> = Vec::new();
        for sos in [true, false] {
            for m in self.engines[x as usize].store().iter() {
                if out.len() >= slots {
                    return out;
                }
                if (m.tier == am_types::Priority::Sos) != sos {
                    continue;
                }
                if let Destination::Node(n) = m.dst {
                    if n != id(x) && !out.contains(&n) {
                        out.push(n);
                    }
                }
            }
        }
        out
    }

    /// On a lazy radio, whether `y`, hearing `x` (by beacon or other frame), opens an
    /// exchange; `Some(true)` when a hint or its own store named the peer.
    fn should_open(&self, x: u32, y: u32, k: (u32, u32, usize), beacon: bool) -> Option<bool> {
        let cfg = self.sc.discovery.as_ref()?;
        let last = self.disc.as_ref()?.last_exchange.get(&k).copied();
        // SOS traffic that arrived or was created since the pair last spoke.
        let fresh_sos = |n: u32| {
            self.engines[n as usize]
                .store()
                .iter()
                .any(|m| m.tier == am_types::Priority::Sos && last.is_none_or(|l| m.created.0 > l))
        };
        let holds_for = |n: u32, to: u32| {
            self.engines[n as usize]
                .store()
                .iter()
                .any(|m| m.dst == Destination::Node(id(to)))
        };
        if holds_for(y, x) || fresh_sos(y) {
            return Some(true);
        }
        if beacon && (self.hint_of(x, cfg.hint_slots as usize).contains(&id(y)) || fresh_sos(x)) {
            return Some(true);
        }
        if last.is_none_or(|l| (self.now - l) as f64 >= cfg.lazy_refresh_s * 1000.0) {
            return Some(false);
        }
        None
    }

    /// Nodes in range of `x` on radio `r` hear it: waiting pairs become contacts.
    fn discover(&mut self, x: u32, r: usize, beacon: bool, window: Option<(u64, u64)>) {
        if !self.present[x as usize] || !self.up[x as usize][r] {
            return;
        }
        let Some(keys) = self.disc.as_ref().map(|d| d.waiting_for(x, r)) else {
            return;
        };
        let lazy = self.lazy(r);
        for k in keys {
            let y = if k.0 == x { k.1 } else { k.0 };
            if let Some((s, e)) = window {
                match self.received(r, (x, 0, s, e), y) {
                    Ok(()) => {}
                    Err(crate::channel::Lost::Collision) => {
                        self.m.ch_beacon_collisions += 1;
                        continue;
                    }
                    Err(crate::channel::Lost::Deaf) => {
                        self.m.ch_beacon_deaf += 1;
                        continue;
                    }
                }
            }
            let open = if lazy {
                self.should_open(x, y, k, beacon)
            } else {
                Some(false)
            };
            let d = self.disc.as_mut().expect("checked");
            let Some(&since) = d.pending.get(&k) else {
                continue;
            };
            if !d.heard.contains(&k) {
                d.latencies.push(self.now - since);
                self.m.disc_found += 1;
                if !beacon {
                    self.m.disc_found_overheard += 1;
                }
            }
            match open {
                None => {
                    d.heard.insert(k);
                    self.m.disc_declined += 1;
                }
                Some(hinted) => {
                    d.forget(k);
                    d.heard.remove(&k);
                    d.last_exchange.insert(k, self.now);
                    if hinted {
                        self.m.disc_hint_opens += 1;
                    }
                    self.contact_up(k);
                }
            }
        }
    }

    /// Close an idle lazy exchange; the pair waits to hear each other again.
    fn close(&mut self, k: (u32, u32, usize), gen: u64) {
        let Some(c) = self.conns.get(&k) else {
            return;
        };
        if c.gen != gen || c.busy || c.hellos_left > 0 || c.retry_pending {
            return;
        }
        self.contact_down(k);
        self.m.disc_closes += 1;
        let now = self.now;
        if let Some(d) = self.disc.as_mut() {
            d.wait(k, now);
            d.heard.insert(k);
            d.last_exchange.insert(k, now);
        }
    }

    fn contact_down(&mut self, (a, b, r): (u32, u32, usize)) {
        let Some(c) = self.conns.remove(&(a, b, r)) else {
            return;
        };
        if !c.refused {
            let t = am_types::Timestamp(self.now);
            self.engines[a as usize].contact_down(id(b), c.seen, t);
            self.engines[b as usize].contact_down(id(a), c.seen, t);
        }
        if c.in_flight.is_some() {
            self.m.aborted += 1;
        }
        self.adj[a as usize].retain(|&x| x != (b, r));
        self.adj[b as usize].retain(|&x| x != (a, r));
    }

    fn hello(&mut self, (a, b, r): (u32, u32, usize), gen: u64, from_a: bool) {
        let Some(c) = self.conns.get_mut(&(a, b, r)) else {
            return;
        };
        if c.gen != gen {
            return;
        }
        let (h, to) = if from_a {
            (c.hello_a.take(), b)
        } else {
            (c.hello_b.take(), a)
        };
        let was_open = c.hellos_left == 0;
        c.hellos_left = c.hellos_left.saturating_sub(1);
        let ready = c.hellos_left == 0;
        let seen = c.seen;
        if let Some(h) = h {
            let _ = self.engines[to as usize].on_hello(&h, seen, am_types::Timestamp(self.now));
        }
        if self.sc.receipts {
            let from = if from_a { a } else { b };
            let due = self.engines[to as usize].receipts_due(id(from), seen, dtn_core::RECEIPTS);
            self.hand_receipts((a, b, r), to, &due);
        }
        if ready && !was_open {
            // Link open: renew hellos periodically while it lasts.
            let next = self.now + (self.sc.hello_interval_s * 1000.0) as u64;
            self.at(next, Ev::Refresh { a, b, r, gen });
        }
        if ready {
            self.pump((a, b, r));
        }
    }

    /// Node `from` gives its neighbour on contact `k` the receipts of these bundles.
    fn hand_receipts(&mut self, k: (u32, u32, usize), from: u32, ids: &[BundleId]) {
        let Some(link) = self.conns.get(&k).map(|c| c.link) else {
            return;
        };
        if ids.is_empty() {
            return;
        }
        let to = if k.0 == from { k.1 } else { k.0 };
        let len = RECEIPT_HEADER + ids.len() * RECEIPT_BYTES;
        let air = airtime_ms(len, link.bitrate_bps);
        let _ = self.buckets[from as usize][link.carrier.index()].take(self.now, air, true);
        self.sent_frame(from, k.2, self.now);
        self.m.control_bytes += len as u64;
        self.m.receipt_bytes += len as u64;
        for i in ids {
            self.engines[to as usize].settle(i);
            self.engines[from as usize].receipt_told(id(to), i);
            self.engines[to as usize].receipt_told(id(from), i);
        }
    }

    fn refresh(&mut self, (a, b, r): (u32, u32, usize), gen: u64) {
        let Some(c) = self.conns.get(&(a, b, r)) else {
            return;
        };
        if c.gen != gen || c.refused || self.lazy(r) {
            return;
        }
        let (link, seen) = (c.link, c.seen);
        self.backbone_sync(a, b, link.carrier);
        self.beacons_meet(a, b, link.carrier);
        let t = am_types::Timestamp(self.now);
        let ha = self.engines[a as usize]
            .refresh_hello(id(b), seen, t)
            .map(|h| self.maybe_lie(a, h));
        let hb = self.engines[b as usize]
            .refresh_hello(id(a), seen, t)
            .map(|h| self.maybe_lie(b, h));
        let (Some(ha), Some(hb)) = (ha, hb) else {
            return;
        };
        let la = self.engines[a as usize].hello_wire_len(&ha);
        let lb = self.engines[b as usize].hello_wire_len(&hb);
        let slot = self.conns.get(&(a, b, r)).map_or(0, |c| c.slot);
        let (sa, sb) = if slot > 0 && self.hellos_on_slot(r) {
            (Some((b, slot)), Some((a, slot)))
        } else {
            (None, None)
        };
        let ta = self.hello_time(a, r, &link, la, false, sa);
        let tb = self.hello_time(b, r, &link, lb, false, sb);
        if let Some(c) = self.conns.get_mut(&(a, b, r)) {
            c.hello_a = Some(ha);
            c.hello_b = Some(hb);
        }
        self.at(
            ta,
            Ev::Hello {
                a,
                b,
                r,
                gen,
                from_a: true,
            },
        );
        self.at(
            tb,
            Ev::Hello {
                a,
                b,
                r,
                gen,
                from_a: false,
            },
        );
        let next = self.now + (self.sc.hello_interval_s * 1000.0) as u64;
        self.at(next, Ev::Refresh { a, b, r, gen });
    }

    // ---- transfers --------------------------------------------------------------------

    fn pump(&mut self, (a, b, r): (u32, u32, usize)) {
        let now = self.now;
        let Some(c) = self.conns.get(&(a, b, r)) else {
            return;
        };
        if c.refused || c.busy || c.hellos_left > 0 {
            return;
        }
        let order = if c.a_next {
            [(a, b, true), (b, a, false)]
        } else {
            [(b, a, false), (a, b, true)]
        };
        let (link, seen, gen, retry_pending) = (c.link, c.seen, c.gen, c.retry_pending);
        let ci = link.carrier.index();
        let t = am_types::Timestamp(now);
        let mut wait: Option<u64> = None;
        for (from, to, fa) in order {
            let Some(offer) = self.engines[from as usize].next_for(id(to), seen, t) else {
                continue;
            };
            let air = airtime_ms((offer.meta.size + FRAME_HEADER) as usize, link.bitrate_bps);
            // With shared channels: pick a channel both ends can use now, or wait.
            let mut ch = 0u8;
            let mut qsy = false;
            if self.shared(r) {
                let slots = self.slots_for(r);
                let pick = if slots == 0 {
                    self.busy_for(r, 0, &[from, to]).map_or(Ok(0), Err)
                } else {
                    let cur = self.conns.get(&(a, b, r)).map_or(0, |c| c.slot);
                    let sticky = cur > 0 && self.sc.air.as_ref().is_some_and(|c| c.sticky);
                    let order = std::iter::once(cur)
                        .filter(|&s| s > 0)
                        .chain((1..=slots).filter(|&s| s != cur && !sticky));
                    let mut soonest: Option<u64> = None;
                    let mut found = None;
                    for s in order {
                        match self.busy_for(r, s, &[from, to]) {
                            None => {
                                found = Some(s);
                                break;
                            }
                            Some(u) => soonest = Some(soonest.map_or(u, |x| x.min(u))),
                        }
                    }
                    found.ok_or(soonest.unwrap_or(now + 1))
                };
                match pick {
                    Ok(s) => {
                        ch = s;
                        qsy = slots > 0 && self.conns.get(&(a, b, r)).is_some_and(|c| c.slot != s);
                    }
                    Err(until) => {
                        self.m.ch_waits += 1;
                        self.engines[from as usize].tx_done(id(to), seen, false, t);
                        let w = until.saturating_sub(now).max(1) + self.backoff();
                        wait = Some(wait.map_or(w, |x| x.min(w)));
                        continue;
                    }
                }
            }
            match self.buckets[from as usize][ci].take(now, air, false) {
                Ok(()) => {
                    let mut start = now;
                    if qsy {
                        // Ask the peer on the calling channel to move to the slot.
                        let qb = self.sc.air.as_ref().map_or(0, |c| c.qsy_bytes);
                        let qair = airtime_ms(qb as usize, link.bitrate_bps);
                        let _ = self.buckets[from as usize][ci].take(now, qair, true);
                        start = now + qair.ceil() as u64;
                        self.m.ch_qsy += 1;
                        self.m.control_bytes += u64::from(qb);
                        self.m.ch_calling_airtime_ms += qair.ceil() as u64;
                        if let Some(x) = self.air.as_mut() {
                            x.push(
                                r,
                                crate::channel::Tx {
                                    sender: from,
                                    receiver: Some(to),
                                    ch: 0,
                                    start: now,
                                    end: start,
                                },
                            );
                        }
                    }
                    let end = start + air.ceil() as u64;
                    if self.shared(r) {
                        if ch == 0 {
                            self.m.ch_calling_airtime_ms += air.ceil() as u64;
                        } else {
                            self.m.ch_slot_airtime_ms += air.ceil() as u64;
                        }
                        if let Some(x) = self.air.as_mut() {
                            x.push(
                                r,
                                crate::channel::Tx {
                                    sender: from,
                                    receiver: Some(to),
                                    ch,
                                    start,
                                    end,
                                },
                            );
                        }
                    }
                    if let Some(c) = self.conns.get_mut(&(a, b, r)) {
                        c.busy = true;
                        c.in_flight = Some((fa, offer));
                        c.a_next = !fa;
                        c.slot = ch;
                        c.tx = Some((start, end, ch));
                    }
                    self.at(end, Ev::TxDone { a, b, r, gen });
                    self.sent_frame(from, r, start);
                    return;
                }
                Err(w) => {
                    self.engines[from as usize].tx_done(id(to), seen, false, t);
                    wait = Some(wait.map_or(w, |x| x.min(w)));
                }
            }
        }
        if wait.is_none() && self.lazy(r) {
            self.at(now, Ev::Close { a, b, r, gen });
        }
        if let Some(w) = wait {
            if !retry_pending {
                if let Some(c) = self.conns.get_mut(&(a, b, r)) {
                    c.retry_pending = true;
                }
                self.m.duty_cycle_waits += 1;
                self.at(now + w, Ev::Retry { a, b, r, gen });
            }
        }
    }

    fn pump_node(&mut self, n: u32) {
        let peers = self.adj[n as usize].clone();
        for (p, r) in peers {
            self.pump((n.min(p), n.max(p), r));
        }
    }

    fn tx_done(&mut self, (a, b, r): (u32, u32, usize), gen: u64) {
        let Some(c) = self.conns.get_mut(&(a, b, r)) else {
            return;
        };
        if c.gen != gen {
            return;
        }
        let Some((fa, offer)) = c.in_flight.take() else {
            return;
        };
        c.busy = false;
        let (link, seen, frame) = (c.link, c.seen, c.tx.take());
        let (from, to) = if fa { (a, b) } else { (b, a) };
        let t = am_types::Timestamp(self.now);
        let meta = offer.meta;
        if let Some((s, e, ch)) = frame {
            if let Err(lost) = self.received(r, (from, ch, s, e), to) {
                match lost {
                    crate::channel::Lost::Collision => self.m.ch_collisions += 1,
                    crate::channel::Lost::Deaf => self.m.ch_deaf += 1,
                }
                bump(&mut self.m.ch_lost_by_radio, r);
                self.engines[from as usize].tx_done(id(to), seen, false, t);
                self.pump((a, b, r));
                return;
            }
        }
        let loss = self.loss_on(link.carrier, a, b);
        if loss > 0.0 && self.rng_loss.chance(loss) {
            self.m.frames_lost += 1;
            self.engines[from as usize].tx_done(id(to), seen, false, t);
            self.pump((a, b, r));
            return;
        }
        self.m.transmissions += 1;
        bump(&mut self.m.frames_by_radio, r);
        self.m.data_bytes += u64::from(meta.size + FRAME_HEADER);
        if meta.dst.channel().is_some() {
            self.m.channel_transmissions += 1;
            self.m.channel_data_bytes += u64::from(meta.size + FRAME_HEADER);
        }
        if from >= self.sc.nodes || to >= self.sc.nodes {
            self.m.handset_transmissions += 1;
        }
        if link.carrier == CarrierClass::Internet {
            self.m.backbone_transmissions += 1;
            self.m.backbone_data_bytes += u64::from(meta.size + FRAME_HEADER);
        }
        let backbone =
            link.carrier == CarrierClass::Internet || self.via_backbone.contains(&(from, meta.id));
        // Judge the hop against the true link, whatever the engines were told.
        // The mode in force (normal or emergency) is the engine's own.
        let reg_from = *self.engines[from as usize].reg();
        let env = envelope_in(
            self.engines[from as usize].legal_matrix(),
            &link,
            &reg_from,
            self.engines[to as usize].reg(),
        );
        let illegal = !admit(&meta, &env, &reg_from).is_allowed();
        if illegal {
            self.m.violations += 1;
        }
        let tainted = illegal || self.tainted.contains(&(from, meta.id));
        let result = self.engines[to as usize].receive(id(from), meta, t);
        if self.sc.receipts && self.engines[to as usize].is_settled(&meta.id) {
            // It goes with the ack.
            self.hand_receipts((a, b, r), to, &[meta.id]);
        }
        self.engines[from as usize].tx_done(id(to), seen, true, t);
        let mut stored = false;
        match result {
            Received::Delivered if meta.dst.channel().is_some() => {
                if let Some(&ix) = self.fan_index.get(&meta.id) {
                    self.fan[ix].reached_ms.push(self.now);
                }
            }
            Received::Delivered => {
                if let Some(&ix) = self.msg_index.get(&meta.id) {
                    let msg = &mut self.msgs[ix];
                    msg.hops = meta.hops;
                    msg.illegal_path = tainted;
                    msg.via_backbone = backbone;
                    let dst = self.msg_dst[ix].0;
                    let early = self.heading.get(dst as usize).copied().flatten() == Some(to)
                        && self.person_at[dst as usize] != Some(to);
                    if early {
                        // The node holds it until the person signs in.
                        self.held.entry(dst).or_default().push(ix);
                    } else {
                        self.hand_over(ix);
                    }
                } else if let Some((contact, person, node, t)) = self.notices.remove(&meta.id) {
                    self.m.notices_delivered += 1;
                    self.learn(contact, person, node, t);
                } else if let Some((person, node)) = self.registrations.remove(&meta.id) {
                    self.register(person, node);
                }
            }
            Received::DuplicateDelivery => self.m.duplicate_deliveries += 1,
            Received::Stored => stored = true,
            Received::StoredEvicting(v) => {
                self.m.evictions += 1;
                self.tainted.remove(&(to, v.id));
                self.via_backbone.remove(&(to, v.id));
                stored = true;
            }
            Received::Duplicate => self.m.duplicates += 1,
            Received::Rejected => self.m.rejections += 1,
            Received::Expired => self.m.expired_in_transit += 1,
        }
        if stored && self.gw.as_ref().is_some_and(|g| g.fake[to as usize]) {
            self.engines[to as usize].discard(&meta.id);
            self.m.dropped_by_adversary += 1;
            stored = false;
        }
        if stored {
            if let Some(b) = self.behaviour(to) {
                let drop = match b {
                    Behaviour::Blackhole | Behaviour::ProphetLiar => true,
                    Behaviour::Greyhole => {
                        let p = self.role[to as usize]
                            .map_or(0.0, |k| self.sc.adversaries[k].drop_prob);
                        self.rng_attack.chance(p)
                    }
                    _ => false,
                };
                if drop {
                    self.engines[to as usize].discard(&meta.id);
                    self.m.dropped_by_adversary += 1;
                    stored = false;
                }
            }
        }
        if stored && tainted {
            self.tainted.insert((to, meta.id));
        }
        if stored && backbone {
            self.via_backbone.insert((to, meta.id));
        }
        if stored {
            self.redirect(to, meta.id);
        }
        self.pump((a, b, r));
        if stored {
            self.pump_node(to);
        }
    }

    /// Combined frame-loss probability on a link right now.
    fn loss_on(&self, carrier: CarrierClass, a: u32, b: u32) -> f64 {
        let (pa, pb) = (self.pos[a as usize], self.pos[b as usize]);
        let mut keep = 1.0;
        for c in &self.sc.conditions {
            if c.carrier == carrier
                && c.loss > 0.0
                && c.active(self.now)
                && (c.covers(pa) || c.covers(pb))
            {
                keep *= 1.0 - c.loss;
            }
        }
        1.0 - keep
    }

    // ---- traffic and housekeeping -----------------------------------------------------

    fn generate(&mut self) {
        let next = self.now + self.next_gap();
        if next < self.sc.traffic.end_s * 1000 {
            self.at(next, Ev::Generate);
        }
        use crate::config::Endpoints;
        let (base, n) = match &self.sc.handsets {
            Some(h) if h.endpoints == Endpoints::All => (0, self.sc.nodes + h.count),
            Some(h) if h.endpoints == Endpoints::Handsets => (self.sc.nodes, h.count),
            _ => (0, self.sc.nodes),
        };
        if n < 2 {
            return;
        }
        let (mut src, mut dst) = self.draw_pair(base, n);
        // With churn, people only write from someone present, and to someone present
        // or relocated. Without it every node is present and nothing more is drawn.
        let mut tries = 0;
        while !(self.can_send(src) && self.can_receive(dst)) {
            tries += 1;
            if tries > 100 {
                return;
            }
            (src, dst) = self.draw_pair(base, n);
        }
        // With a local fraction, nodes' messages stay in the sender's town that often
        // and otherwise go to another town (with contacts, that was decided when they
        // were drawn).
        if let (Some(f), true) = (
            self.sc.traffic.local_fraction,
            src < self.sc.nodes && self.contacts.is_empty(),
        ) {
            let g = self.group[src as usize].unwrap_or(self.by_group.len() - 1);
            let local = self.rng_traffic.chance(f);
            let pool: Vec<u32> = if local {
                self.by_group[g]
                    .iter()
                    .copied()
                    .filter(|&d| d != src && self.can_receive(d))
                    .collect()
            } else {
                self.by_group
                    .iter()
                    .enumerate()
                    .filter(|(k, _)| *k != g)
                    .flat_map(|(_, m)| m.iter().copied())
                    .filter(|&d| self.can_receive(d))
                    .collect()
            };
            if pool.is_empty() {
                return;
            }
            dst = pool[self.rng_traffic.below(pool.len() as u32) as usize];
        }
        let total: f64 = self.sc.traffic.mix.iter().map(|c| c.weight).sum();
        let mut pick = self.rng_traffic.range(0.0, total);
        let mut tc = &self.sc.traffic.mix[0];
        for c in &self.sc.traffic.mix {
            if pick < c.weight {
                tc = c;
                break;
            }
            pick -= c.weight;
        }
        let needs_credential = matches!(
            tc.class,
            am_types::MessageClass::ResponderOps
                | am_types::MessageClass::SosAck
                | am_types::MessageClass::Bulletin
        );
        if needs_credential && !self.responders.is_empty() && !self.responders.contains(&src) {
            let here: Vec<u32> = if self.sc.churn.is_some() {
                self.responders
                    .iter()
                    .copied()
                    .filter(|&r| self.present[r as usize])
                    .collect()
            } else {
                self.responders.clone()
            };
            if here.is_empty() {
                return;
            }
            src = here[self.rng_traffic.below(here.len() as u32) as usize];
            if src == dst {
                return;
            }
        }
        let tier = tc.tier.unwrap_or(tc.class.rules().default_tier);
        // The person writes from where they are signed in, to where they believe the
        // recipient is (both are the people's own nodes without relocation).
        let Some(from) = self.person_at[src as usize] else {
            return;
        };
        let addr = self.address(src, dst);
        if addr == from {
            return;
        }
        let region = self.hint(addr);
        let opts = Originate {
            label: am_types::OriginLabel::Unlabelled,
            hop_limit: tc.hop_limit,
            copies: tc.copies,
            region,
        };
        if tc.to_channel {
            let tc = tc.clone();
            if self.members.len() < 2 {
                return;
            }
            let src =
                self.members[self.rng_traffic.below(self.members.len() as u32) as usize] as usize;
            let r = self.engines[src].originate_with(
                Destination::Channel(CHANNEL),
                tc.class,
                tier,
                tc.protection,
                tc.size,
                tc.lifetime_s.map(|s| s * 1000),
                opts,
                am_types::Timestamp(self.now),
            );
            match r {
                Ok(meta) => {
                    let k = self.fan.len();
                    self.fan_index.insert(meta.id, k);
                    self.fan_ids.push((src as u32, meta.id));
                    self.fan.push(FanMsg {
                        created_ms: self.now,
                        lifetime_ms: meta.lifetime_ms,
                        audience: self.members.len() as u32 - 1,
                        reached_ms: Vec::new(),
                        cancelled_ms: None,
                    });
                    if let Some(c) = tc.cancel_after_s {
                        self.at(self.now + c * 1000, Ev::Cancel { k: k as u32 });
                    }
                    self.pump_node(src as u32);
                }
                Err(_) => self.m.originate_failed += 1,
            }
            return;
        }
        let r = self.engines[from as usize].originate_with(
            Destination::Node(id(addr)),
            tc.class,
            tier,
            tc.protection,
            tc.size,
            tc.lifetime_s.map(|s| s * 1000),
            opts,
            am_types::Timestamp(self.now),
        );
        let msg = Msg {
            created_ms: self.now,
            tier: tc.class.clamp_tier(tier),
            protection: tc.protection,
            delivered_ms: None,
            hops: 0,
            illegal_path: false,
            via_backbone: false,
            cross: self.group[from as usize] != self.group[addr as usize],
            honest: self.role[src as usize].is_none() && self.role[dst as usize].is_none(),
            attack: false,
            dst_left: false,
            dst_moved: false,
        };
        self.msg_src.push((src, from));
        match r {
            Ok(meta) => {
                self.msg_index.insert(meta.id, self.msgs.len());
                self.msgs.push(Msg {
                    tier: meta.tier,
                    ..msg
                });
                self.msg_dst.push((dst, self.now + meta.lifetime_ms));
                self.redirect(from, meta.id);
                self.pump_node(from);
            }
            Err(_) => {
                self.m.originate_failed += 1;
                self.msgs.push(msg);
                self.msg_dst.push((dst, self.now));
            }
        }
    }

    fn channel_copies(&self) -> u64 {
        self.engines
            .iter()
            .map(|e| {
                e.store()
                    .iter()
                    .filter(|m| m.dst.channel().is_some())
                    .count() as u64
            })
            .sum()
    }

    fn behaviour(&self, n: u32) -> Option<Behaviour> {
        self.role[n as usize].map(|k| self.sc.adversaries[k].behaviour)
    }

    fn maybe_lie(&self, n: u32, mut h: dtn_core::Hello<P::Gossip>) -> dtn_core::Hello<P::Gossip> {
        match self.behaviour(n) {
            Some(Behaviour::SummaryLiar) => h.knows = dtn_core::bloom::Summary::saturated(),
            Some(Behaviour::ForgedCancel) => {
                h.tombstones.clear();
                for m in self.engines[n as usize].store().iter() {
                    if m.id.src == id(n) {
                        continue;
                    }
                    let t = dtn_core::Tombstone {
                        id: m.id,
                        expires: m.expires(),
                        signer: Some(id(n)),
                    };
                    if h.tombstones.push(t).is_err() {
                        break;
                    }
                }
            }
            _ => {}
        }
        h
    }

    fn attack_gap(&mut self, n: u32) -> Option<u64> {
        let a = &self.sc.adversaries[self.role[n as usize]?];
        if !matches!(
            a.behaviour,
            Behaviour::SosFlood | Behaviour::SpoofedSos | Behaviour::SybilSos
        ) || a.rate_per_hour <= 0.0
        {
            return None;
        }
        let mean = 3_600_000.0 / a.rate_per_hour;
        Some(self.rng_attack.exp(mean) as u64)
    }

    /// One attack bundle from flooding node `n`.
    fn attack(&mut self, n: u32) {
        if let Some(gap) = self.attack_gap(n) {
            if self.now + gap < self.sc.traffic.end_s * 1000 {
                self.at(self.now + gap, Ev::Attack { node: n });
            }
        }
        if !self.present[n as usize] {
            return;
        }
        let Some(b) = self.behaviour(n) else {
            return;
        };
        let nodes = self.sc.nodes;
        let dst = self.rng_attack.below(nodes);
        let t = am_types::Timestamp(self.now);
        self.attack_seq = self.attack_seq.wrapping_add(1);
        let (src, auth) = match b {
            Behaviour::SosFlood => (id(n), dtn_core::Auth::Signed),
            // Claims a random real node as source; the signature cannot verify.
            Behaviour::SpoofedSos => (id(self.rng_attack.below(nodes)), dtn_core::Auth::Unsigned),
            // A fresh identity per bundle, each with its own valid key.
            Behaviour::SybilSos => (
                NodeId::from_index(0x8000_0000 | self.attack_seq),
                dtn_core::Auth::Signed,
            ),
            _ => return,
        };
        let meta = dtn_core::BundleMeta {
            id: BundleId {
                src,
                seq: 0x4000_0000 | self.attack_seq,
            },
            dst: Destination::Node(id(dst)),
            class: am_types::MessageClass::Sos,
            tier: am_types::Priority::Sos,
            protection: am_types::Protection::SignedOnly,
            created: t,
            lifetime_ms: am_types::MessageClass::Sos.rules().default_lifetime_ms,
            size: 200,
            copies: self.engines[n as usize]
                .policy()
                .initial_copies(&dtn_core::BundleMeta {
                    id: BundleId { src, seq: 0 },
                    dst: Destination::Node(id(dst)),
                    class: am_types::MessageClass::Sos,
                    tier: am_types::Priority::Sos,
                    protection: am_types::Protection::SignedOnly,
                    created: t,
                    lifetime_ms: 0,
                    size: 200,
                    copies: 1,
                    hops: 0,
                    hop_limit: 0,
                    auth,
                    region: None,
                    backboned: false,
                    label: am_types::OriginLabel::Unlabelled,
                }),
            hops: 0,
            hop_limit: 0,
            auth,
            region: None,
            backboned: false,
            label: am_types::OriginLabel::Unlabelled,
        };
        if self.engines[n as usize].inject(meta, t).is_ok() {
            self.msg_index.insert(meta.id, self.msgs.len());
            self.msgs.push(Msg {
                created_ms: self.now,
                tier: am_types::Priority::Sos,
                protection: am_types::Protection::SignedOnly,
                delivered_ms: None,
                hops: 0,
                illegal_path: false,
                via_backbone: false,
                cross: false,
                honest: false,
                attack: true,
                dst_left: false,
                dst_moved: false,
            });
            self.msg_dst.push((u32::MAX, 0));
            self.msg_src.push((u32::MAX, n));
            self.m.attack_bundles += 1;
            self.pump_node(n);
        }
    }

    // ---- membership churn -------------------------------------------------------------

    /// Decide who is a transient or an evacuee, and schedule arrivals, departures and
    /// the first flat batteries. Uses its own random streams, so a scenario without
    /// churn runs exactly as before.
    fn churn_setup(&mut self) {
        let Some(c) = self.sc.churn.clone() else {
            return;
        };
        let mut r = Rng::new(self.seed, 14);
        let lerp = |w: [f64; 2], u: f64| ((w[0] + (w[1] - w[0]) * u) * 1000.0) as u64;
        for i in 0..self.sc.nodes {
            let k = i as usize;
            // Four draws per node whatever its fate, so changing one fraction does not
            // reshuffle everyone else.
            let (u_kind, u_evac, u_t1, u_t2) = (r.f64(), r.f64(), r.f64(), r.f64());
            if !self.mobile[k] {
                continue;
            }
            if u_kind < c.transient_fraction {
                self.present[k] = false;
                let arrive = lerp(c.arrive_s, u_t1);
                let leave = arrive + lerp(c.dwell_s, u_t2);
                self.at(
                    arrive,
                    Ev::Presence {
                        node: i,
                        change: Change::Arrive,
                    },
                );
                self.at(
                    leave,
                    Ev::Presence {
                        node: i,
                        change: Change::Leave,
                    },
                );
                continue;
            }
            if u_evac < c.evacuate_fraction {
                self.at(
                    lerp(c.evacuate_s, u_t1),
                    Ev::Presence {
                        node: i,
                        change: Change::Evacuate,
                    },
                );
            }
            self.schedule_flat(i);
        }
    }

    fn schedule_flat(&mut self, node: u32) {
        let Some(life) = self.sc.churn.as_ref().and_then(|c| c.battery_s) else {
            return;
        };
        let t = self.now + (self.rng_battery.range(life[0], life[1]) * 1000.0) as u64;
        self.at(
            t,
            Ev::Presence {
                node,
                change: Change::Flat,
            },
        );
    }

    fn presence(&mut self, node: u32, change: Change) {
        let k = node as usize;
        if self.gone_at[k].is_some() {
            return;
        }
        match change {
            Change::Arrive => {
                self.present[k] = true;
                self.m.arrivals += 1;
                let edge = self.sc.churn.as_ref().is_some_and(|c| c.arrive_at_edge);
                let b = self.home[k];
                let r = &mut self.rng_battery;
                let y = r.range(b[1], b[3]);
                self.pos[k] = if edge {
                    [if r.chance(0.5) { b[0] } else { b[2] }, y]
                } else {
                    [r.range(b[0], b[2]), y]
                };
                self.pause_until[k] = self.now;
                self.schedule_flat(node);
            }
            Change::Leave => {
                self.present[k] = false;
                self.gone_at[k] = Some(self.now);
                self.m.departures += 1;
            }
            Change::Evacuate => {
                self.present[k] = false;
                self.gone_at[k] = Some(self.now);
                self.m.departures += 1;
                self.relocate(node);
            }
            Change::Flat => {
                if !self.present[k] {
                    return;
                }
                self.present[k] = false;
                self.m.battery_flat += 1;
                let (p, w) = self
                    .sc
                    .churn
                    .as_ref()
                    .map_or((0.0, [0.0, 0.0]), |c| (c.recharge_fraction, c.recharge_s));
                if self.rng_battery.chance(p) {
                    let t = self.now + (self.rng_battery.range(w[0], w[1]) * 1000.0) as u64;
                    self.at(
                        t,
                        Ev::Presence {
                            node,
                            change: Change::Recharge,
                        },
                    );
                } else {
                    self.gone_at[k] = Some(self.now);
                }
            }
            Change::Recharge => {
                self.present[k] = true;
                self.m.recharged += 1;
                self.schedule_flat(node);
            }
        }
    }

    // ---- people, contacts and care-of addresses -------------------------------------

    /// A sender and a recipient (people). With contacts, the recipient is one of the
    /// sender's; otherwise anyone else. Without contacts the draws are as before.
    fn draw_pair(&mut self, base: u32, n: u32) -> (u32, u32) {
        let src = base + self.rng_traffic.below(n);
        let k = self.contacts.get(src as usize).map_or(0, Vec::len);
        if k > 0 {
            let j = self.rng_traffic.below(k as u32) as usize;
            return (src, self.contacts[src as usize][j]);
        }
        let mut dst = base + self.rng_traffic.below(n - 1);
        if dst >= src {
            dst += 1;
        }
        (src, dst)
    }

    /// Message `ix` reaches its reader now.
    fn hand_over(&mut self, ix: usize) {
        let msg = &mut self.msgs[ix];
        msg.delivered_ms = Some(self.now);
        let created = msg.created_ms;
        if self.relocation().is_some_and(|r| r.reply_via) {
            let (sender, from_node) = self.msg_src[ix];
            let reader = self.msg_dst[ix].0;
            self.learn(reader, sender, from_node, created);
        }
    }

    /// The person is signed in at a node that is present.
    fn can_send(&self, person: u32) -> bool {
        self.person_at[person as usize].is_some_and(|x| self.present[x as usize])
    }

    /// People write to someone present, or to someone relocated (they are alive, but
    /// the sender may not know where).
    fn can_receive(&self, person: u32) -> bool {
        self.present[person as usize] || self.moved_at[person as usize].is_some()
    }

    fn relocation(&self) -> Option<&crate::config::Relocate> {
        self.sc.churn.as_ref().and_then(|c| c.relocate.as_ref())
    }

    /// The node `sender` addresses `person` at.
    fn address(&self, sender: u32, person: u32) -> u32 {
        if self.relocation().is_some_and(|r| r.oracle) {
            let k = person as usize;
            return self.person_at[k].or(self.heading[k]).unwrap_or(person);
        }
        self.belief
            .get(&(sender, person))
            .map_or(person, |&(node, _)| node)
    }

    /// `reader` learns that `person` was at `node` as of `t`; older news is ignored.
    fn learn(&mut self, reader: u32, person: u32, node: u32, t: u64) {
        let n = self.person_at.len() as u32;
        if reader == person || reader >= n || person >= n {
            return;
        }
        let e = self.belief.entry((reader, person)).or_insert((person, 0));
        if t >= e.1 {
            *e = (node, t);
        }
    }

    /// The region hint for a bundle addressed to `node`.
    fn hint(&self, node: u32) -> Option<u64> {
        match &self.sc.backbone {
            Some(b) if b.hints && node < self.sc.nodes => {
                self.group[node as usize].and_then(|g| self.group_region.get(g).copied())
            }
            _ => None,
        }
    }

    /// Give every node `traffic.contacts` contacts, in its own town with probability
    /// `local_fraction`, and make the relation symmetric.
    fn contacts_setup(&mut self) {
        let Some(k) = self.sc.traffic.contacts else {
            return;
        };
        let nodes = self.sc.nodes;
        if nodes < 2 || k == 0 {
            return;
        }
        let mut out: Vec<Vec<u32>> = vec![Vec::new(); self.person_at.len()];
        let towns = self.by_group.len() - 1;
        for i in 0..nodes {
            let g = self.group[i as usize].filter(|&g| g < towns);
            for _ in 0..k {
                let local = self
                    .sc
                    .traffic
                    .local_fraction
                    .map(|f| self.rng_people.chance(f));
                let pool: Vec<u32> = match (local, g) {
                    (Some(true), Some(g)) => self.by_group[g]
                        .iter()
                        .copied()
                        .filter(|&d| d != i)
                        .collect(),
                    (Some(false), Some(g)) => self
                        .by_group
                        .iter()
                        .enumerate()
                        .filter(|(h, _)| *h != g)
                        .flat_map(|(_, m)| m.iter().copied())
                        .collect(),
                    _ => (0..nodes).filter(|&d| d != i).collect(),
                };
                if pool.is_empty() {
                    continue;
                }
                let c = pool[self.rng_people.below(pool.len() as u32) as usize];
                for (a, b) in [(i, c), (c, i)] {
                    if !out[a as usize].contains(&b) {
                        out[a as usize].push(b);
                    }
                }
            }
        }
        self.contacts = out;
    }

    /// An evacuee sets off for a fixed node in another town, if `Churn::relocate`.
    fn relocate(&mut self, person: u32) {
        let Some(r) = self.relocation().cloned() else {
            return;
        };
        let k = person as usize;
        let towns = self.by_group.len() - 1;
        let gateway = |x: u32| self.net_radio.is_some_and(|ri| self.fitted[x as usize][ri]);
        let fixed = |g: usize| -> Vec<u32> {
            self.by_group[g]
                .iter()
                .copied()
                .filter(|&x| !self.mobile[x as usize] && (!r.at_gateway || gateway(x)))
                .collect()
        };
        let options: Vec<usize> = (0..towns)
            .filter(|&g| Some(g) != self.group[k] && !fixed(g).is_empty())
            .collect();
        if options.is_empty() {
            return;
        }
        let g = options[self.rng_people.below(options.len() as u32) as usize];
        let at = fixed(g);
        let node = at[self.rng_people.below(at.len() as u32) as usize];
        let travel = self.rng_people.range(r.travel_s[0], r.travel_s[1]);
        self.moved_at[k] = Some(self.now);
        self.person_at[k] = None;
        self.heading[k] = Some(node);
        self.m.relocated += 1;
        self.at(
            self.now + (travel * 1000.0) as u64,
            Ev::SignIn { person, node },
        );
    }

    /// A relocated person signs in at `node`, and sends attach notices if configured.
    fn sign_in(&mut self, person: u32, node: u32) {
        self.person_at[person as usize] = Some(node);
        self.m.signed_in += 1;
        for ix in self.held.remove(&person).unwrap_or_default() {
            self.hand_over(ix);
        }
        if self.relocation().is_some_and(|r| r.directory) {
            self.send_registration(person, node);
        }
        if !self.relocation().is_some_and(|r| r.notice) {
            return;
        }
        let class = am_types::MessageClass::Chat;
        let tier = class.rules().default_tier;
        for c in self
            .contacts
            .get(person as usize)
            .cloned()
            .unwrap_or_default()
        {
            let addr = self.address(person, c);
            if addr == node {
                continue;
            }
            let opts = Originate {
                hop_limit: 0,
                copies: None,
                label: am_types::OriginLabel::Unlabelled,
                region: self.hint(addr),
            };
            let r = self.engines[node as usize].originate_with(
                Destination::Node(id(addr)),
                class,
                tier,
                am_types::Protection::EndToEnd,
                NOTICE_BYTES,
                None,
                opts,
                am_types::Timestamp(self.now),
            );
            match r {
                Ok(meta) => {
                    self.notices.insert(meta.id, (c, person, node, self.now));
                    self.m.notices_sent += 1;
                }
                Err(_) => self.m.originate_failed += 1,
            }
        }
        self.pump_node(node);
    }

    // ---- the gateways' directory --------------------------------------------------

    /// Register `person` at `node` with the gateways: at once if `node` is a working
    /// gateway, else by a small bundle to a gateway of its town.
    fn send_registration(&mut self, person: u32, node: u32) {
        if self.uplink_ok(node) {
            self.register(person, node);
            return;
        }
        let Some(g) = self.group[node as usize] else {
            return;
        };
        let gws: Vec<u32> = self.by_group[g]
            .iter()
            .copied()
            .filter(|&x| self.net_radio.is_some_and(|ri| self.fitted[x as usize][ri]))
            .collect();
        if gws.is_empty() {
            return;
        }
        let to = gws[self.rng_people.below(gws.len() as u32) as usize];
        let class = am_types::MessageClass::Chat;
        let opts = Originate {
            hop_limit: 0,
            copies: None,
            label: am_types::OriginLabel::Unlabelled,
            region: self.hint(to),
        };
        match self.engines[node as usize].originate_with(
            Destination::Node(id(to)),
            class,
            class.rules().default_tier,
            am_types::Protection::EndToEnd,
            NOTICE_BYTES,
            None,
            opts,
            am_types::Timestamp(self.now),
        ) {
            Ok(meta) => {
                self.registrations.insert(meta.id, (person, node));
                self.m.registrations_sent += 1;
                self.pump_node(node);
            }
            Err(_) => self.m.originate_failed += 1,
        }
    }

    /// The directory learns that `person` is at `node`. It is shared over the backbone
    /// (instantly here), so every working gateway re-addresses what it holds for them.
    fn register(&mut self, person: u32, node: u32) {
        if self.person_at[person as usize] != Some(node) {
            return; // stale: they moved on
        }
        self.directory.insert(person, node);
        self.m.registered += 1;
        for g in 0..self.engines.len() as u32 {
            if self.uplink_ok(g) {
                let ids: Vec<BundleId> = self.engines[g as usize]
                    .store()
                    .iter()
                    .map(|m| m.id)
                    .collect();
                for b in ids {
                    self.redirect(g, b);
                }
            }
        }
    }

    /// If gateway `g` holds bundle `b` for a person the directory places elsewhere,
    /// re-address it to their node.
    fn redirect(&mut self, g: u32, b: BundleId) {
        if self.directory.is_empty() || !self.uplink_ok(g) {
            return;
        }
        let Some(&ix) = self.msg_index.get(&b) else {
            return;
        };
        if self.msgs[ix].delivered_ms.is_some() {
            return;
        }
        let person = self.msg_dst[ix].0;
        let Some(&node) = self.directory.get(&person) else {
            return;
        };
        let e = &mut self.engines[g as usize];
        let Some(meta) = e.store().get(&b).copied() else {
            return;
        };
        if meta.dst.node() == Some(id(node)) || g == node {
            return;
        }
        let Some(mut m) = e.discard(&b) else {
            return;
        };
        m.dst = Destination::Node(id(node));
        m.region = self.hint(node);
        m.backboned = false;
        let t = am_types::Timestamp(self.now);
        if self.engines[g as usize].inject(m, t).is_ok() {
            self.m.redirected += 1;
            self.pump_node(g);
        }
    }

    // ---- backbone gateways ------------------------------------------------------------

    /// Whether node `i` has a working internet uplink right now.
    fn uplink_ok(&self, i: u32) -> bool {
        let Some(ri) = self.net_radio else {
            return false;
        };
        let i = i as usize;
        self.fitted[i][ri]
            && self.up[i][ri]
            && !self.sc.conditions.iter().any(|c| {
                c.carrier == CarrierClass::Internet
                    && c.range_factor <= 0.0
                    && c.active(self.now)
                    && c.covers(self.pos[i])
            })
    }

    /// Tell every node its region and whether it is a working gateway.
    fn backbone_roles(&mut self) {
        let Some(b) = self.sc.backbone.clone() else {
            return;
        };
        for i in 0..self.engines.len() as u32 {
            let region = crate::backbone::cell(&b, self.pos[i as usize], am_geo::Cell::REGION_RES);
            let gateway = self.gw.as_ref().is_some_and(|g| g.is_gateway(i)) && self.uplink_ok(i);
            self.engines[i as usize]
                .policy_mut()
                .set_backbone(Some(region.to_u64()), gateway);
        }
    }

    fn push_exits(&mut self, i: u32) {
        if let Some(g) = &self.gw {
            let routes = g.exits(i, self.now);
            self.engines[i as usize].policy_mut().set_exits(&routes);
        }
    }

    /// Every minute: expire records, publish fresh ones on schedule, refresh exits.
    fn backbone_tick(&mut self) {
        let Some(b) = self.sc.backbone.clone() else {
            return;
        };
        let nodes = self
            .gw
            .as_ref()
            .map(|g| g.nodes.clone())
            .unwrap_or_default();
        let minute = self.now / 60_000;
        let refresh = u64::from(b.refresh_min.max(1));
        for &i in &nodes {
            if minute % refresh == u64::from(i) % refresh && self.uplink_ok(i) {
                let mut egress = am_catalog::Egress(0);
                for (ri, r) in self.sc.radios.iter().enumerate() {
                    if self.fitted[i as usize][ri] {
                        egress = egress.with(match r.carrier {
                            CarrierClass::LicenceFree => am_catalog::Egress::LICENCE_FREE,
                            CarrierClass::Amateur => am_catalog::Egress::AMATEUR,
                            _ => am_catalog::Egress(0),
                        });
                    }
                }
                if self.engines[i as usize].reg().bridge {
                    egress = egress.with(am_catalog::Egress::BRIDGE);
                }
                let pos = self.pos[i as usize];
                if let Some(g) = &mut self.gw {
                    g.publish(i, pos, egress, self.now);
                }
            }
        }
        if let Some(g) = &mut self.gw {
            g.expire(self.now);
        }
        if let (Some(mut sp), Some(g)) = (self.split.take(), self.gw.as_ref()) {
            let live: Vec<u32> = nodes
                .iter()
                .copied()
                .filter(|&i| self.uplink_ok(i))
                .collect();
            let redial = sp.tick(self.now, &live, |i| g.holds(i));
            for &i in &nodes {
                if live.contains(&i) {
                    sp.refresh_beacon(i, self.now, || g.beacon(i, self.now));
                } else {
                    sp.drop_beacon(i);
                }
            }
            sp.gc(self.now);
            self.split = Some(sp);
            for (to, src) in redial {
                if self.uplink_ok(to) && self.uplink_ok(src) {
                    self.backbone_sync(to, src, CarrierClass::Internet);
                }
            }
        }
        for &i in &nodes {
            self.push_exits(i);
        }
        self.backbone_roles();
    }

    /// A radio meeting: hand backbone beacons both ways, and let a gateway that a
    /// beacon showed a split dial the gateway it came from.
    fn beacons_meet(&mut self, a: u32, b: u32, carrier: CarrierClass) {
        if carrier == CarrierClass::Internet {
            return;
        }
        let Some(mut sp) = self.split.take() else {
            return;
        };
        let mut dials = Vec::new();
        if let Some(g) = self.gw.as_ref() {
            let serving = |i: u32| g.is_gateway(i) && self.uplink_ok(i);
            for (from, to) in [(a, b), (b, a)] {
                for src in sp.meet(
                    from,
                    to,
                    self.now,
                    serving,
                    |k| g.node_of(k),
                    |i| g.summary(i),
                ) {
                    dials.push((to, src));
                }
            }
        }
        self.split = Some(sp);
        for (to, src) in dials {
            if self.uplink_ok(src) {
                self.backbone_sync(to, src, CarrierClass::Internet);
            }
        }
    }

    /// Reconcile two gateways' catalogs over an internet link.
    fn backbone_sync(&mut self, a: u32, b: u32, carrier: CarrierClass) {
        if carrier != CarrierClass::Internet {
            return;
        }
        if self
            .split
            .as_ref()
            .is_some_and(|s| !s.may_sync(a, b, self.now))
        {
            return;
        }
        let both = self
            .gw
            .as_ref()
            .is_some_and(|g| g.is_gateway(a) && g.is_gateway(b));
        if both {
            let now = self.now;
            if let Some(g) = &mut self.gw {
                g.sync(a, b, now);
            }
            self.push_exits(a);
            self.push_exits(b);
        }
    }

    fn tick(&mut self) {
        self.backbone_tick();
        if self.sc.churn.is_some() {
            let n = self.sc.nodes as usize;
            self.m.present_node_minutes += self.present[..n].iter().filter(|&&p| p).count() as u64;
        }
        let t = am_types::Timestamp(self.now);
        let mut expired = 0u64;
        for e in &mut self.engines {
            e.tick(t, |_| expired += 1);
        }
        self.m.expired_in_store += expired;
        if !self.fan.is_empty() {
            self.m.channel_copy_minutes += self.channel_copies();
        }
        if self.sc.emergency.is_some() {
            let (mut em, mut local) = (0usize, 0usize);
            for e in &self.engines {
                match e.mode(t) {
                    (am_types::MeshMode::Emergency, dtn_core::ModeSource::LocalSos) => {
                        em += 1;
                        local += 1;
                    }
                    (am_types::MeshMode::Emergency, _) => em += 1,
                    _ => {}
                }
            }
            let n = self.engines.len().max(1);
            self.m.emergency_node_minutes += em as u64;
            self.m.local_sos_node_minutes += local as u64;
            let s = self.now / 1000;
            if em * 2 >= n && self.m.emergency_t50_s.is_none() {
                self.m.emergency_t50_s = Some(s);
            }
            if em * 10 >= n * 9 && self.m.emergency_t90_s.is_none() {
                self.m.emergency_t90_s = Some(s);
            }
            self.m.emergency_final = em;
        }
        self.at(self.now + 60_000, Ev::Tick);
    }
}
