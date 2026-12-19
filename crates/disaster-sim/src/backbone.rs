//! Backbone gateways in the simulator: each node fitted with the `internet` radio runs a
//! real `am-catalog` replica, publishes signed records while its uplink is up, syncs
//! its replica with every gateway it has an internet link to, and gives its routing
//! policy the exits its catalog chooses.
//!
//! The plane of the scenario is mapped to latitude and longitude around
//! `backbone.origin_lat_lng` (x east, y north), so regions are real H3 cells.

use std::collections::{BTreeMap, HashMap};

use am_catalog::{Catalog, Egress, Policy, Record, RecordBody};
use am_geo::Cell;
use am_trust::{Credential, CredentialBody, Role, RoleSet, Root, TrustConfig};
use am_types::{NodeId, Protection};
use dtn_core::policy::ExitRoute;
use ed25519_dalek::{Signer as _, SigningKey};

use crate::config::BackboneCfg;

/// Catalog time is unix minutes; simulated time 0 maps to this minute.
const EPOCH_MIN: u32 = 29_000_000;
/// Metres per degree of latitude.
const M_PER_DEG: f64 = 111_320.0;

/// Minutes on the catalog clock at simulated time `ms`.
#[must_use]
pub fn minutes(ms: u64) -> u32 {
    EPOCH_MIN + (ms / 60_000) as u32
}

/// Latitude and longitude of a point of the plane.
#[must_use]
pub fn lat_lng(cfg: &BackboneCfg, p: [f64; 2]) -> (f64, f64) {
    let [lat0, lng0] = cfg.origin_lat_lng;
    let lat = lat0 + p[1] / M_PER_DEG;
    let lng = lng0 + p[0] / (M_PER_DEG * lat0.to_radians().cos());
    (lat, lng)
}

/// Cell of a point at a resolution.
#[must_use]
pub fn cell(cfg: &BackboneCfg, p: [f64; 2], res: u8) -> Cell {
    let (lat, lng) = lat_lng(cfg, p);
    Cell::from_lat_lng(lat, lng, res).expect("finite coordinates")
}

fn key(seed: u64, i: u32) -> SigningKey {
    let mut b = [0u8; 32];
    b[..8].copy_from_slice(&seed.to_le_bytes());
    b[8..12].copy_from_slice(&i.to_le_bytes());
    b[31] = 0xa5;
    SigningKey::from_bytes(&b)
}

/// Gateway state for one run.
pub struct Gateways {
    cfg: BackboneCfg,
    root: SigningKey,
    /// Gateway nodes, in index order.
    pub nodes: Vec<u32>,
    /// Per node: a fake gateway (blackholes what it receives).
    pub fake: Vec<bool>,
    keys: BTreeMap<u32, SigningKey>,
    by_key: HashMap<[u8; 32], u32>,
    catalogs: BTreeMap<u32, Catalog>,
    seq: BTreeMap<u32, u64>,
    credential: BTreeMap<u32, Vec<Credential>>,
    /// Regions exits are kept for (every region with a node in it at the start).
    regions: Vec<Cell>,
    /// Bytes of reconciliation messages and records moved between gateways.
    pub sync_bytes: u64,
    /// Records a replica refused.
    pub refused: u64,
}

impl Gateways {
    /// Set up gateways: `honest` and `fake` node indices, the scenario's regions, and
    /// each gateway's site position.
    #[must_use]
    pub fn new(
        cfg: BackboneCfg,
        seed: u64,
        honest: &[u32],
        fake: &[u32],
        n: usize,
        regions: Vec<Cell>,
        site: impl Fn(u32) -> [f64; 2],
    ) -> Self {
        let root = key(seed, u32::MAX);
        let trust = TrustConfig {
            roots: vec![Root {
                key: root.verifying_key().to_bytes(),
                roles: RoleSet::of(&[Role::GatewayOperate]),
            }],
        };
        let policy = Policy {
            require_credential: cfg.require_credential,
            trust,
            max_skew: 5,
            max_ttl: cfg.ttl_min * 4,
            ..Policy::default()
        };
        let mut g = Self {
            nodes: honest.iter().chain(fake).copied().collect(),
            fake: vec![false; n],
            keys: BTreeMap::new(),
            by_key: HashMap::new(),
            catalogs: BTreeMap::new(),
            seq: BTreeMap::new(),
            credential: BTreeMap::new(),
            regions,
            sync_bytes: 0,
            refused: 0,
            root,
            cfg,
        };
        g.nodes.sort_unstable();
        for &i in fake {
            g.fake[i as usize] = true;
        }
        for &i in &g.nodes {
            let k = key(seed, i);
            g.by_key.insert(k.verifying_key().to_bytes(), i);
            let fake = g.fake[i as usize];
            if !fake || g.cfg.fake_credentialed {
                // An organisation's credential for the site's region (a compromised
                // operator's, for credentialed fakes).
                let region = cell(&g.cfg, site(i), Cell::REGION_RES);
                let b = CredentialBody {
                    serial: [
                        0,
                        0,
                        0,
                        0,
                        (i >> 24) as u8,
                        (i >> 16) as u8,
                        (i >> 8) as u8,
                        i as u8,
                    ],
                    issuer: g.root.verifying_key().to_bytes(),
                    subject: k.verifying_key().to_bytes(),
                    subject_x25519: None,
                    roles: RoleSet::of(&[Role::GatewayOperate]),
                    incident: None,
                    cells: vec![region],
                    not_before: 0,
                    not_after: u32::MAX,
                    depth: 0,
                    org: if i % 2 == 0 { *b"ORGA" } else { *b"ORGB" },
                };
                let c = b.sign(|m| g.root.sign(m).to_bytes()).expect("own root");
                g.credential.insert(i, vec![c]);
            }
            g.keys.insert(i, k);
            g.catalogs.insert(i, Catalog::new(policy.clone()));
            g.seq.insert(i, 0);
        }
        g
    }

    /// Whether node `i` is a gateway.
    #[must_use]
    pub fn is_gateway(&self, i: u32) -> bool {
        self.keys.contains_key(&i)
    }

    /// Publish a fresh record for gateway `i` at `pos` into its own replica.
    pub fn publish(&mut self, i: u32, pos: [f64; 2], egress: Egress, now_ms: u64) {
        let Some(k) = self.keys.get(&i) else { return };
        let now = minutes(now_ms);
        let home = cell(&self.cfg, pos, Cell::AREA_RES);
        let region = home.parent(Cell::REGION_RES).expect("coarser");
        let regions = if self.fake[i as usize] && self.cfg.fake_claims_ring {
            region.disk(1)
        } else {
            vec![region]
        };
        let seq = self.seq.get_mut(&i).expect("gateway");
        *seq += 1;
        let body = RecordBody {
            key: k.verifying_key().to_bytes(),
            seq: *seq,
            issued: now,
            expires: now + self.cfg.ttl_min,
            home,
            regions,
            egress,
            reach: am_catalog::Reach::V4_OPEN,
            endpoints: vec![format!("10.0.{}.{}:4717", i / 256, i % 256).into_bytes()],
            credential: self.credential.get(&i).cloned().unwrap_or_default(),
        };
        let r = body.sign(|m| k.sign(m).to_bytes()).expect("own key");
        let cat = self.catalogs.get_mut(&i).expect("gateway");
        if cat.insert(r, now).is_err() {
            self.refused += 1;
        }
    }

    /// Drop expired records everywhere.
    pub fn expire(&mut self, now_ms: u64) {
        let now = minutes(now_ms);
        for c in self.catalogs.values_mut() {
            c.expire(now);
        }
    }

    /// One reconciliation session between two gateways' replicas.
    pub fn sync(&mut self, a: u32, b: u32, now_ms: u64) {
        let now = minutes(now_ms);
        let (Some(mut ca), Some(mut cb)) = (self.catalogs.remove(&a), self.catalogs.remove(&b))
        else {
            return;
        };
        let mut msg = ca.sync_start();
        self.sync_bytes += msg.wire_len() as u64;
        let mut b_turn = true;
        for _ in 0..64 {
            let (me, peer) = if b_turn {
                (&mut cb, &mut ca)
            } else {
                (&mut ca, &mut cb)
            };
            let step = me.sync_step(&msg);
            for k in &step.send {
                if let Some(e) = me.get(k) {
                    let r: Record = e.record.clone();
                    self.sync_bytes += r.encode().len() as u64;
                    if peer.insert(r, now).is_err() {
                        self.refused += 1;
                    }
                }
            }
            match step.reply {
                Some(m) => {
                    self.sync_bytes += m.wire_len() as u64;
                    msg = m;
                    b_turn = !b_turn;
                }
                None => break,
            }
        }
        self.catalogs.insert(a, ca);
        self.catalogs.insert(b, cb);
    }

    /// Gateways whose records gateway `i`'s catalog holds.
    #[must_use]
    pub fn holds(&self, i: u32) -> Vec<u32> {
        self.catalogs.get(&i).map_or_else(Vec::new, |c| {
            c.iter()
                .filter_map(|e| self.by_key.get(&e.record.key).copied())
                .collect()
        })
    }

    /// The summary of gateway `i`'s catalog, as its beacons and sync carry it.
    #[must_use]
    pub fn summary(&self, i: u32) -> am_catalog::diversity::Summary {
        am_catalog::diversity::Summary::of(
            self.catalogs
                .get(&i)
                .into_iter()
                .flat_map(|c| c.iter().map(|e| e.record.key)),
        )
    }

    /// The node of a gateway key.
    #[must_use]
    pub fn node_of(&self, key: &[u8; 32]) -> Option<u32> {
        self.by_key.get(key).copied()
    }

    /// Gateway `i`'s signed backbone beacon now.
    #[must_use]
    pub fn beacon(&self, i: u32, now_ms: u64) -> Option<Vec<u8>> {
        let k = self.keys.get(&i)?;
        am_catalog::beacon::BeaconBody {
            key: k.verifying_key().to_bytes(),
            issued: minutes(now_ms),
            summary: self.summary(i),
            endpoints: vec![format!("10.0.{}.{}:4717", i / 256, i % 256).into_bytes()],
        }
        .sign(|m| k.sign(m).to_bytes())
        .ok()
        .map(|b| b.encode())
    }

    /// The exits gateway `i`'s catalog chooses for every region.
    #[must_use]
    pub fn exits(&self, i: u32, now_ms: u64) -> Vec<ExitRoute> {
        let (Some(c), Some(k)) = (self.catalogs.get(&i), self.keys.get(&i)) else {
            return Vec::new();
        };
        let me = k.verifying_key().to_bytes();
        let now = minutes(now_ms);
        let pick = |region: Cell, p: Protection| {
            let mut out = [None, None];
            for (slot, e) in out.iter_mut().zip(c.exits(region, p, false, 2, &me, now)) {
                *slot = self
                    .by_key
                    .get(&e.record.key)
                    .map(|&n| NodeId::from_index(n));
            }
            out
        };
        self.regions
            .iter()
            .map(|&r| ExitRoute {
                region: r.to_u64(),
                sealed: pick(r, Protection::EndToEnd),
                open: pick(r, Protection::SignedOnly),
            })
            .collect()
    }
}
