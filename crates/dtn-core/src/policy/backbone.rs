//! Backbone routing for distant bundles, around any inner router (see
//! `docs/design/backbone-super-nodes.md`).
//!
//! A bundle is *distant* when it carries a region hint ([`BundleMeta::region`]) other
//! than this node's region and has not crossed the backbone yet. Gateways are nodes
//! with a working internet uplink; they say so in their hello.
//!
//! - **Over radio,** the inner router decides as usual. In addition, a distant bundle is
//!   replicated to a peer with a higher delivery predictability for the backbone, a
//!   PRoPHET-style value for the shared pseudo-destination "any gateway": meeting a
//!   gateway raises it, meeting a node that rates the backbone highly raises it
//!   transitively, and it ages. Gateways rate the backbone 1.
//! - **Over the backbone** (an internet link from a gateway to a peer whose hello says
//!   it is a gateway), only distant bundles move, and only to the exits the host chose
//!   for the bundle's region from its catalog ([`ExitRoute`]). The inner router is never
//!   consulted there, so the backbone is not flooded with local traffic. Any other
//!   internet link (an IP LAN between nodes, or a radio node's LAN link to a gateway)
//!   is an ordinary link.
//! - A bundle that crossed the backbone is marked by the engine and never enters it
//!   again; at the exit it routes by radio like any local bundle.

use am_types::{CarrierClass, NodeId, Protection, Timestamp};
use heapless::{Deque, Vec};

use super::prophet::powi;
use super::{Ctx, Forward, ForwardingPolicy, Renewal};
use crate::bundle::{BundleId, BundleMeta};
use crate::law::Envelope;
use crate::UNLIMITED_COPIES;

/// Exits for one region, chosen by the host from its gateway catalog.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExitRoute {
    /// Region (H3 resolution-3 cell index).
    pub region: u64,
    /// Exits for end-to-end encrypted bundles (gateways with licence-free egress).
    pub sealed: [Option<NodeId>; 2],
    /// Exits for every other bundle.
    pub open: [Option<NodeId>; 2],
}

/// Parameters of the backbone predictability.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct BackboneParams {
    /// Increase on meeting a gateway.
    pub p_init: f32,
    /// Transitivity scaling.
    pub beta: f32,
    /// Ageing per time unit.
    pub gamma: f32,
    /// Length of one ageing unit in milliseconds.
    pub time_unit_ms: u64,
    /// Climb toward the backbone only by handing distant bundles straight to gateways,
    /// not to nodes that merely rate the backbone higher. Fewer radio copies, at the
    /// cost of waiting for a gateway encounter.
    pub direct_only: bool,
    /// Distant bundles do not also spread by the inner router over radio: they go
    /// toward the backbone only. Saves airtime when radio cannot reach that far.
    pub exclusive: bool,
    /// A bundle that may cross amateur hops (not end-to-end encrypted) counts as
    /// distant only when its region is at least this many H3 rings away; nearer
    /// regions are left to radio (HF reaches neighbouring regions). 1: any other
    /// region.
    pub open_min_rings: u32,
    /// The same for end-to-end encrypted bundles, which cannot take amateur hops.
    pub sealed_min_rings: u32,
    /// A bundle becomes distant only this long after it was created, so radio gets
    /// the first chance (milliseconds; 0 = at once).
    pub patience_ms: u64,
    /// With `direct_only`: the originator of a distant bundle this old also gives single
    /// copies to nodes that are no gateways, as many as its copies allow, and they wait to
    /// meet a gateway too. Without this, mail from a node that stays out of every
    /// gateway's range never leaves it (milliseconds; `None`: never).
    pub hand_on_ms: Option<u64>,
}

impl Default for BackboneParams {
    fn default() -> Self {
        Self {
            p_init: 0.75,
            beta: 0.25,
            gamma: 0.98,
            time_unit_ms: 30_000,
            // Measured best on the five-towns scenario (docs/design/backbone-super-nodes.md).
            direct_only: true,
            exclusive: true,
            open_min_rings: 1,
            sealed_min_rings: 1,
            patience_ms: 0,
            hand_on_ms: Some(30 * 60_000),
        }
    }
}

/// What a node says about the backbone in its hello.
#[derive(Debug, Clone, PartialEq)]
pub struct BackboneGossip<G> {
    /// The inner router's gossip.
    pub inner: Option<G>,
    /// The sender's backbone predictability.
    pub p: f32,
    /// The sender is a gateway with a working uplink.
    pub gateway: bool,
}

/// Backbone routing around inner router `R`, with up to `K` cached peers, `X` exit
/// routes and memory of the last `S` hand-offs to exits.
#[derive(Debug, Clone)]
pub struct Backbone<R, const K: usize, const X: usize, const S: usize = 128> {
    inner: R,
    params: BackboneParams,
    region: Option<u64>,
    gateway: bool,
    p: f32,
    last_aged: Timestamp,
    overclaim: bool,
    peers: Vec<(NodeId, f32, bool), K>,
    exits: Vec<ExitRoute, X>,
    /// Bundles this gateway already sent to an exit over the backbone, by bundle
    /// digest and exit. An exit that discards what it gets, or that delivered or
    /// handed on the bundle, no longer shows it in its summary, so without this the
    /// bundle would be offered again at every refresh.
    sent: Deque<(u64, NodeId), S>,
}

impl<R: ForwardingPolicy, const K: usize, const X: usize, const S: usize> Backbone<R, K, X, S> {
    /// Wrap `inner`.
    pub fn new(inner: R, params: BackboneParams) -> Self {
        Self {
            inner,
            params,
            region: None,
            gateway: false,
            p: 0.0,
            last_aged: Timestamp(0),
            overclaim: false,
            peers: Vec::new(),
            exits: Vec::new(),
            sent: Deque::new(),
        }
    }

    /// The inner router.
    pub fn inner(&self) -> &R {
        &self.inner
    }

    /// This node's backbone predictability.
    #[must_use]
    pub fn predictability(&self) -> f32 {
        if self.gateway {
            1.0
        } else {
            self.p
        }
    }

    fn age(&mut self, now: Timestamp) {
        let unit = self.params.time_unit_ms.max(1);
        let k = now.0.saturating_sub(self.last_aged.0) / unit;
        if k > 0 {
            self.p *= powi(self.params.gamma, k);
            self.last_aged = Timestamp(self.last_aged.0 + k * unit);
        }
    }

    /// Whether the bundle should go by backbone from here at `now`.
    fn distant(&self, meta: &BundleMeta, now: Timestamp) -> bool {
        if meta.dst.node().is_none() || meta.backboned {
            return false;
        }
        let (Some(to), Some(here)) = (meta.region, self.region) else {
            return false;
        };
        if to == here || now.0 < meta.created.0.saturating_add(self.params.patience_ms) {
            return false;
        }
        let need = if meta.protection == Protection::EndToEnd {
            self.params.sealed_min_rings
        } else {
            self.params.open_min_rings
        };
        if need <= 1 {
            return true;
        }
        // Regions too far apart for H3 to measure count as far.
        match (am_geo::Cell::from_u64(here), am_geo::Cell::from_u64(to)) {
            (Ok(a), Ok(b)) => a.distance(b).is_none_or(|d| d >= need),
            _ => true,
        }
    }

    /// Whether `peer`'s last hello said it is a gateway.
    fn peer_gateway(&self, peer: NodeId) -> bool {
        self.peers.iter().any(|(n, _, g)| *n == peer && *g)
    }

    /// The exits for `meta` over the backbone, if its region has any.
    fn exits_for(&self, meta: &BundleMeta) -> Option<&[Option<NodeId>; 2]> {
        let route = self.exits.iter().find(|e| Some(e.region) == meta.region)?;
        Some(if meta.protection == Protection::EndToEnd {
            &route.sealed
        } else {
            &route.open
        })
    }

    fn give(meta: &BundleMeta) -> u16 {
        if meta.copies == UNLIMITED_COPIES {
            UNLIMITED_COPIES
        } else {
            (meta.copies / 2).max(1)
        }
    }
}

impl<R: ForwardingPolicy, const K: usize, const X: usize, const S: usize> ForwardingPolicy
    for Backbone<R, K, X, S>
{
    type Gossip = BackboneGossip<R::Gossip>;

    fn name(&self) -> &'static str {
        self.inner.name()
    }

    fn initial_copies(&self, meta: &BundleMeta) -> u16 {
        self.inner.initial_copies(meta)
    }

    /// A gateway serves a whole region over few links, so it renews nothing itself: the
    /// nodes around it do.
    fn renewal(&self) -> Option<Renewal> {
        let r = self.inner.renewal()?;
        Some(if self.gateway {
            Renewal { copies: 0, ..r }
        } else {
            r
        })
    }

    fn gossip(&mut self, now: Timestamp) -> Option<Self::Gossip> {
        self.age(now);
        Some(BackboneGossip {
            inner: self.inner.gossip(now),
            p: if self.overclaim {
                1.0
            } else {
                self.predictability()
            },
            gateway: self.gateway || self.overclaim,
        })
    }

    fn gossip_wire_len(&self, g: &Self::Gossip) -> usize {
        // One byte of quantised predictability, one flag byte.
        2 + g
            .inner
            .as_ref()
            .map_or(0, |i| self.inner.gossip_wire_len(i))
    }

    fn on_contact_up(
        &mut self,
        peer: NodeId,
        env: &Envelope,
        before: Option<&Envelope>,
        now: Timestamp,
    ) {
        self.inner.on_contact_up(peer, env, before, now);
    }

    fn on_gossip(&mut self, peer: NodeId, g: &Self::Gossip, now: Timestamp) {
        if let Some(i) = &g.inner {
            self.inner.on_gossip(peer, i, now);
        }
        self.age(now);
        let old = self.p;
        self.p = if g.gateway {
            old + (1.0 - old) * self.params.p_init
        } else {
            old.max(old + (1.0 - old) * self.params.p_init * g.p * self.params.beta)
        };
        if let Some(slot) = self.peers.iter_mut().find(|(n, _, _)| *n == peer) {
            slot.1 = g.p;
            slot.2 = g.gateway;
        } else {
            let _ = self.peers.push((peer, g.p, g.gateway));
        }
    }

    fn on_contact_down(&mut self, peer: NodeId, now: Timestamp) {
        self.inner.on_contact_down(peer, now);
        if let Some(pos) = self.peers.iter().position(|(n, _, _)| *n == peer) {
            self.peers.swap_remove(pos);
        }
    }

    fn overclaim(&mut self) {
        self.overclaim = true;
        self.inner.overclaim();
    }

    fn set_mobility_hint(&mut self, factor: f32) {
        self.inner.set_mobility_hint(factor);
    }

    fn set_backbone(&mut self, region: Option<u64>, gateway: bool) {
        self.region = region;
        self.gateway = gateway;
    }

    fn on_sent(&mut self, id: &BundleId, peer: NodeId, carrier: CarrierClass, now: Timestamp) {
        if S > 0 && self.backbone_hop(peer, carrier) {
            let key = (id.digest(), peer);
            if !self.sent.iter().any(|k| *k == key) {
                if self.sent.is_full() {
                    let _ = self.sent.pop_front();
                }
                let _ = self.sent.push_back(key);
            }
        }
        self.inner.on_sent(id, peer, carrier, now);
    }

    fn set_exits(&mut self, routes: &[ExitRoute]) {
        self.exits.clear();
        for r in routes.iter().take(X) {
            let _ = self.exits.push(*r);
        }
    }

    fn backbone_hop(&self, peer: NodeId, carrier: CarrierClass) -> bool {
        carrier == CarrierClass::Internet && self.gateway && self.peer_gateway(peer)
    }

    fn decide(&self, meta: &BundleMeta, ctx: &Ctx<'_>) -> Forward {
        if self.backbone_hop(ctx.peer, ctx.env.carrier) {
            if !self.distant(meta, ctx.now) {
                return Forward::No;
            }
            let Some(list) = self.exits_for(meta) else {
                return Forward::No;
            };
            let d = meta.id.digest();
            let again = self.sent.iter().any(|&(x, p)| x == d && p == ctx.peer);
            return if list.contains(&Some(ctx.peer)) && !again {
                Forward::Replicate {
                    give: Self::give(meta),
                }
            } else {
                Forward::No
            };
        }
        let distant = self.distant(meta, ctx.now);
        if distant
            && self.gateway
            && self
                .exits_for(meta)
                .is_some_and(|l| l.iter().any(Option::is_some))
        {
            // It goes over the backbone. Radio copies back into this region would take the
            // airtime that the gateway needs for the bundles that come in.
            return Forward::No;
        }
        if !distant || self.gateway {
            return self.inner.decide(meta, ctx);
        }
        if !self.params.exclusive {
            let inner = self.inner.decide(meta, ctx);
            if inner != Forward::No {
                return inner;
            }
        }
        let (theirs, gateway) = self
            .peers
            .iter()
            .find(|(n, _, _)| *n == ctx.peer)
            .map_or((0.0, false), |(_, p, g)| (*p, *g));
        let climb = if self.params.direct_only {
            gateway
        } else {
            theirs > self.p
        };
        if climb {
            Forward::Replicate {
                give: Self::give(meta),
            }
        } else if self.params.direct_only
            && meta.id.src == ctx.me
            && meta.copies > 1
            && self
                .params
                .hand_on_ms
                .is_some_and(|w| ctx.now.0.saturating_sub(meta.created.0) >= w)
        {
            Forward::Replicate { give: 1 }
        } else {
            Forward::No
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bundle::{Auth, BundleId, Destination};
    use crate::policy::Epidemic;
    use am_types::{MessageClass, Priority};

    type B = Backbone<NoRoute, 8, 4>;

    /// An inner router that never forwards, to isolate the backbone rules.
    #[derive(Debug, Clone)]
    struct NoRoute;
    impl ForwardingPolicy for NoRoute {
        type Gossip = ();
        fn name(&self) -> &'static str {
            "none"
        }
        fn decide(&self, _: &BundleMeta, _: &Ctx<'_>) -> Forward {
            Forward::No
        }
    }

    fn n(i: u32) -> NodeId {
        NodeId::from_index(i)
    }

    fn meta(region: Option<u64>, protection: Protection) -> BundleMeta {
        BundleMeta {
            id: BundleId { src: n(1), seq: 1 },
            dst: Destination::Node(n(9)),
            class: MessageClass::Chat,
            tier: Priority::Civilian,
            protection,
            created: Timestamp(0),
            lifetime_ms: 3_600_000,
            size: 100,
            copies: UNLIMITED_COPIES,
            hops: 0,
            hop_limit: 0,
            auth: Auth::Signed,
            region,
            backboned: false,
            label: Default::default(),
        }
    }

    fn env(carrier: CarrierClass) -> Envelope {
        Envelope {
            carrier,
            usable: true,
            allows_encrypted: carrier != CarrierClass::Amateur,
            allows_public_broadcast: true,
            duty_cycle_permille: 1000,
            bridge_at_either_end: false,
        }
    }

    fn ctx<'a>(peer: u32, e: &'a Envelope) -> Ctx<'a> {
        Ctx {
            me: n(1),
            peer: n(peer),
            env: e,
            now: Timestamp(0),
        }
    }

    const HERE: u64 = 10;
    const THERE: u64 = 20;

    fn gossip(p: f32, gateway: bool) -> BackboneGossip<()> {
        BackboneGossip {
            inner: None,
            p,
            gateway,
        }
    }

    #[test]
    fn mail_that_meets_no_gateway_is_handed_on_by_its_originator() {
        let mut b = B::new(NoRoute, BackboneParams::default());
        b.set_backbone(Some(HERE), false);
        let lf = env(CarrierClass::LicenceFree);
        b.on_gossip(n(3), &gossip(0.0, false), Timestamp(0));
        let mut far = meta(Some(THERE), Protection::EndToEnd);
        far.copies = 8;
        let at = |m: u64| Ctx {
            now: Timestamp(m * 60_000),
            ..ctx(3, &lf)
        };
        assert_eq!(b.decide(&far, &at(29)), Forward::No);
        assert_eq!(b.decide(&far, &at(30)), Forward::Replicate { give: 1 });
        // It keeps one copy, and a carrier passes its own only to a gateway.
        let last = BundleMeta { copies: 1, ..far };
        assert_eq!(b.decide(&last, &at(30)), Forward::No);
        let mut carried = far;
        carried.id.src = n(7);
        assert_eq!(b.decide(&carried, &at(30)), Forward::No);
    }

    #[test]
    fn a_gateway_with_an_exit_sends_no_radio_copies_of_distant_mail() {
        let mut g: Backbone<Epidemic, 8, 4> = Backbone::new(Epidemic, BackboneParams::default());
        g.set_backbone(Some(HERE), true);
        let lf = env(CarrierClass::LicenceFree);
        g.on_gossip(n(3), &gossip(0.0, false), Timestamp(0));
        let sealed = meta(Some(THERE), Protection::EndToEnd);
        let radio =
            |g: &Backbone<Epidemic, 8, 4>, m: BundleMeta| g.decide(&m, &ctx(3, &lf)) != Forward::No;
        assert!(radio(&g, sealed), "no exit known: radio is the only way");
        g.set_exits(&[ExitRoute {
            region: THERE,
            sealed: [None, None],
            open: [Some(n(5)), None],
        }]);
        assert!(radio(&g, sealed), "no exit for sealed bundles");
        assert!(!radio(&g, meta(Some(THERE), Protection::SignedOnly)));
        // Mail that came in over the backbone goes on by radio.
        let mut came = meta(Some(HERE), Protection::SignedOnly);
        came.backboned = true;
        assert!(radio(&g, came));
    }

    #[test]
    fn radio_nodes_climb_toward_gateways() {
        let mut b = B::new(NoRoute, BackboneParams::default());
        b.set_backbone(Some(HERE), false);
        let lf = env(CarrierClass::LicenceFree);
        // A gateway in contact: distant bundles go to it, local ones do not.
        b.on_gossip(n(2), &gossip(1.0, true), Timestamp(0));
        let far = meta(Some(THERE), Protection::EndToEnd);
        assert!(matches!(
            b.decide(&far, &ctx(2, &lf)),
            Forward::Replicate { .. }
        ));
        assert_eq!(
            b.decide(&meta(Some(HERE), Protection::EndToEnd), &ctx(2, &lf)),
            Forward::No
        );
        assert_eq!(
            b.decide(&meta(None, Protection::EndToEnd), &ctx(2, &lf)),
            Forward::No
        );
        // Not to a node that rates the backbone lower than we now do.
        b.on_gossip(n(3), &gossip(0.1, false), Timestamp(0));
        assert_eq!(b.decide(&far, &ctx(3, &lf)), Forward::No);
        // Never back in after crossing.
        let mut crossed = far;
        crossed.backboned = true;
        assert_eq!(b.decide(&crossed, &ctx(2, &lf)), Forward::No);
        // Predictability ages.
        let p = b.predictability();
        let _ = b.gossip(Timestamp(3_600_000));
        assert!(b.predictability() < p / 2.0);
        // Direct-only climbing goes to gateways and nobody else.
        let mut d = B::new(
            NoRoute,
            BackboneParams {
                direct_only: true,
                ..BackboneParams::default()
            },
        );
        d.set_backbone(Some(HERE), false);
        d.on_gossip(n(2), &gossip(1.0, true), Timestamp(0));
        d.on_gossip(n(4), &gossip(0.99, false), Timestamp(0));
        assert!(matches!(
            d.decide(&far, &ctx(2, &lf)),
            Forward::Replicate { .. }
        ));
        assert_eq!(d.decide(&far, &ctx(4, &lf)), Forward::No);
        // Gateways do not push distant bundles to other radio nodes by this rule.
        b.set_backbone(Some(HERE), true);
        assert_eq!(b.predictability(), 1.0);
        assert_eq!(b.decide(&far, &ctx(2, &lf)), Forward::No);
    }

    #[test]
    fn gateways_send_only_distant_bundles_to_chosen_exits() {
        let mut b = B::new(NoRoute, BackboneParams::default());
        b.set_backbone(Some(HERE), true);
        b.set_exits(&[ExitRoute {
            region: THERE,
            sealed: [Some(n(5)), None],
            open: [Some(n(5)), Some(n(6))],
        }]);
        let net = env(CarrierClass::Internet);
        for i in 5..=7 {
            b.on_gossip(n(i), &gossip(1.0, true), Timestamp(0));
        }
        let sealed = meta(Some(THERE), Protection::EndToEnd);
        let open = meta(Some(THERE), Protection::SignedOnly);
        assert!(matches!(
            b.decide(&sealed, &ctx(5, &net)),
            Forward::Replicate { .. }
        ));
        assert_eq!(b.decide(&sealed, &ctx(6, &net)), Forward::No);
        assert!(matches!(
            b.decide(&open, &ctx(6, &net)),
            Forward::Replicate { .. }
        ));
        assert_eq!(b.decide(&open, &ctx(7, &net)), Forward::No);
        // Local and hint-less bundles stay off the backbone, even with epidemic inside.
        let mut e: Backbone<Epidemic, 8, 4> = Backbone::new(Epidemic, BackboneParams::default());
        e.set_backbone(Some(HERE), true);
        e.on_gossip(n(5), &gossip(1.0, true), Timestamp(0));
        assert_eq!(
            e.decide(&meta(Some(HERE), Protection::SignedOnly), &ctx(5, &net)),
            Forward::No
        );
        assert_eq!(
            e.decide(&meta(None, Protection::SignedOnly), &ctx(5, &net)),
            Forward::No
        );
        // An internet link to a node that is not a gateway is an ordinary link (an IP
        // LAN): the inner router decides there, and nothing crosses the backbone.
        e.on_gossip(n(8), &gossip(0.0, false), Timestamp(0));
        assert!(!e.backbone_hop(n(8), CarrierClass::Internet));
        assert!(matches!(
            e.decide(&meta(Some(HERE), Protection::SignedOnly), &ctx(8, &net)),
            Forward::Replicate { .. }
        ));
        // A radio node climbs to a gateway over a LAN as over radio; that hop is not
        // the backbone, so the gateway can still send the bundle on.
        b.set_backbone(Some(HERE), false);
        assert!(!b.backbone_hop(n(6), CarrierClass::Internet));
        assert!(matches!(
            b.decide(&open, &ctx(6, &net)),
            Forward::Replicate { .. }
        ));
    }

    #[test]
    fn each_exit_gets_a_bundle_once() {
        let mut b: Backbone<NoRoute, 8, 4, 2> = Backbone::new(NoRoute, BackboneParams::default());
        b.set_backbone(Some(HERE), true);
        b.set_exits(&[ExitRoute {
            region: THERE,
            sealed: [None, None],
            open: [Some(n(5)), Some(n(6))],
        }]);
        let net = env(CarrierClass::Internet);
        b.on_gossip(n(5), &gossip(1.0, true), Timestamp(0));
        b.on_gossip(n(6), &gossip(1.0, true), Timestamp(0));
        let open = meta(Some(THERE), Protection::SignedOnly);
        let t = Timestamp(0);
        // Sent to exit 5; exit 5 drops it, so it never shows up in 5's summary.
        b.on_sent(&open.id, n(5), CarrierClass::Internet, t);
        assert_eq!(b.decide(&open, &ctx(5, &net)), Forward::No);
        // The other exit still gets its copy.
        assert!(matches!(
            b.decide(&open, &ctx(6, &net)),
            Forward::Replicate { .. }
        ));
        // Radio sends are not remembered.
        b.on_sent(&open.id, n(6), CarrierClass::LicenceFree, t);
        assert!(matches!(
            b.decide(&open, &ctx(6, &net)),
            Forward::Replicate { .. }
        ));
        // The memory is bounded: the oldest entries go first.
        let other = |seq| BundleId { src: n(2), seq };
        b.on_sent(&other(1), n(5), CarrierClass::Internet, t);
        b.on_sent(&other(2), n(5), CarrierClass::Internet, t);
        assert!(matches!(
            b.decide(&open, &ctx(5, &net)),
            Forward::Replicate { .. }
        ));
    }

    #[test]
    fn hand_off_rules() {
        use am_geo::Cell;
        let here = Cell::from_lat_lng(41.5, -7.5, 3).unwrap();
        let far = here
            .disk(3)
            .into_iter()
            .find(|c| here.distance(*c) == Some(3))
            .unwrap();
        let near = here.disk(1).into_iter().find(|c| *c != here).unwrap();
        let lf = env(CarrierClass::LicenceFree);
        let mk = |p: BackboneParams| {
            let mut b: Backbone<Epidemic, 8, 4> = Backbone::new(Epidemic, p);
            b.set_backbone(Some(here.to_u64()), false);
            b.on_gossip(
                n(2),
                &BackboneGossip {
                    inner: None,
                    p: 1.0,
                    gateway: true,
                },
                Timestamp(0),
            );
            b
        };
        let to = |c: Cell, p: Protection| meta(Some(c.to_u64()), p);
        // Rings: signed-only bundles for a neighbouring region stay on radio.
        let b = mk(BackboneParams {
            open_min_rings: 3,
            exclusive: true,
            ..BackboneParams::default()
        });
        let c = ctx(2, &lf);
        // Not distant: the inner (epidemic) router decides, and replicates.
        assert!(matches!(
            b.decide(&to(near, Protection::SignedOnly), &c),
            Forward::Replicate { .. }
        ));
        assert!(b.distant(&to(far, Protection::SignedOnly), Timestamp(0)));
        assert!(!b.distant(&to(near, Protection::SignedOnly), Timestamp(0)));
        // Sealed bundles still count as distant at one ring.
        assert!(b.distant(&to(near, Protection::EndToEnd), Timestamp(0)));
        // Exclusive: a distant bundle goes only to peers higher on the backbone.
        let mut x = mk(BackboneParams {
            exclusive: true,
            ..BackboneParams::default()
        });
        x.on_gossip(
            n(3),
            &BackboneGossip {
                inner: None,
                p: 0.0,
                gateway: false,
            },
            Timestamp(0),
        );
        assert_eq!(
            x.decide(&to(far, Protection::SignedOnly), &ctx(3, &lf)),
            Forward::No
        );
        // Without exclusive, epidemic inside still spreads it.
        let mut y = mk(BackboneParams {
            exclusive: false,
            ..BackboneParams::default()
        });
        y.on_gossip(
            n(3),
            &BackboneGossip {
                inner: None,
                p: 0.0,
                gateway: false,
            },
            Timestamp(0),
        );
        assert!(matches!(
            y.decide(&to(far, Protection::SignedOnly), &ctx(3, &lf)),
            Forward::Replicate { .. }
        ));
        // Patience: not distant until the wait is over.
        let p = mk(BackboneParams {
            patience_ms: 60_000,
            ..BackboneParams::default()
        });
        assert!(!p.distant(&to(far, Protection::SignedOnly), Timestamp(59_999)));
        assert!(p.distant(&to(far, Protection::SignedOnly), Timestamp(60_000)));
    }
}
