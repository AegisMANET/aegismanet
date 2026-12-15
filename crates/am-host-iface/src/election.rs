//! Choosing which node hosts the Wi-Fi network when there is no IBSS: a small state
//! machine with no I/O.
//!
//! Every host uses the same network name, so a node that cannot scan for names (macOS
//! without Location permission, a phone) can still join by name alone. Nodes that can
//! scan see each host's BSSID.
//!
//! 1. **Look.** Scan for the network name. If any host is on the air, join it.
//! 2. **Wait.** Otherwise a node that can host waits a back-off that is shorter for
//!    better hosts: mains before vehicle before battery, then by node id, plus a little
//!    jitter. Nodes that cannot host keep looking.
//! 3. **Confirm.** Scan again. If someone started hosting meanwhile, join them;
//!    otherwise host.
//! 4. **Merge.** A host that sees another host with the same name and a lower BSSID
//!    yields: after a grace period (so frames in flight finish) it stops hosting and
//!    joins. Both hosts see each other's BSSIDs, so exactly one yields. Some drivers
//!    cannot scan while hosting; then two groups merge only when a host leaves.
//! 5. **Leave.** When a host goes, its members lose the network, look again, and the
//!    back-off picks the next host.

use std::time::{Duration, Instant};

/// A node's power source, best host first.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Default, serde::Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Power {
    /// Mains power.
    Mains,
    /// A vehicle.
    Vehicle,
    /// A battery, or not known.
    #[default]
    Battery,
}

/// A BSSID (the access point's MAC address).
pub type Bssid = [u8; 6];

/// What the driver must do next.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Step {
    /// Scan for the network name and call [`Elector::on_scan`].
    Scan,
    /// Join the network, then report loss with [`Elector::on_lost`].
    Join,
    /// Start hosting the network.
    Host,
    /// Stop hosting and join the other host.
    Yield,
    /// Call [`Elector::on_tick`] after this long.
    Wait(Duration),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Phase {
    Looking,
    Waiting(Instant),
    Confirming,
    Member,
    Hosting,
    Yielding(Instant),
}

/// The election state of one node.
#[derive(Debug, Clone)]
pub struct Elector {
    power: Power,
    node_id: [u8; 16],
    can_host: bool,
    /// Our BSSID while hosting.
    own: Option<Bssid>,
    phase: Phase,
    /// How long a member that cannot host waits between scans, and a host between
    /// merge checks.
    pub rescan: Duration,
    /// How long a yielding host keeps hosting.
    pub grace: Duration,
}

impl Elector {
    /// A node that starts by looking.
    #[must_use]
    pub const fn new(power: Power, node_id: [u8; 16], can_host: bool) -> Self {
        Self {
            power,
            node_id,
            can_host,
            own: None,
            phase: Phase::Looking,
            rescan: Duration::from_secs(30),
            grace: Duration::from_secs(5),
        }
    }

    /// Hosting now.
    #[must_use]
    pub const fn is_host(&self) -> bool {
        matches!(self.phase, Phase::Hosting | Phase::Yielding(_))
    }

    /// Joined (or joining) someone else's network.
    #[must_use]
    pub const fn is_member(&self) -> bool {
        matches!(self.phase, Phase::Member)
    }

    /// Join without scanning, for nodes that cannot see network names.
    pub fn assume_member(&mut self) {
        self.phase = Phase::Member;
    }

    /// The back-off before hosting: 0–6 s by power source, 0–2 s by node id, plus
    /// `jitter` (the caller's random 0–2 s). Better hosts wait less.
    #[must_use]
    pub fn backoff(&self, jitter: Duration) -> Duration {
        let power = match self.power {
            Power::Mains => 0,
            Power::Vehicle => 3000,
            Power::Battery => 6000,
        };
        let id = u64::from(255 - self.node_id[0]) * 8;
        Duration::from_millis(power + id) + jitter
    }

    /// Our BSSID, once hosting has started.
    pub fn hosting_as(&mut self, own: Bssid) {
        self.own = Some(own);
    }

    /// A scan found these hosts with our network name (our own BSSID may be among them).
    pub fn on_scan(&mut self, now: Instant, hosts: &[Bssid], jitter: Duration) -> Step {
        let others: Vec<Bssid> = hosts
            .iter()
            .copied()
            .filter(|b| Some(*b) != self.own)
            .collect();
        match self.phase {
            Phase::Looking | Phase::Confirming if !others.is_empty() => {
                self.phase = Phase::Member;
                Step::Join
            }
            Phase::Looking if self.can_host => {
                let wait = self.backoff(jitter);
                self.phase = Phase::Waiting(now + wait);
                Step::Wait(wait)
            }
            Phase::Looking => Step::Wait(self.rescan),
            Phase::Confirming => {
                self.phase = Phase::Hosting;
                Step::Host
            }
            Phase::Hosting => match self.own {
                Some(own) if others.iter().any(|b| *b < own) => {
                    self.phase = Phase::Yielding(now + self.grace);
                    Step::Wait(self.grace)
                }
                _ => Step::Wait(self.rescan),
            },
            Phase::Waiting(until) | Phase::Yielding(until) => {
                Step::Wait(until.saturating_duration_since(now))
            }
            Phase::Member => Step::Wait(self.rescan),
        }
    }

    /// A wait has passed.
    pub fn on_tick(&mut self, now: Instant) -> Step {
        match self.phase {
            Phase::Waiting(until) if now >= until => {
                self.phase = Phase::Confirming;
                Step::Scan
            }
            Phase::Yielding(until) if now >= until => {
                self.phase = Phase::Member;
                self.own = None;
                Step::Yield
            }
            Phase::Waiting(until) | Phase::Yielding(until) => {
                Step::Wait(until.saturating_duration_since(now))
            }
            Phase::Looking | Phase::Confirming | Phase::Hosting => Step::Scan,
            Phase::Member => Step::Wait(self.rescan),
        }
    }

    /// Joining failed, the network went away, or hosting failed.
    pub fn on_lost(&mut self) -> Step {
        self.phase = Phase::Looking;
        self.own = None;
        Step::Scan
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn id(first: u8) -> [u8; 16] {
        let mut i = [0u8; 16];
        i[0] = first;
        i
    }

    #[test]
    fn better_hosts_wait_less() {
        let mains = Elector::new(Power::Mains, id(0), true);
        let battery = Elector::new(Power::Battery, id(255), true);
        assert!(mains.backoff(Duration::ZERO) < battery.backoff(Duration::from_secs(2)));
        let a = Elector::new(Power::Mains, id(200), true);
        let b = Elector::new(Power::Mains, id(100), true);
        assert!(a.backoff(Duration::ZERO) < b.backoff(Duration::ZERO));
    }

    #[test]
    fn joins_an_existing_host() {
        let t = Instant::now();
        let mut e = Elector::new(Power::Battery, id(1), true);
        assert_eq!(e.on_scan(t, &[[2; 6]], Duration::ZERO), Step::Join);
        assert_eq!(e.on_lost(), Step::Scan);
    }

    #[test]
    fn hosts_after_backoff_unless_someone_beat_it() {
        let t = Instant::now();
        let mut e = Elector::new(Power::Mains, id(200), true);
        let Step::Wait(w) = e.on_scan(t, &[], Duration::ZERO) else {
            panic!("waits")
        };
        assert_eq!(e.on_tick(t), Step::Wait(w), "too early");
        assert_eq!(e.on_tick(t + w), Step::Scan);
        assert_eq!(e.on_scan(t + w, &[], Duration::ZERO), Step::Host);
        assert!(e.is_host());

        let mut late = Elector::new(Power::Battery, id(0), true);
        let Step::Wait(w) = late.on_scan(t, &[], Duration::ZERO) else {
            panic!("waits")
        };
        late.on_tick(t + w);
        assert_eq!(late.on_scan(t + w, &[[9; 6]], Duration::ZERO), Step::Join);
    }

    #[test]
    fn cannot_host_keeps_looking() {
        let t = Instant::now();
        let mut e = Elector::new(Power::Mains, id(255), false);
        assert_eq!(e.on_scan(t, &[], Duration::ZERO), Step::Wait(e.rescan));
        assert_eq!(e.on_tick(t), Step::Scan);
        assert_eq!(e.on_scan(t, &[[3; 6]], Duration::ZERO), Step::Join);
    }

    #[test]
    fn higher_bssid_yields_on_merge() {
        let t = Instant::now();
        let host = |own: Bssid| {
            let mut e = Elector::new(Power::Mains, id(9), true);
            let Step::Wait(w) = e.on_scan(t, &[], Duration::ZERO) else {
                panic!()
            };
            e.on_tick(t + w);
            assert_eq!(e.on_scan(t + w, &[], Duration::ZERO), Step::Host);
            e.hosting_as(own);
            e
        };
        let (lo, hi) = ([1; 6], [2; 6]);
        let mut a = host(lo);
        let mut b = host(hi);
        let later = t + Duration::from_secs(60);
        assert_eq!(
            a.on_scan(later, &[lo, hi], Duration::ZERO),
            Step::Wait(a.rescan)
        );
        assert_eq!(
            b.on_scan(later, &[lo, hi], Duration::ZERO),
            Step::Wait(b.grace)
        );
        assert!(b.is_host(), "keeps hosting through the grace period");
        assert_eq!(b.on_tick(later + b.grace), Step::Yield);
        assert!(!b.is_host());
    }

    /// Nodes on a shared air: whatever hosts is visible to all. Two mains nodes may both
    /// start hosting in the same instant; the merge rule leaves exactly one host.
    #[test]
    fn a_group_settles_on_one_host() {
        struct N {
            e: Elector,
            bssid: Bssid,
            next: Instant,
            step: Step,
        }
        let t0 = Instant::now();
        let specs = [
            (Power::Battery, 10, true),
            (Power::Mains, 20, true),
            (Power::Mains, 30, true),
            (Power::Vehicle, 40, true),
            (Power::Mains, 50, false),
        ];
        let mut nodes: Vec<N> = specs
            .iter()
            .enumerate()
            .map(|(i, (p, first, host))| N {
                e: Elector::new(*p, id(*first), *host),
                bssid: [u8::try_from(i).unwrap() + 1; 6],
                next: t0,
                step: Step::Scan,
            })
            .collect();
        let mut now = t0;
        for _ in 0..600 {
            let air: Vec<Bssid> = nodes
                .iter()
                .filter(|n| n.e.is_host())
                .map(|n| n.bssid)
                .collect();
            for n in &mut nodes {
                if n.next > now {
                    continue;
                }
                let jitter = Duration::from_millis(u64::from(n.bssid[0]) * 37 % 2000);
                n.step = match n.step {
                    Step::Scan => n.e.on_scan(now, &air, jitter),
                    Step::Wait(_) => n.e.on_tick(now),
                    Step::Host => {
                        n.e.hosting_as(n.bssid);
                        Step::Wait(n.e.rescan)
                    }
                    Step::Join | Step::Yield => Step::Wait(n.e.rescan),
                };
                if let Step::Wait(d) = n.step {
                    n.next = now + d;
                }
            }
            now += Duration::from_millis(250);
        }
        let hosts: Vec<usize> = (0..nodes.len()).filter(|i| nodes[*i].e.is_host()).collect();
        assert_eq!(hosts.len(), 1, "one host: {hosts:?}");
        assert_eq!(nodes[hosts[0]].e.power, Power::Mains, "a mains node hosts");
    }
}
