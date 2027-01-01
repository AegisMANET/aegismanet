//! Which nodes hold this node's mail while it is offline.
//!
//! A node behind a home router, or one that is switched off, cannot be reached. So each
//! node picks up to [`KEEPERS`] connected nodes that others can reach and that offer to
//! hold mail, stays connected to them and names them in its signed ticket. A sender that
//! cannot reach the node leaves copies with those. The node gets them when it connects,
//! which it does itself, so it needs no open port.
//!
//! Anyone can offer, also someone who then loses the mail. So they are taken from
//! different networks, with one among them that the operator configured or that has been
//! known for a week. Until there is such a one, a node from a seed list counts.
//!
//! One that went away is replaced as soon as there is another to take its place. It may
//! still hold mail, so this node goes on dialing it until that mail has expired.

use std::path::Path;

use am_backbone::Key;
use am_catalog::Minutes;
use am_host::util::{hex, unhex};
use serde::{Deserialize, Serialize};

/// Most nodes that hold this node's mail: as many as a ticket names.
pub(crate) const KEEPERS: usize = am_catalog::ticket::MAX_TICKET_PEERS;
/// Minutes that one may be away before another takes its place.
const AWAY: Minutes = 3;
/// How long to go on dialing one that was replaced: messages live a week at most.
pub(crate) const FORMER: Minutes = 8 * 24 * 60;
/// A node is known for long from a week after the first connection that worked.
const KNOWN_LONG: Minutes = 7 * 24 * 60;
/// Minutes between two times that one still there gives way to another: each change
/// must reach the senders.
const SETTLE: Minutes = 60;
/// Most of those that were replaced.
const FORMER_MAX: usize = 8;

/// The nodes that hold this node's mail, each with when it was last connected.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub(crate) struct Keepers {
    named: Vec<(Key, Minutes)>,
    former: Vec<(Key, Minutes)>,
    /// When one that was still there last gave way to another (not saved).
    changed_at: Option<Minutes>,
}

/// A connected node that offers to hold mail.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Offer {
    pub key: Key,
    /// The network it is in ([`network`]), if it is connected directly.
    pub net: Option<[u8; 5]>,
    /// When a connection to it first worked.
    pub since: Minutes,
    /// Configured by the operator.
    pub configured: bool,
    /// From a seed list.
    pub seed: bool,
}

impl Offer {
    /// Whether an attacker who came lately can't be behind it: the operator chose it, it
    /// has been known for long, or a seed list names it.
    fn trusted(&self, now: Minutes) -> bool {
        self.configured || self.seed || now.saturating_sub(self.since) >= KNOWN_LONG
    }
}

/// The network of an address: the first 16 bits of an IPv4 address, 32 of an IPv6 one.
/// One party seldom has addresses in many of them.
pub(crate) fn network(ip: std::net::IpAddr) -> [u8; 5] {
    match ip.to_canonical() {
        std::net::IpAddr::V4(a) => {
            let o = a.octets();
            [4, o[0], o[1], 0, 0]
        }
        std::net::IpAddr::V6(a) => {
            let o = a.octets();
            [6, o[0], o[1], o[2], o[3]]
        }
    }
}

#[derive(Serialize, Deserialize)]
struct Saved {
    named: Vec<(String, Minutes)>,
    former: Vec<(String, Minutes)>,
}

impl Keepers {
    /// Take in the connected nodes that offer to hold mail, best first. Returns whether
    /// the nodes named changed.
    pub(crate) fn update(&mut self, offers: &[Offer], now: Minutes) -> bool {
        let offered = |k: &Key| offers.iter().find(|o| o.key == *k);
        for (k, seen) in &mut self.named {
            if offered(k).is_some() {
                *seen = now;
            }
        }
        self.former
            .retain(|(_, seen)| now.saturating_sub(*seen) < FORMER);
        let mut changed = false;
        loop {
            let named: Vec<&Offer> = self.named.iter().filter_map(|(k, _)| offered(k)).collect();
            let trusted = named.iter().any(|o| o.trusted(now));
            let other_net = |o: &Offer| !named.iter().any(|n| n.net == o.net);
            let free = offers
                .iter()
                .filter(|o| !self.named.iter().any(|(k, _)| *k == o.key));
            // One known for long first, if none is, then one in another network.
            let Some(best) = free.min_by_key(|o| (trusted || !o.trusted(now), !other_net(o)))
            else {
                break;
            };
            if self.named.len() >= KEEPERS {
                let gone = self
                    .named
                    .iter()
                    .position(|(_, seen)| now.saturating_sub(*seen) >= AWAY);
                // Whether one that is no seed is trusted, once `best` is in.
                let known_long = |best: &Offer| {
                    let all = named.iter().copied().chain([best]);
                    all.into_iter().any(|o| !o.seed && o.trusted(now))
                };
                // All are here: one goes only if the other spreads the risk better.
                let worse = || {
                    if self
                        .changed_at
                        .is_some_and(|t| now.saturating_sub(t) < SETTLE)
                    {
                        return None;
                    }
                    let gain_trust = !trusted && best.trusted(now);
                    let goes = named
                        .iter()
                        .filter(|o| {
                            gain_trust
                                || (other_net(best)
                                    && !(trusted && o.trusted(now))
                                    && named.iter().any(|n| n.key != o.key && n.net == o.net))
                                || (o.seed && known_long(best) && !best.seed && other_net(best))
                        })
                        .max_by_key(|o| o.since)?;
                    self.named.iter().position(|(k, _)| *k == goes.key)
                };
                let Some(goes) = gone.or_else(worse) else {
                    break;
                };
                let old = self.named.remove(goes);
                self.former.push(old);
                self.changed_at = Some(now);
            }
            let key = best.key;
            self.former.retain(|(f, _)| *f != key);
            self.named.push((key, now));
            changed = true;
        }
        if self.former.len() > FORMER_MAX {
            self.former
                .sort_by_key(|(_, seen)| std::cmp::Reverse(*seen));
            self.former.truncate(FORMER_MAX);
        }
        changed
    }

    /// The nodes to name in the ticket.
    pub(crate) fn named(&self) -> impl Iterator<Item = Key> + '_ {
        self.named.iter().map(|(k, _)| *k)
    }

    /// The nodes to stay connected to: those named, and earlier ones that may still hold
    /// mail.
    pub(crate) fn wanted(&self) -> impl Iterator<Item = Key> + '_ {
        self.named.iter().chain(&self.former).map(|(k, _)| *k)
    }

    /// Whether there are as many as there may be.
    pub(crate) fn full(&self) -> bool {
        self.named.len() >= KEEPERS
    }

    /// Read what an earlier run saved. Missing or unreadable: none.
    pub(crate) fn load(path: &Path) -> Self {
        let keys = |v: Vec<(String, Minutes)>, most: usize| {
            v.into_iter()
                .filter_map(|(k, seen)| Some((unhex::<32>(&k)?, seen)))
                .take(most)
                .collect()
        };
        std::fs::read_to_string(path)
            .ok()
            .and_then(|t| serde_json::from_str::<Saved>(&t).ok())
            .map(|s| Self {
                named: keys(s.named, KEEPERS),
                former: keys(s.former, FORMER_MAX),
                changed_at: None,
            })
            .unwrap_or_default()
    }

    /// Save them for the next run.
    pub(crate) fn save(&self, path: &Path) {
        let text = |v: &[(Key, Minutes)]| v.iter().map(|(k, seen)| (hex(k), *seen)).collect();
        save_json(
            path,
            &Saved {
                named: text(&self.named),
                former: text(&self.former),
            },
        );
    }
}

/// Write `value` to `path` whole or not at all.
pub(crate) fn save_json(path: &Path, value: &impl Serialize) {
    let Ok(text) = serde_json::to_string(value) else {
        return;
    };
    let tmp = path.with_extension("json.tmp");
    if std::fs::write(&tmp, text)
        .and_then(|()| std::fs::rename(&tmp, path))
        .is_err()
    {
        tracing::debug!(path = %path.display(), "could not save");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn k(i: u8) -> Key {
        [i; 32]
    }

    /// Each in its own network, known since minute 0.
    fn o(i: u8) -> Offer {
        Offer {
            key: k(i),
            net: Some([4, i, 0, 0, 0]),
            since: 0,
            configured: false,
            seed: false,
        }
    }

    #[test]
    fn they_are_in_different_networks_with_a_long_known_one() {
        let now = 2 * KNOWN_LONG;
        let new = |i: u8, net: u8| Offer {
            net: Some([4, net, 0, 0, 0]),
            since: now - 10,
            ..o(i)
        };
        let named = |s: &Keepers| {
            let mut v: Vec<u8> = s.named().map(|k| k[0]).collect();
            v.sort_unstable();
            v
        };
        // Five new ones in one network come first, and take all places.
        let mut offers: Vec<Offer> = (1..6).map(|i| new(i, 9)).collect();
        let mut s = Keepers::default();
        s.update(&offers, now);
        assert_eq!(named(&s), [1, 2, 3]);
        // One known for long takes the place of one of them at once.
        offers.push(o(7));
        assert!(s.update(&offers, now + 1));
        assert!(s.named().any(|x| x == k(7)));
        // Then another network, but an hour later, and the long-known one stays.
        offers.push(new(8, 8));
        assert!(!s.update(&offers, now + 30));
        assert!(s.update(&offers, now + 61));
        assert!(s.named().any(|x| x == k(7)) && s.named().any(|x| x == k(8)));
        // Now it is settled.
        let settled = named(&s);
        for t in 1..10 {
            assert!(!s.update(&offers, now + 61 + t * SETTLE));
        }
        assert_eq!(named(&s), settled);
    }

    #[test]
    fn a_seed_counts_until_others_are_known_for_long() {
        let now = 2 * KNOWN_LONG;
        let seed = Offer {
            since: now,
            seed: true,
            ..o(1)
        };
        let new = |i| Offer { since: now, ..o(i) };
        let mut s = Keepers::default();
        for t in 0..3 {
            s.update(&[new(2), new(3), new(4), seed.clone()], now + t * SETTLE);
            assert!(s.named().any(|x| x == k(1)), "a seed while nobody is known");
        }
        let all = [o(2), o(3), o(4), seed];
        let mut t = now + 3 * SETTLE;
        for _ in 0..3 {
            t += SETTLE;
            s.update(&all, t);
        }
        assert!(!s.named().any(|x| x == k(1)), "its place goes to others");
        assert_eq!(s.named().count(), KEEPERS);
    }

    #[test]
    fn a_keeper_that_went_away_is_replaced_but_still_dialed_until_its_mail_expired() {
        let mut s = Keepers::default();
        assert!(s.update(&[o(1), o(2), o(3), o(4)], 100));
        assert_eq!(s.named().collect::<Vec<_>>(), [k(1), k(2), k(3)]);
        // Away for a moment, or with nobody to take its place: still named.
        assert!(!s.update(&[o(1), o(3), o(4)], 101));
        assert!(!s.update(&[o(1), o(3)], 110));
        assert!(s.update(&[o(1), o(3), o(4)], 111));
        assert_eq!(s.named().collect::<Vec<_>>(), [k(1), k(3), k(4)]);
        assert!(s.wanted().any(|x| x == k(2)));
        s.update(&[o(1), o(3), o(4)], 100 + FORMER);
        assert!(!s.wanted().any(|x| x == k(2)));
    }

    #[test]
    fn they_are_saved_for_the_next_run() {
        let path = std::env::temp_dir().join(format!(
            "am-keepers-{}.json",
            hex(&am_host::util::random_bytes::<8>())
        ));
        assert_eq!(Keepers::load(&path), Keepers::default());
        let mut s = Keepers::default();
        s.update(&[o(1), o(2), o(3)], 100);
        s.update(&[o(1), o(2), o(4)], 200);
        s.save(&path);
        s.changed_at = None;
        assert_eq!(Keepers::load(&path), s);
        let _ = std::fs::remove_file(&path);
    }
}
