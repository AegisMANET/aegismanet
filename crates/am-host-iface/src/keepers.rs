//! Which nodes hold this node's mail while it is offline.
//!
//! A node behind a home router, or one that is switched off, cannot be reached. So each
//! node picks up to [`KEEPERS`] connected nodes that others can reach and that offer to
//! hold mail, stays connected to them and names them in its signed ticket. A sender that
//! cannot reach the node leaves copies with those. The node gets them when it connects,
//! which it does itself, so it needs no open port.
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
/// Most of those.
const FORMER_MAX: usize = 8;

/// The nodes that hold this node's mail, each with when it was last connected.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub(crate) struct Keepers {
    named: Vec<(Key, Minutes)>,
    former: Vec<(Key, Minutes)>,
}

#[derive(Serialize, Deserialize)]
struct Saved {
    named: Vec<(String, Minutes)>,
    former: Vec<(String, Minutes)>,
}

impl Keepers {
    /// Take in the connected nodes that offer to hold mail, best first. Returns whether
    /// the nodes named changed.
    pub(crate) fn update(&mut self, offers: &[Key], now: Minutes) -> bool {
        for (k, seen) in &mut self.named {
            if offers.contains(k) {
                *seen = now;
            }
        }
        self.former
            .retain(|(_, seen)| now.saturating_sub(*seen) < FORMER);
        let mut changed = false;
        for k in offers {
            if self.named.iter().any(|(n, _)| n == k) {
                continue;
            }
            if self.named.len() >= KEEPERS {
                let Some(gone) = self
                    .named
                    .iter()
                    .position(|(_, seen)| now.saturating_sub(*seen) >= AWAY)
                else {
                    break;
                };
                let old = self.named.remove(gone);
                self.former.push(old);
            }
            self.former.retain(|(f, _)| f != k);
            self.named.push((*k, now));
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

    #[test]
    fn a_keeper_that_went_away_is_replaced_but_still_dialed_until_its_mail_expired() {
        let mut s = Keepers::default();
        assert!(s.update(&[k(1), k(2), k(3), k(4)], 100));
        assert_eq!(s.named().collect::<Vec<_>>(), [k(1), k(2), k(3)]);
        // Away for a moment, or with nobody to take its place: still named.
        assert!(!s.update(&[k(1), k(3), k(4)], 101));
        assert!(!s.update(&[k(1), k(3)], 110));
        assert!(s.update(&[k(1), k(3), k(4)], 111));
        assert_eq!(s.named().collect::<Vec<_>>(), [k(1), k(3), k(4)]);
        assert!(s.wanted().any(|x| x == k(2)));
        s.update(&[k(1), k(3), k(4)], 100 + FORMER);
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
        s.update(&[k(1), k(2), k(3)], 100);
        s.update(&[k(1), k(2), k(4)], 200);
        s.save(&path);
        assert_eq!(Keepers::load(&path), s);
        let _ = std::fs::remove_file(&path);
    }
}
