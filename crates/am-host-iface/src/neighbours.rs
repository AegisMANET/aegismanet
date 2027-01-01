//! Nodes without internet that this node holds mail for, and the nodes near them.
//!
//! Such a node has no ticket that says who holds its mail. A node with internet that is
//! in contact with it, over a LAN or by radio, names it to the nodes that hold its own
//! mail. They hold mail for it too, and leave it with the node near it. They go on after
//! that node stops naming it, as it may only be switched off.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use am_backbone::Key;
use am_catalog::Minutes;
use am_host::util::{hex, unhex};

use crate::keepers::{save_json, FORMER};

/// Neighbours that one node may name.
const PER_NODE: usize = 256;
/// Nodes kept in all.
const MOST: usize = 4096;

/// One node without internet.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
struct Near {
    /// Connected nodes that name it now.
    via: BTreeSet<Key>,
    /// When one last did.
    seen: Minutes,
}

/// The nodes without internet that this node holds mail for, by node id.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub(crate) struct Neighbours(BTreeMap<[u8; 16], Near>);

impl Neighbours {
    /// `from` named its neighbours without internet, all of them.
    pub(crate) fn said(&mut self, from: Key, ids: &[[u8; 16]], now: Minutes) {
        let ids = &ids[..ids.len().min(PER_NODE)];
        for (id, n) in &mut self.0 {
            if !ids.contains(id) {
                n.via.remove(&from);
            }
        }
        for id in ids {
            if self.0.len() >= MOST && !self.0.contains_key(id) {
                break;
            }
            let n = self.0.entry(*id).or_default();
            n.via.insert(from);
            n.seen = now;
        }
    }

    /// `key` is no longer connected.
    pub(crate) fn gone(&mut self, key: &Key) {
        for n in self.0.values_mut() {
            n.via.remove(key);
        }
    }

    /// Forget nodes that none has named for as long as messages live.
    pub(crate) fn expire(&mut self, now: Minutes) {
        self.0.retain(|_, n| now.saturating_sub(n.seen) < FORMER);
    }

    /// Whether this node holds mail for the node `id`.
    pub(crate) fn contains(&self, id: &[u8]) -> bool {
        self.0.contains_key(id)
    }

    /// The nodes named, by node id.
    pub(crate) fn ids(&self) -> impl Iterator<Item = [u8; 16]> + '_ {
        self.0.keys().copied()
    }

    /// Nodes that are near `id` now.
    pub(crate) fn via(&self, id: &[u8; 16]) -> Vec<Key> {
        self.0
            .get(id)
            .map(|n| n.via.iter().copied().collect())
            .unwrap_or_default()
    }

    /// Read what an earlier run saved. Missing or unreadable: none.
    pub(crate) fn load(path: &Path, now: Minutes) -> Self {
        let saved: Vec<(String, Minutes)> = std::fs::read_to_string(path)
            .ok()
            .and_then(|t| serde_json::from_str(&t).ok())
            .unwrap_or_default();
        let mut s = Self(
            saved
                .into_iter()
                .filter_map(|(id, seen)| {
                    let via = BTreeSet::new();
                    Some((unhex::<16>(&id)?, Near { via, seen }))
                })
                .take(MOST)
                .collect(),
        );
        s.expire(now);
        s
    }

    /// Save them for the next run.
    pub(crate) fn save(&self, path: &Path) {
        let all: Vec<(String, Minutes)> = self.0.iter().map(|(id, n)| (hex(id), n.seen)).collect();
        save_json(path, &all);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_neighbour_is_kept_after_it_was_last_named_until_mail_expired() {
        let (a, b) = ([1; 32], [2; 32]);
        let mut s = Neighbours::default();
        s.said(a, &[[7; 16], [8; 16]], 100);
        s.said(b, &[[7; 16]], 100);
        assert_eq!(s.via(&[7; 16]), [a, b]);
        s.said(a, &[[8; 16]], 200);
        assert_eq!(s.via(&[7; 16]), [b]);
        s.gone(&b);
        assert!(s.via(&[7; 16]).is_empty() && s.contains(&[7; 16]));
        s.expire(100 + FORMER);
        assert!(!s.contains(&[7; 16]) && s.contains(&[8; 16]));
    }

    #[test]
    fn they_are_saved_and_one_node_cannot_fill_the_list() {
        let path = std::env::temp_dir().join(format!(
            "am-near-{}.json",
            hex(&am_host::util::random_bytes::<8>())
        ));
        let mut s = Neighbours::default();
        let many: Vec<[u8; 16]> = (0..1000u128).map(u128::to_be_bytes).collect();
        s.said([1; 32], &many, 100);
        assert_eq!(s.ids().count(), PER_NODE);
        s.save(&path);
        let back = Neighbours::load(&path, 100);
        assert!(back.ids().eq(s.ids()));
        assert!(
            back.via(&many[0]).is_empty(),
            "not connected after a restart"
        );
        let _ = std::fs::remove_file(&path);
    }
}
