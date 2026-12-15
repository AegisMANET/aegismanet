//! Mesh-mode declarations: entering and leaving emergency mode.
//!
//! Following `docs/design/message-classes-and-addressing.md`, a node enters emergency
//! mode on a signed declaration, or locally and temporarily when it sees several
//! distinct SOS senders in a short window. Here the declaration is a threshold
//! declaration: a deployment names up to 32 declarers (for example local mesh
//! coordinators and a civil-protection key), and a declaration takes effect only when
//! `k` of those `n` have signed the same (epoch, mode). One compromised declarer can
//! therefore not switch the mesh on its own.
//!
//! Signatures are gathered in the network: each declarer signs on its own, and
//! partial declarations ride on hellos and merge where they meet. Signature checking
//! is outside this module. The caller passes only declarations whose signer bits it
//! has verified, so a node can add only its own bit; in the simulator, adversaries
//! can sign only as declarers they have compromised.

use am_types::{MeshMode, NodeId, Timestamp};
use heapless::Vec;

/// A (possibly partial) mode declaration.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct Declaration {
    /// Increases with each new declaration; a higher epoch supersedes a lower one.
    pub epoch: u16,
    /// The mode declared.
    pub mode: MeshMode,
    /// Bit `i` set when declarer `i` has signed.
    pub signers: u32,
}

impl Declaration {
    /// Number of signatures.
    #[must_use]
    pub fn count(&self) -> u32 {
        self.signers.count_ones()
    }

    /// Size on the wire: epoch, mode, signer mask, and one 64-byte signature per
    /// signer (Ed25519). Aggregate signatures would shrink this; not assumed.
    #[must_use]
    pub fn wire_len(&self) -> usize {
        2 + 1 + 4 + 64 * self.count() as usize
    }
}

/// Configuration of the declaration scheme for one deployment.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct ModeConfig {
    /// Signatures needed, `k`. Zero disables signed declarations.
    pub k: u8,
    /// This node's declarer index, if it is a declarer.
    pub declarer: Option<u8>,
    /// How long an adopted declaration lasts without renewal (proposal: 72 h).
    pub lifetime_ms: u64,
    /// Distinct SOS senders that switch the node locally (proposal: 3); 0 disables.
    pub auto_sos_senders: u8,
    /// Window for counting them (proposal: 30 min).
    pub auto_window_ms: u64,
    /// Count witnesses rather than sender keys: a credentialed sender anywhere, or the
    /// radio neighbour an SOS was heard from directly. Sybil keys behind one radio then
    /// count once. Off only to measure what it is worth.
    pub auto_by_neighbour: bool,
    /// How long a local switch lasts unless confirmed by a declaration.
    pub auto_hold_ms: u64,
}

impl Default for ModeConfig {
    fn default() -> Self {
        Self {
            k: 0,
            declarer: None,
            lifetime_ms: 72 * 3_600_000,
            auto_sos_senders: 0,
            auto_window_ms: 30 * 60_000,
            auto_by_neighbour: true,
            auto_hold_ms: 2 * 3_600_000,
        }
    }
}

/// Why the node is in its current mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub enum ModeSource {
    /// The deployment's configured mode; nothing declared.
    Configured,
    /// A threshold declaration.
    Declared,
    /// Local switch on distinct SOS senders.
    LocalSos,
}

/// Partial declarations held at once. Extra ones evict the one with fewest signatures,
/// so a flood of junk partial declarations cannot push out a well-signed one.
const CANDIDATES: usize = 4;
const SOS_SEEN: usize = 8;

/// A node's mode-declaration state.
#[derive(Debug, Clone)]
pub struct ModeState {
    cfg: ModeConfig,
    base: MeshMode,
    candidates: Vec<Declaration, CANDIDATES>,
    adopted: Option<(Declaration, Timestamp)>,
    sos: Vec<(NodeId, Timestamp), SOS_SEEN>,
    local_until: Option<Timestamp>,
}

impl ModeState {
    /// The configuration.
    #[must_use]
    pub fn cfg(&self) -> &ModeConfig {
        &self.cfg
    }

    /// New state; `base` is the configured mode used when nothing is declared.
    #[must_use]
    pub fn new(cfg: ModeConfig, base: MeshMode) -> Self {
        Self {
            cfg,
            base,
            candidates: Vec::new(),
            adopted: None,
            sos: Vec::new(),
            local_until: None,
        }
    }

    /// Change the configured mode used when nothing is declared.
    pub fn set_base(&mut self, base: MeshMode) {
        self.base = base;
    }

    /// The configuration.
    #[must_use]
    pub fn config(&self) -> &ModeConfig {
        &self.cfg
    }

    /// The mode in force now and why.
    #[must_use]
    pub fn mode(&self, now: Timestamp) -> (MeshMode, ModeSource) {
        if let Some((d, until)) = self.adopted {
            if now < until {
                return (d.mode, ModeSource::Declared);
            }
        }
        if self.local_until.is_some_and(|t| now < t) {
            return (MeshMode::Emergency, ModeSource::LocalSos);
        }
        (self.base, ModeSource::Configured)
    }

    /// The declaration to advertise: the adopted one if still in force, else the
    /// best-signed candidate.
    #[must_use]
    pub fn advertise(&self, now: Timestamp) -> Option<Declaration> {
        let newest_epoch = self.adopted.filter(|(_, t)| now < *t).map(|(d, _)| d.epoch);
        self.candidates
            .iter()
            .filter(|c| newest_epoch.is_none_or(|e| c.epoch > e))
            .max_by_key(|c| (c.count(), c.epoch))
            .copied()
            .or(self.adopted.filter(|(_, t)| now < *t).map(|(d, _)| d))
    }

    /// Sign a declaration as this node's declarer key. Returns false if this node is
    /// not a declarer.
    pub fn sign(&mut self, epoch: u16, mode: MeshMode, now: Timestamp) -> bool {
        let Some(i) = self.cfg.declarer else {
            return false;
        };
        self.merge(
            &Declaration {
                epoch,
                mode,
                signers: 1 << (i & 31),
            },
            now,
        );
        true
    }

    /// Take in a declaration heard from a peer, whose signatures the caller verified.
    /// Returns true if the mode in force changed.
    pub fn merge(&mut self, d: &Declaration, now: Timestamp) -> bool {
        if self.cfg.k == 0 || d.signers == 0 {
            return false;
        }
        let before = self.mode(now).0;
        if self
            .adopted
            .is_some_and(|(a, t)| now < t && d.epoch < a.epoch)
        {
            return false;
        }
        let merged = if let Some(c) = self
            .candidates
            .iter_mut()
            .find(|c| c.epoch == d.epoch && c.mode == d.mode)
        {
            c.signers |= d.signers;
            *c
        } else {
            if self.candidates.is_full() {
                let (pos, weakest) = self
                    .candidates
                    .iter()
                    .enumerate()
                    .min_by_key(|(_, c)| (c.count(), c.epoch))
                    .map(|(i, c)| (i, *c))
                    .unwrap_or((0, *d));
                if (weakest.count(), weakest.epoch) >= (d.count(), d.epoch) {
                    return false;
                }
                self.candidates.swap_remove(pos);
            }
            let _ = self.candidates.push(*d);
            *d
        };
        if merged.count() >= u32::from(self.cfg.k) {
            let until = match self.adopted {
                // More signatures on the declaration already in force.
                Some((a, t)) if now < t && a.epoch == merged.epoch => t,
                _ => now.plus_ms(self.cfg.lifetime_ms),
            };
            self.adopted = Some((merged, until));
            self.candidates.retain(|c| c.epoch > merged.epoch);
            // A confirmed declaration replaces any local switch.
            self.local_until = None;
        }
        self.mode(now).0 != before
    }

    /// An SOS bundle vouched for by `sender` (see `auto_by_neighbour`) was received or
    /// relayed. Returns true if this switched the node into local emergency mode.
    pub fn saw_sos(&mut self, sender: NodeId, now: Timestamp) -> bool {
        let n = usize::from(self.cfg.auto_sos_senders);
        if n == 0 {
            return false;
        }
        let window = self.cfg.auto_window_ms;
        self.sos
            .retain(|(s, t)| *s != sender && now.0.saturating_sub(t.0) < window);
        if self.sos.is_full() {
            self.sos.remove(0);
        }
        let _ = self.sos.push((sender, now));
        if self.sos.len() >= n && self.mode(now).0 != MeshMode::Emergency {
            self.local_until = Some(now.plus_ms(self.cfg.auto_hold_ms));
            return true;
        }
        if self.sos.len() >= n {
            // Already in emergency; extend a local switch but never a declared mode.
            if let Some(t) = &mut self.local_until {
                *t = (*t).max(now.plus_ms(self.cfg.auto_hold_ms));
            }
        }
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cfg(k: u8, declarer: Option<u8>) -> ModeConfig {
        ModeConfig {
            k,
            declarer,
            ..ModeConfig::default()
        }
    }

    #[test]
    fn needs_k_distinct_signers() {
        let t = Timestamp(0);
        let mut s = ModeState::new(cfg(2, None), MeshMode::Normal);
        let one = Declaration {
            epoch: 1,
            mode: MeshMode::Emergency,
            signers: 0b001,
        };
        assert!(!s.merge(&one, t));
        assert!(!s.merge(&one, t), "the same signer twice is still one");
        assert_eq!(s.mode(t).0, MeshMode::Normal);
        let two = Declaration {
            signers: 0b100,
            ..one
        };
        assert!(s.merge(&two, t));
        assert_eq!(s.mode(t), (MeshMode::Emergency, ModeSource::Declared));
        assert_eq!(s.advertise(t).unwrap().signers, 0b101);
    }

    #[test]
    fn declaration_expires_and_newer_epoch_wins() {
        let mut s = ModeState::new(cfg(1, Some(0)), MeshMode::Normal);
        assert!(s.sign(1, MeshMode::Emergency, Timestamp(0)));
        assert_eq!(s.mode(Timestamp(1)).0, MeshMode::Emergency);
        let later = Timestamp(73 * 3_600_000);
        assert_eq!(s.mode(later).0, MeshMode::Normal);
        let mut s = ModeState::new(cfg(1, None), MeshMode::Normal);
        let e = Declaration {
            epoch: 1,
            mode: MeshMode::Emergency,
            signers: 1,
        };
        s.merge(&e, Timestamp(0));
        let stale = Declaration {
            epoch: 0,
            mode: MeshMode::Normal,
            signers: 2,
        };
        assert!(!s.merge(&stale, Timestamp(1)));
        let end = Declaration {
            epoch: 2,
            mode: MeshMode::Normal,
            signers: 2,
        };
        assert!(s.merge(&end, Timestamp(2)));
        assert_eq!(s.mode(Timestamp(3)).0, MeshMode::Normal);
    }

    #[test]
    fn junk_partials_do_not_evict_a_well_signed_candidate() {
        let t = Timestamp(0);
        let mut s = ModeState::new(cfg(3, None), MeshMode::Normal);
        let good = Declaration {
            epoch: 5,
            mode: MeshMode::Emergency,
            signers: 0b11,
        };
        s.merge(&good, t);
        for e in 10..30 {
            s.merge(
                &Declaration {
                    epoch: e,
                    mode: MeshMode::Emergency,
                    signers: 1 << 9,
                },
                t,
            );
        }
        assert!(s.merge(
            &Declaration {
                signers: 0b100,
                ..good
            },
            t
        ));
    }

    #[test]
    fn distinct_sos_senders_switch_locally_then_expire() {
        let c = ModeConfig {
            auto_sos_senders: 3,
            ..ModeConfig::default()
        };
        let mut s = ModeState::new(c, MeshMode::Normal);
        let t = Timestamp(0);
        assert!(!s.saw_sos(NodeId::from_index(1), t));
        assert!(!s.saw_sos(NodeId::from_index(1), t));
        assert!(!s.saw_sos(NodeId::from_index(2), t));
        assert!(s.saw_sos(NodeId::from_index(3), t));
        assert_eq!(s.mode(t), (MeshMode::Emergency, ModeSource::LocalSos));
        assert_eq!(s.mode(Timestamp(3 * 3_600_000)).0, MeshMode::Normal);
    }
}
