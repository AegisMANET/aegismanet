//! Signed seed lists: a short list of long-lived gateways for a gateway that has lost
//! every other way of finding the backbone.
//!
//! A gateway normally finds others through its configured peers, its address book,
//! radio beacons and the DHT. When none of those gives it a single connection, it
//! reads a seed list, for example from a DNS TXT record, dials the gateways it names,
//! and from the first one that answers learns the rest of the catalog by the usual
//! sync. So a list never needs to be complete: a few reachable gateways are enough.
//!
//! The list is signed by a key that the node's `[trust]` roots accept for the
//! `backbone.seeds` role (in practice the mesh coordinators' threshold root, which
//! signs offline). Whoever hosts the list (a DNS zone, a web page, a chat post) only
//! carries it: they can withhold it or serve an old one, but cannot change it. An
//! older list never replaces a newer one, and an expired list is used only when there
//! is nothing else.
//!
//! Like everything else gateways learn, the entries are hints: dialing a listed key
//! proves the key, and the listed endpoints are only where to try first.

use alloc::vec::Vec;

use am_trust::{Role, TrustConfig};
use ed25519_dalek::{Signature as DalekSig, Verifier as _, VerifyingKey};

use crate::record::MAX_ENDPOINT_LEN;
use crate::{split_sig, Minutes, PublicKey, Signature, LATER_MAX};

/// Most gateways one list names. Several lists (for example several TXT records)
/// may be published side by side.
pub const MAX_SEEDS: usize = 8;
/// Most endpoints per listed gateway.
pub const MAX_SEED_ENDPOINTS: usize = 2;
/// Longest encoded list (bytes), with room for fields that a later version adds before
/// the signature, which are kept and passed on.
pub const MAX_SEEDS_LEN: usize = 1
    + 32
    + 4
    + 4
    + 1
    + MAX_SEEDS * (32 + 1 + MAX_SEED_ENDPOINTS * (1 + MAX_ENDPOINT_LEN))
    + 64
    + LATER_MAX;

const VERSION: u8 = 1;
const LABEL: &[u8] = b"aegis-seed-list-v1";

/// Why a list is refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SeedsError {
    /// Bytes do not decode, or a field is over its limit.
    Malformed,
    /// Unknown version.
    Version,
    /// The signature does not verify under the list's signer key.
    BadSignature,
    /// The signer is not a root accepted for `backbone.seeds`.
    UntrustedSigner,
}

/// One listed gateway.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Seed {
    /// Its node key.
    pub key: PublicKey,
    /// Where to try it, in the catalog's endpoint text form (`203.0.113.5:7400`,
    /// `gw.example.org:7400`, `relay:https://...`), best first.
    pub endpoints: Vec<Vec<u8>>,
}

/// A list's fields, before signing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SeedListBody {
    /// The key that signs it.
    pub signer: PublicKey,
    /// When it was made (unix minutes). A newer list replaces an older one.
    pub issued: Minutes,
    /// When it stops being current (unix minutes). An expired list is used only as a
    /// last resort.
    pub expires: Minutes,
    /// The gateways.
    pub seeds: Vec<Seed>,
}

/// A signed seed list.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SeedList {
    body: SeedListBody,
    /// The fields as signed, with any of a later version.
    signed: Vec<u8>,
    sig: Signature,
}

impl core::ops::Deref for SeedList {
    type Target = SeedListBody;
    fn deref(&self) -> &SeedListBody {
        &self.body
    }
}

impl SeedListBody {
    fn check(&self) -> Result<(), SeedsError> {
        let ok = !self.seeds.is_empty()
            && self.seeds.len() <= MAX_SEEDS
            && self.expires > self.issued
            && self.seeds.iter().all(|s| {
                s.endpoints.len() <= MAX_SEED_ENDPOINTS
                    && s.endpoints
                        .iter()
                        .all(|e| !e.is_empty() && e.len() <= MAX_ENDPOINT_LEN)
            });
        if ok {
            Ok(())
        } else {
            Err(SeedsError::Malformed)
        }
    }

    fn write(&self, v: &mut Vec<u8>) {
        v.push(VERSION);
        v.extend_from_slice(&self.signer);
        v.extend_from_slice(&self.issued.to_be_bytes());
        v.extend_from_slice(&self.expires.to_be_bytes());
        #[allow(clippy::cast_possible_truncation)] // checked: at most MAX_SEEDS
        v.push(self.seeds.len() as u8);
        for s in &self.seeds {
            v.extend_from_slice(&s.key);
            #[allow(clippy::cast_possible_truncation)] // checked: at most MAX_SEED_ENDPOINTS
            v.push(s.endpoints.len() as u8);
            for e in &s.endpoints {
                #[allow(clippy::cast_possible_truncation)] // checked: at most MAX_ENDPOINT_LEN
                v.push(e.len() as u8);
                v.extend_from_slice(e);
            }
        }
    }

    /// The bytes the signer signs. Exposed so that a list can be signed offline, for
    /// example by a threshold root's share holders.
    ///
    /// # Errors
    /// [`SeedsError::Malformed`] over a limit, with no seeds, or expiring before issue.
    pub fn signed_bytes(&self) -> Result<Vec<u8>, SeedsError> {
        self.check()?;
        let mut v = Vec::from(LABEL);
        self.write(&mut v);
        Ok(v)
    }

    /// Attach a signature made over [`Self::signed_bytes`].
    ///
    /// # Errors
    /// [`SeedsError::Malformed`]; [`SeedsError::BadSignature`] if it is not the
    /// signer's signature.
    pub fn with_signature(self, sig: Signature) -> Result<SeedList, SeedsError> {
        self.check()?;
        let mut signed = Vec::with_capacity(256);
        self.write(&mut signed);
        let l = SeedList {
            body: self,
            signed,
            sig,
        };
        l.verify()?;
        Ok(l)
    }

    /// Sign (`sign` signs with the key named in `self.signer`).
    ///
    /// # Errors
    /// As [`Self::with_signature`].
    pub fn sign(self, sign: impl FnOnce(&[u8]) -> Signature) -> Result<SeedList, SeedsError> {
        let sig = sign(&self.signed_bytes()?);
        self.with_signature(sig)
    }
}

impl SeedList {
    fn verify(&self) -> Result<(), SeedsError> {
        let msg = [LABEL, &self.signed].concat();
        let ok = VerifyingKey::from_bytes(&self.body.signer)
            .is_ok_and(|k| k.verify(&msg, &DalekSig::from_bytes(&self.sig)).is_ok());
        if ok {
            Ok(())
        } else {
            Err(SeedsError::BadSignature)
        }
    }

    /// The fields.
    #[must_use]
    pub fn body(&self) -> &SeedListBody {
        &self.body
    }

    /// Whether the signer is one of `trust`'s roots and is accepted for
    /// `backbone.seeds`.
    #[must_use]
    pub fn signer_trusted(&self, trust: &TrustConfig) -> bool {
        trust
            .roots
            .iter()
            .any(|r| r.key == self.body.signer && r.roles.has(Role::BackboneSeeds))
    }

    /// Whether it is still current at `now` (unix minutes).
    #[must_use]
    pub fn current(&self, now: Minutes) -> bool {
        now < self.body.expires
    }

    /// Encoded.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        [&self.signed[..], &self.sig].concat()
    }

    /// Decode and check the signature, but not who signed it.
    ///
    /// # Errors
    /// [`SeedsError`].
    pub fn decode(b: &[u8]) -> Result<Self, SeedsError> {
        if b.len() > MAX_SEEDS_LEN {
            return Err(SeedsError::Malformed);
        }
        let (signed, sig) = split_sig(b).ok_or(SeedsError::Malformed)?;
        let mut r = signed;
        let mut take = |n: usize| -> Result<&[u8], SeedsError> {
            if r.len() < n {
                return Err(SeedsError::Malformed);
            }
            let (a, rest) = r.split_at(n);
            r = rest;
            Ok(a)
        };
        if take(1)?[0] != VERSION {
            return Err(SeedsError::Version);
        }
        let mut signer = [0u8; 32];
        signer.copy_from_slice(take(32)?);
        let mut m = [0u8; 4];
        m.copy_from_slice(take(4)?);
        let issued = Minutes::from_be_bytes(m);
        m.copy_from_slice(take(4)?);
        let expires = Minutes::from_be_bytes(m);
        let n = usize::from(take(1)?[0]);
        if n > MAX_SEEDS {
            return Err(SeedsError::Malformed);
        }
        let mut seeds = Vec::with_capacity(n);
        for _ in 0..n {
            let mut key = [0u8; 32];
            key.copy_from_slice(take(32)?);
            let k = usize::from(take(1)?[0]);
            if k > MAX_SEED_ENDPOINTS {
                return Err(SeedsError::Malformed);
            }
            let mut endpoints = Vec::with_capacity(k);
            for _ in 0..k {
                let len = usize::from(take(1)?[0]);
                endpoints.push(take(len)?.to_vec());
            }
            seeds.push(Seed { key, endpoints });
        }
        let body = SeedListBody {
            signer,
            issued,
            expires,
            seeds,
        };
        body.check()?;
        let l = Self {
            body,
            signed: signed.to_vec(),
            sig,
        };
        l.verify()?;
        Ok(l)
    }

    /// Decode and check that a root accepted for `backbone.seeds` signed it.
    ///
    /// # Errors
    /// [`SeedsError`].
    pub fn decode_trusted(b: &[u8], trust: &TrustConfig) -> Result<Self, SeedsError> {
        let l = Self::decode(b)?;
        if l.signer_trusted(trust) {
            Ok(l)
        } else {
            Err(SeedsError::UntrustedSigner)
        }
    }
}

/// Of several lists, the ones to use at `now`: the newest issue among current lists,
/// or, if none is current, the newest issue among expired ones. Lists published side by
/// side with the same issue time are all kept, so one list may span several records.
#[must_use]
pub fn choose(lists: &[SeedList], now: Minutes) -> Vec<&SeedList> {
    let current: Vec<&SeedList> = lists.iter().filter(|l| l.current(now)).collect();
    let pool: Vec<&SeedList> = if current.is_empty() {
        lists.iter().collect()
    } else {
        current
    };
    let Some(newest) = pool.iter().map(|l| l.issued).max() else {
        return Vec::new();
    };
    pool.into_iter().filter(|l| l.issued == newest).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use am_trust::{RoleSet, Root};
    use ed25519_dalek::{Signer as _, SigningKey};

    fn list(sk: &SigningKey, issued: Minutes, expires: Minutes, n: u8) -> SeedList {
        SeedListBody {
            signer: sk.verifying_key().to_bytes(),
            issued,
            expires,
            seeds: (0..n)
                .map(|i| Seed {
                    key: [i + 1; 32],
                    endpoints: alloc::vec![
                        b"192.0.2.1:7400".to_vec(),
                        b"relay:https://r.example".to_vec()
                    ],
                })
                .collect(),
        }
        .sign(|m| sk.sign(m).to_bytes())
        .unwrap()
    }

    #[test]
    fn round_trip_and_tamper() {
        let sk = SigningKey::from_bytes(&[7; 32]);
        let l = list(&sk, 100, 200, 3);
        let b = l.encode();
        assert_eq!(SeedList::decode(&b).unwrap(), l);
        let mut bad = b.clone();
        bad[40] ^= 1;
        assert_eq!(SeedList::decode(&bad), Err(SeedsError::BadSignature));
        assert_eq!(
            SeedList::decode(&b[..b.len() - 1]),
            Err(SeedsError::Malformed)
        );
        let full = list(&sk, 100, 200, MAX_SEEDS as u8);
        assert!(full.encode().len() <= MAX_SEEDS_LEN);
    }

    #[test]
    fn only_a_root_for_backbone_seeds_is_trusted() {
        let sk = SigningKey::from_bytes(&[7; 32]);
        let b = list(&sk, 100, 200, 1).encode();
        let root = |roles: &[Role]| TrustConfig {
            roots: alloc::vec![Root {
                key: sk.verifying_key().to_bytes(),
                roles: RoleSet::of(roles),
            }],
        };
        assert!(SeedList::decode_trusted(&b, &root(&[Role::BackboneSeeds])).is_ok());
        assert_eq!(
            SeedList::decode_trusted(&b, &root(&[Role::GatewayOperate])),
            Err(SeedsError::UntrustedSigner)
        );
        assert_eq!(
            SeedList::decode_trusted(&b, &TrustConfig::default()),
            Err(SeedsError::UntrustedSigner)
        );
    }

    #[test]
    fn limits_are_checked() {
        let sk = SigningKey::from_bytes(&[7; 32]);
        let body = |issued, expires, seeds| SeedListBody {
            signer: sk.verifying_key().to_bytes(),
            issued,
            expires,
            seeds,
        };
        assert_eq!(
            body(1, 2, Vec::new()).signed_bytes(),
            Err(SeedsError::Malformed)
        );
        let one = alloc::vec![Seed {
            key: [1; 32],
            endpoints: Vec::new()
        }];
        assert_eq!(
            body(2, 2, one.clone()).signed_bytes(),
            Err(SeedsError::Malformed)
        );
        let other = SigningKey::from_bytes(&[8; 32]);
        assert_eq!(
            body(1, 2, one).sign(|m| other.sign(m).to_bytes()),
            Err(SeedsError::BadSignature)
        );
    }

    #[test]
    fn newest_current_lists_win() {
        let sk = SigningKey::from_bytes(&[7; 32]);
        let old = list(&sk, 100, 1000, 1);
        let new_a = list(&sk, 200, 1000, 2);
        let new_b = list(&sk, 200, 1000, 3);
        let lapsed = list(&sk, 300, 400, 1);
        let all = [old.clone(), new_a.clone(), new_b.clone(), lapsed.clone()];
        assert_eq!(choose(&all, 500), [&new_a, &new_b]);
        // Nothing current: the newest expired list is better than none.
        assert_eq!(choose(&all, 2000), [&lapsed]);
        assert!(choose(&[], 0).is_empty());
    }
}
