//! Backbone beacons: a gateway's view of the backbone, carried over radio.
//!
//! A cut in the internet (a failed upstream, a national filter, a region on satellite
//! only) can split the backbone into parts that each look whole from inside. The radio
//! mesh does not depend on the internet, so it can carry the news across the cut. Every
//! serving gateway signs a small beacon: its key, when it was made, the
//! [`Summary`] of its catalog (which gateways it knows), and, unless it runs quiet, one
//! or two of its endpoints. Nodes that hear one keep a few in a [`BeaconCache`] and hand
//! them to the next gateways they meet. A gateway that receives a beacon from a gateway
//! it is not connected to, whose summary differs from its own, has found a split, and
//! now holds what it needs to heal it: a key to dial and where to try first.
//!
//! Carrying nodes need not check signatures: [`peek`] reads the key and date of an
//! encoded beacon without verifying it, so the cache fits a microcontroller. Gateways
//! decode with [`Beacon::decode`], which verifies.
//!
//! Beacons are signed, not encrypted, so they may travel on amateur links.

use alloc::vec::Vec;

use ed25519_dalek::{Signature as DalekSig, Verifier as _, VerifyingKey};

use crate::diversity::Summary;
use crate::record::MAX_ENDPOINT_LEN;
use crate::{Minutes, PublicKey, Signature};

/// Most endpoints a beacon carries.
pub const MAX_BEACON_ENDPOINTS: usize = 2;
/// Longest encoded beacon (bytes).
pub const MAX_BEACON_LEN: usize =
    1 + 32 + 4 + Summary::LEN + 1 + MAX_BEACON_ENDPOINTS * (1 + MAX_ENDPOINT_LEN) + 64;
/// A beacon older than this is dropped by carriers and ignored by gateways (minutes).
pub const MAX_BEACON_AGE: Minutes = 6 * 60;

const VERSION: u8 = 1;
const LABEL: &[u8] = b"aegis-backbone-beacon-v1";

/// Why a beacon is refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BeaconError {
    /// Bytes do not decode, or a field is over its limit.
    Malformed,
    /// Unknown version.
    Version,
    /// The signature does not verify under the beacon's key.
    BadSignature,
}

/// A beacon's fields, before signing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BeaconBody {
    /// The gateway's key.
    pub key: PublicKey,
    /// When it was made (unix minutes).
    pub issued: Minutes,
    /// Which gateways its catalog held.
    pub summary: Summary,
    /// Up to [`MAX_BEACON_ENDPOINTS`] of its endpoints, best first; none for a quiet
    /// gateway.
    pub endpoints: Vec<Vec<u8>>,
}

/// A signed beacon.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Beacon {
    body: BeaconBody,
    sig: Signature,
}

impl core::ops::Deref for Beacon {
    type Target = BeaconBody;
    fn deref(&self) -> &BeaconBody {
        &self.body
    }
}

impl BeaconBody {
    fn check(&self) -> Result<(), BeaconError> {
        let ok = self.endpoints.len() <= MAX_BEACON_ENDPOINTS
            && self
                .endpoints
                .iter()
                .all(|e| !e.is_empty() && e.len() <= MAX_ENDPOINT_LEN);
        if ok {
            Ok(())
        } else {
            Err(BeaconError::Malformed)
        }
    }

    fn write(&self, v: &mut Vec<u8>) {
        v.push(VERSION);
        v.extend_from_slice(&self.key);
        v.extend_from_slice(&self.issued.to_be_bytes());
        v.extend_from_slice(&self.summary.encode());
        #[allow(clippy::cast_possible_truncation)] // checked: at most MAX_BEACON_ENDPOINTS
        v.push(self.endpoints.len() as u8);
        for e in &self.endpoints {
            #[allow(clippy::cast_possible_truncation)] // checked: at most MAX_ENDPOINT_LEN
            v.push(e.len() as u8);
            v.extend_from_slice(e);
        }
    }

    fn signed_bytes(&self) -> Vec<u8> {
        let mut v = Vec::from(LABEL);
        self.write(&mut v);
        v
    }

    /// Sign with the gateway's key (`sign` signs with the key named in `self.key`).
    /// Endpoints past [`MAX_BEACON_ENDPOINTS`] are dropped.
    ///
    /// # Errors
    /// [`BeaconError::Malformed`] over a limit; [`BeaconError::BadSignature`] if `sign`
    /// used another key.
    pub fn sign(mut self, sign: impl FnOnce(&[u8]) -> Signature) -> Result<Beacon, BeaconError> {
        self.endpoints.truncate(MAX_BEACON_ENDPOINTS);
        self.check()?;
        let sig = sign(&self.signed_bytes());
        let b = Beacon { body: self, sig };
        b.verify()?;
        Ok(b)
    }
}

impl Beacon {
    fn verify(&self) -> Result<(), BeaconError> {
        let ok = VerifyingKey::from_bytes(&self.body.key).is_ok_and(|k| {
            k.verify(&self.body.signed_bytes(), &DalekSig::from_bytes(&self.sig))
                .is_ok()
        });
        if ok {
            Ok(())
        } else {
            Err(BeaconError::BadSignature)
        }
    }

    /// The fields.
    #[must_use]
    pub fn body(&self) -> &BeaconBody {
        &self.body
    }

    /// Encoded.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut v = Vec::with_capacity(160);
        self.body.write(&mut v);
        v.extend_from_slice(&self.sig);
        v
    }

    /// Decode and check the signature.
    ///
    /// # Errors
    /// [`BeaconError`].
    pub fn decode(b: &[u8]) -> Result<Self, BeaconError> {
        if b.len() > MAX_BEACON_LEN {
            return Err(BeaconError::Malformed);
        }
        let (key, issued) = peek(b).ok_or(BeaconError::Malformed)?;
        if b[0] != VERSION {
            return Err(BeaconError::Version);
        }
        let mut r = &b[37..];
        let mut take = |n: usize| -> Result<&[u8], BeaconError> {
            if r.len() < n {
                return Err(BeaconError::Malformed);
            }
            let (a, rest) = r.split_at(n);
            r = rest;
            Ok(a)
        };
        let summary = Summary::decode(take(Summary::LEN)?).ok_or(BeaconError::Malformed)?;
        let n = usize::from(take(1)?[0]);
        if n > MAX_BEACON_ENDPOINTS {
            return Err(BeaconError::Malformed);
        }
        let mut endpoints = Vec::with_capacity(n);
        for _ in 0..n {
            let len = usize::from(take(1)?[0]);
            endpoints.push(take(len)?.to_vec());
        }
        let mut sig = [0u8; 64];
        sig.copy_from_slice(take(64)?);
        if !r.is_empty() {
            return Err(BeaconError::Malformed);
        }
        let body = BeaconBody {
            key,
            issued,
            summary,
            endpoints,
        };
        body.check()?;
        let b = Self { body, sig };
        b.verify()?;
        Ok(b)
    }

    /// The gateway is not connected to us and knows a different set of gateways: a
    /// sign of a split worth dialing it for.
    #[must_use]
    pub fn shows_split(&self, ours: &Summary, connected: bool) -> bool {
        !connected && self.summary.fingerprint != ours.fingerprint
    }
}

/// Key and date of an encoded beacon, without checking anything else: what a carrying
/// node needs to keep the newest beacon of each gateway.
#[must_use]
pub fn peek(b: &[u8]) -> Option<(PublicKey, Minutes)> {
    if b.first() != Some(&VERSION) || b.len() < 37 || b.len() > MAX_BEACON_LEN {
        return None;
    }
    let key: PublicKey = b[1..33].try_into().ok()?;
    let issued = Minutes::from_be_bytes(b[33..37].try_into().ok()?);
    Some((key, issued))
}

/// One beacon a node carries.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Carried {
    /// The gateway's key.
    pub key: PublicKey,
    /// When the gateway made it.
    pub issued: Minutes,
    /// The beacon, encoded.
    pub bytes: Vec<u8>,
}

/// The newest beacon of each of up to `cap` gateways, as carried by any node.
#[derive(Debug, Clone, Default)]
pub struct BeaconCache {
    cap: usize,
    items: Vec<Carried>,
}

impl BeaconCache {
    /// Carry at most `cap` beacons.
    #[must_use]
    pub fn new(cap: usize) -> Self {
        Self {
            cap,
            items: Vec::new(),
        }
    }

    /// Take a beacon heard on a link. Kept if it parses, is not older than
    /// [`MAX_BEACON_AGE`] nor from the future, and is newer than the one held for that
    /// gateway; the oldest goes when the cache is full. True if it was kept.
    pub fn offer(&mut self, bytes: &[u8], now: Minutes) -> bool {
        let Some((key, issued)) = peek(bytes) else {
            return false;
        };
        if issued > now.saturating_add(5) || now.saturating_sub(issued) > MAX_BEACON_AGE {
            return false;
        }
        if let Some(c) = self.items.iter_mut().find(|c| c.key == key) {
            if issued <= c.issued {
                return false;
            }
            c.issued = issued;
            c.bytes = bytes.to_vec();
            return true;
        }
        if self.cap == 0 {
            return false;
        }
        if self.items.len() >= self.cap {
            let (i, oldest) = self
                .items
                .iter()
                .enumerate()
                .min_by_key(|(_, c)| c.issued)
                .map(|(i, c)| (i, c.issued))
                .unwrap_or_default();
            if oldest >= issued {
                return false;
            }
            self.items.swap_remove(i);
        }
        self.items.push(Carried {
            key,
            issued,
            bytes: bytes.to_vec(),
        });
        true
    }

    /// Drop beacons older than [`MAX_BEACON_AGE`].
    pub fn expire(&mut self, now: Minutes) {
        self.items
            .retain(|c| now.saturating_sub(c.issued) <= MAX_BEACON_AGE);
    }

    /// Up to `n` beacons to hand to the gateway whose key starts with `node` (its
    /// 16-byte node id), newest first, leaving out its own.
    #[must_use]
    pub fn for_gateway(&self, node: &[u8; 16], n: usize) -> Vec<&Carried> {
        let mut v: Vec<&Carried> = self
            .items
            .iter()
            .filter(|c| c.key[..16] != node[..])
            .collect();
        v.sort_by_key(|c| core::cmp::Reverse(c.issued));
        v.truncate(n);
        v
    }

    /// How many are carried.
    #[must_use]
    pub fn len(&self) -> usize {
        self.items.len()
    }

    /// Nothing carried.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.items.is_empty()
    }

    /// Everything carried.
    pub fn iter(&self) -> impl Iterator<Item = &Carried> {
        self.items.iter()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer as _, SigningKey};

    fn gw(seed: u8) -> SigningKey {
        SigningKey::from_bytes(&[seed; 32])
    }

    fn beacon(k: &SigningKey, issued: Minutes, gateways: &[PublicKey]) -> Beacon {
        BeaconBody {
            key: k.verifying_key().to_bytes(),
            issued,
            summary: Summary::of(gateways.iter().copied()),
            endpoints: alloc::vec![
                b"[2001:db8::7]:7400".to_vec(),
                b"192.0.2.7:7400".to_vec(),
                b"198.51.100.1:7400".to_vec(),
            ],
        }
        .sign(|m| k.sign(m).to_bytes())
        .unwrap()
    }

    #[test]
    fn round_trip_and_size() {
        let k = gw(1);
        let b = beacon(&k, 1000, &[[1; 32], [2; 32]]);
        assert_eq!(
            b.endpoints.len(),
            MAX_BEACON_ENDPOINTS,
            "extra endpoints dropped"
        );
        let e = b.encode();
        // Small enough for a slow radio channel: about a second at 1200 bit/s.
        assert!(e.len() <= 170, "{} bytes", e.len());
        assert_eq!(Beacon::decode(&e).unwrap(), b);
        assert_eq!(peek(&e), Some((k.verifying_key().to_bytes(), 1000)));
    }

    #[test]
    fn altered_or_wrongly_signed_beacons_are_refused() {
        let k = gw(1);
        let mut e = beacon(&k, 1000, &[]).encode();
        e[40] ^= 1;
        assert_eq!(Beacon::decode(&e), Err(BeaconError::BadSignature));
        let other = gw(2);
        let body = BeaconBody {
            key: k.verifying_key().to_bytes(),
            issued: 1,
            summary: Summary::of([]),
            endpoints: Vec::new(),
        };
        assert_eq!(
            body.sign(|m| other.sign(m).to_bytes()),
            Err(BeaconError::BadSignature)
        );
        assert_eq!(Beacon::decode(&[2; 120]), Err(BeaconError::Malformed));
        assert!(peek(&[1; 10]).is_none());
    }

    #[test]
    fn a_split_is_a_different_view_from_a_gateway_we_are_not_connected_to() {
        let ours = Summary::of([[1; 32], [2; 32]]);
        let same = beacon(&gw(1), 5, &[[2; 32], [1; 32]]);
        let other = beacon(&gw(1), 5, &[[3; 32]]);
        assert!(!same.shows_split(&ours, false));
        assert!(other.shows_split(&ours, false));
        assert!(!other.shows_split(&ours, true));
    }

    #[test]
    fn the_cache_keeps_the_newest_of_each_gateway_and_the_newest_overall() {
        let (a, b, c) = (gw(1), gw(2), gw(3));
        let mut cache = BeaconCache::new(2);
        let now = 2000;
        assert!(cache.offer(&beacon(&a, 1990, &[]).encode(), now));
        assert!(!cache.offer(&beacon(&a, 1980, &[]).encode(), now), "older");
        assert!(
            cache.offer(&beacon(&a, 1995, &[]).encode(), now),
            "newer replaces"
        );
        assert_eq!(cache.len(), 1);
        assert!(cache.offer(&beacon(&b, 1970, &[]).encode(), now));
        assert!(
            cache.offer(&beacon(&c, 1999, &[]).encode(), now),
            "evicts b"
        );
        assert!(
            !cache.offer(&beacon(&b, 1960, &[]).encode(), now),
            "older than all"
        );
        let mut node = [0u8; 16];
        node.copy_from_slice(&a.verifying_key().to_bytes()[..16]);
        let give = cache.for_gateway(&node, 5);
        assert_eq!(give.len(), 1, "a's own beacon is not handed back to a");
        assert_eq!(give[0].key, c.verifying_key().to_bytes());
        assert!(
            !cache.offer(&beacon(&b, 1000, &[]).encode(), now),
            "too old"
        );
        assert!(
            !cache.offer(&beacon(&b, 2100, &[]).encode(), now),
            "from the future"
        );
        cache.expire(1995 + MAX_BEACON_AGE);
        assert_eq!(cache.len(), 2);
        cache.expire(1999 + MAX_BEACON_AGE + 1);
        assert!(cache.is_empty());
    }
}
