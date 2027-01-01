//! Backbone beacons: a gateway's view of the backbone, carried over radio.
//!
//! A cut in the internet (a failed upstream, a national filter, a region on satellite
//! only) can split the backbone into parts that each look whole from inside. The radio
//! mesh does not depend on the internet, so it can carry the news across the cut. Every
//! serving gateway signs a small beacon: its key, when it was made, the
//! [`Summary`] of its catalog (which gateways it knows), and, unless it runs quiet, one
//! or two of its endpoints. Nodes that hear one keep it in a [`BeaconCache`] and hand it
//! on to the nodes and gateways they meet. A gateway that receives a beacon from a
//! gateway it is not connected to, whose summary differs from its own, has found a
//! split, and now holds what it needs to heal it: a key to dial and where to try first.
//!
//! The cache keeps the newest beacon of each *view* (each distinct summary), not of
//! each gateway: to heal a split a gateway needs one gateway from each other part, not
//! all of them. While the backbone is one, every gateway has the same view, so a node
//! carries one beacon and the radio carries little; a split shows up as a second view.
//!
//! Carrying nodes need not check signatures: [`peek`] reads the key, date and view of
//! an encoded beacon without verifying it, so the cache fits a microcontroller.
//! Gateways decode with [`Beacon::decode`], which verifies.
//!
//! Beacons are signed, not encrypted, so they may travel on amateur links.

use alloc::vec::Vec;

use ed25519_dalek::{Signature as DalekSig, Verifier as _, VerifyingKey};

use crate::diversity::Summary;
use crate::record::MAX_ENDPOINT_LEN;
use crate::{split_sig, Minutes, PublicKey, Signature};

/// Most endpoints a beacon carries.
pub const MAX_BEACON_ENDPOINTS: usize = 2;
/// Longest encoded beacon (bytes). Those of this version are at most 284: the rest is
/// room for fields that a later version adds before the signature, which are kept and
/// passed on.
pub const MAX_BEACON_LEN: usize = 320;
/// A beacon older than this is dropped by carriers and ignored by gateways (minutes).
pub const MAX_BEACON_AGE: Minutes = 6 * 60;
/// A view whose newest beacon carried was signed longer ago than this is stale (minutes).
/// Gateways sign every ten minutes, so either no gateway holds it any more or this
/// node has not been fed a newer copy. A stale view is not listed in hellos, not
/// counted as a split in sight, and handed on only to serving gateways, which still
/// take beacons up to [`MAX_BEACON_AGE`] old. Staleness is measured against the clock,
/// not against the newest beacon carried: once the backbone is one again, nodes are not
/// fed newer copies of the view they already list, so a relative rule kept dead views
/// circulating until they expired.
pub const STALE_VIEW: Minutes = 60;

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
    /// The fields as signed, with any of a later version.
    signed: Vec<u8>,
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

    /// Sign with the gateway's key (`sign` signs with the key named in `self.key`).
    /// Endpoints past [`MAX_BEACON_ENDPOINTS`] are dropped.
    ///
    /// # Errors
    /// [`BeaconError::Malformed`] over a limit; [`BeaconError::BadSignature`] if `sign`
    /// used another key.
    pub fn sign(mut self, sign: impl FnOnce(&[u8]) -> Signature) -> Result<Beacon, BeaconError> {
        self.endpoints.truncate(MAX_BEACON_ENDPOINTS);
        self.check()?;
        let mut signed = Vec::with_capacity(160);
        self.write(&mut signed);
        let sig = sign(&[LABEL, &signed].concat());
        let b = Beacon {
            body: self,
            signed,
            sig,
        };
        b.verify()?;
        Ok(b)
    }
}

impl Beacon {
    fn verify(&self) -> Result<(), BeaconError> {
        let ok = VerifyingKey::from_bytes(&self.body.key).is_ok_and(|k| {
            k.verify(
                &[LABEL, &self.signed].concat(),
                &DalekSig::from_bytes(&self.sig),
            )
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
        [&self.signed[..], &self.sig].concat()
    }

    /// Decode and check the signature.
    ///
    /// # Errors
    /// [`BeaconError`].
    pub fn decode(b: &[u8]) -> Result<Self, BeaconError> {
        if b.len() > MAX_BEACON_LEN {
            return Err(BeaconError::Malformed);
        }
        if b.first().is_some_and(|v| *v != VERSION) {
            return Err(BeaconError::Version);
        }
        let Peeked { key, issued, .. } = peek(b).ok_or(BeaconError::Malformed)?;
        let (signed, sig) = split_sig(b).ok_or(BeaconError::Malformed)?;
        let mut r = signed.get(37..).ok_or(BeaconError::Malformed)?;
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
        let body = BeaconBody {
            key,
            issued,
            summary,
            endpoints,
        };
        body.check()?;
        let b = Self {
            body,
            signed: signed.to_vec(),
            sig,
        };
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

/// The first four bytes of a view: enough to tell a neighbour's few views apart.
pub type ViewTag = [u8; 4];

/// The tag of a view.
#[must_use]
pub fn tag(view: &[u8; 16]) -> ViewTag {
    [view[0], view[1], view[2], view[3]]
}

/// What a carrying node reads from an encoded beacon, without checking the signature.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Peeked {
    /// The gateway's key.
    pub key: PublicKey,
    /// When it was made.
    pub issued: Minutes,
    /// Its view: the fingerprint of its catalog summary.
    pub view: [u8; 16],
}

/// Key, date and view of an encoded beacon, without checking anything else: what a
/// carrying node needs to keep the newest beacon of each view.
#[must_use]
pub fn peek(b: &[u8]) -> Option<Peeked> {
    if b.first() != Some(&VERSION) || b.len() < 37 + Summary::LEN || b.len() > MAX_BEACON_LEN {
        return None;
    }
    Some(Peeked {
        key: b[1..33].try_into().ok()?,
        issued: Minutes::from_be_bytes(b[33..37].try_into().ok()?),
        view: b[37..53].try_into().ok()?,
    })
}

/// One beacon a node carries.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Carried {
    /// The gateway's key.
    pub key: PublicKey,
    /// When the gateway made it.
    pub issued: Minutes,
    /// Its view (see [`Peeked::view`]).
    pub view: [u8; 16],
    /// The beacon, encoded.
    pub bytes: Vec<u8>,
}

/// The newest beacon of each of up to `cap` views, as carried by any node.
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
    /// [`MAX_BEACON_AGE`] nor from the future, and is newer than the one held for its
    /// view; the oldest view goes when the cache is full. True if it was kept.
    pub fn offer(&mut self, bytes: &[u8], now: Minutes) -> bool {
        let Some(p) = peek(bytes) else {
            return false;
        };
        if p.issued > now.saturating_add(5) || now.saturating_sub(p.issued) > MAX_BEACON_AGE {
            return false;
        }
        let new = Carried {
            key: p.key,
            issued: p.issued,
            view: p.view,
            bytes: bytes.to_vec(),
        };
        if let Some(c) = self.items.iter_mut().find(|c| c.view == p.view) {
            if p.issued <= c.issued {
                return false;
            }
            *c = new;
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
            if oldest >= p.issued {
                return false;
            }
            self.items.swap_remove(i);
        }
        self.items.push(new);
        true
    }

    /// Drop beacons older than [`MAX_BEACON_AGE`].
    pub fn expire(&mut self, now: Minutes) {
        self.items
            .retain(|c| now.saturating_sub(c.issued) <= MAX_BEACON_AGE);
    }

    fn fresh(&self, now: Minutes) -> impl Iterator<Item = &Carried> {
        self.items
            .iter()
            .filter(move |c| now.saturating_sub(c.issued) <= STALE_VIEW)
    }

    /// Views carried that are not stale (see [`STALE_VIEW`]). More than one means a
    /// split is in sight.
    #[must_use]
    pub fn views(&self, now: Minutes) -> usize {
        self.fresh(now).count()
    }

    /// Short tags of the views carried that are not stale, newest first, at most `n`:
    /// what a node tells its neighbours it already has, so that they hand it only
    /// views it lacks.
    #[must_use]
    pub fn view_tags(&self, n: usize, now: Minutes) -> Vec<ViewTag> {
        let mut v: Vec<&Carried> = self.fresh(now).collect();
        v.sort_by_key(|c| core::cmp::Reverse(c.issued));
        v.into_iter().take(n).map(|c| tag(&c.view)).collect()
    }

    /// Up to `n` beacons to hand to the node `node` (its 16-byte node id, the start of
    /// its key), newest first, leaving out its own: views that are not stale, or, for a
    /// serving `gateway`, any view carried (a beacon may take hours to reach one).
    #[must_use]
    pub fn for_peer(
        &self,
        node: &[u8; 16],
        n: usize,
        now: Minutes,
        gateway: bool,
    ) -> Vec<&Carried> {
        let mut v: Vec<&Carried> = self
            .items
            .iter()
            .filter(|c| gateway || now.saturating_sub(c.issued) <= STALE_VIEW)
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
        let p = peek(&e).unwrap();
        assert_eq!((p.key, p.issued), (k.verifying_key().to_bytes(), 1000));
        assert_eq!(p.view, b.summary.fingerprint);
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
        assert_eq!(Beacon::decode(&[2; 120]), Err(BeaconError::Version));
        assert_eq!(Beacon::decode(&[1; 40]), Err(BeaconError::Malformed));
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
    fn the_cache_keeps_the_newest_beacon_of_each_view() {
        let (a, b, c) = (gw(1), gw(2), gw(3));
        let one = [[1; 32], [2; 32]];
        let other = [[3; 32]];
        let mut cache = BeaconCache::new(2);
        let now = 2000;
        assert!(cache.offer(&beacon(&a, 1990, &one).encode(), now));
        assert!(
            !cache.offer(&beacon(&b, 1980, &one).encode(), now),
            "older, same view"
        );
        assert!(
            cache.offer(&beacon(&b, 1995, &one).encode(), now),
            "newer, same view"
        );
        assert_eq!(cache.len(), 1, "one view, one beacon");
        assert!(
            cache.offer(&beacon(&c, 1970, &other).encode(), now),
            "a second view"
        );
        assert_eq!(cache.len(), 2);
        assert!(
            !cache.offer(&beacon(&a, 1960, &[[9; 32]]).encode(), now),
            "a third view older than both"
        );
        assert!(
            cache.offer(&beacon(&a, 1999, &[[9; 32]]).encode(), now),
            "evicts the oldest"
        );
        let mut node = [0u8; 16];
        node.copy_from_slice(&a.verifying_key().to_bytes()[..16]);
        let give = cache.for_peer(&node, 5, now, false);
        assert_eq!(give.len(), 1, "a's own beacon is not handed back to a");
        assert_eq!(give[0].key, b.verifying_key().to_bytes());
        assert!(
            !cache.offer(&beacon(&c, 1000, &[[8; 32]]).encode(), now),
            "too old"
        );
        assert!(
            !cache.offer(&beacon(&c, 2100, &[[8; 32]]).encode(), now),
            "from the future"
        );
        assert_eq!(cache.views(now), 2);
        assert_eq!(
            cache.view_tags(4, now),
            [
                tag(&Summary::of([[9; 32]]).fingerprint),
                tag(&Summary::of(one).fingerprint)
            ]
        );
        let later = 1999 + STALE_VIEW + 1;
        assert!(cache.offer(&beacon(&c, later, &other).encode(), later));
        assert_eq!(cache.views(later), 1, "the other view is stale now");
        assert_eq!(cache.for_peer(&[0; 16], 5, later, false).len(), 1);
        assert_eq!(
            cache.for_peer(&[0; 16], 5, later, true).len(),
            2,
            "a serving gateway still gets it"
        );
        assert_eq!(
            cache.views(later + STALE_VIEW + 1),
            0,
            "unfed, every view goes stale"
        );
        cache.expire(1995 + MAX_BEACON_AGE);
        assert_eq!(cache.len(), 2);
        cache.expire(later + MAX_BEACON_AGE + 1);
        assert!(cache.is_empty());
    }
}
