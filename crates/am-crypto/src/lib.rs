//! # am-crypto
//!
//! CryptoSuite abstraction. The default suite uses only standard published primitives: Ed25519, X25519, ChaCha20-Poly1305, BLAKE3.
//!
//! [`NodeKey`] is a node's Ed25519 identity. The node id is the first 16 bytes of the
//! public key, so a bundle or tombstone that carries the full public key proves which
//! node signed it without a key directory.
//!
//! Two nodes that know each other's public keys also share a [`NodeKey::pair_key`]:
//! an X25519 agreement between their node keys (each Ed25519 key taken in its
//! Montgomery form, as libsodium's `crypto_sign_ed25519_*_to_curve25519` does), run
//! through BLAKE3's key derivation. It keys short [`mac`] tags that authenticate the
//! frames of a contact without a 64-byte signature on each. Using one key pair for
//! Ed25519 signatures and X25519 agreement is analysed in Thormarker, "On using the
//! same key pair for Ed25519 and an X25519 based KEM" (IACR ePrint 2021/509). The tags
//! authenticate; they hide nothing, so they may be used where encryption may not
//! (amateur bands).
#![cfg_attr(not(feature = "std"), no_std)]
#![forbid(unsafe_code)]

// Placeholder: keep declared dependencies linked until real code uses them.
use am_types as _;
#[cfg(feature = "suite-default")]
use chacha20poly1305 as _;
#[cfg(feature = "defmt")]
use defmt as _;
#[cfg(feature = "log")]
use log as _;
#[cfg(feature = "serde")]
use serde as _;

/// A pluggable set of signature, key-agreement and AEAD primitives.
pub trait CryptoSuite {}

/// The default suite (Ed25519 / X25519 / ChaCha20-Poly1305).
#[cfg(feature = "suite-default")]
#[derive(Debug, Default, Clone, Copy)]
pub struct DefaultSuite;

#[cfg(feature = "suite-default")]
impl CryptoSuite for DefaultSuite {}

/// Public key length in bytes.
pub const PUBLIC_LEN: usize = 32;
/// Signature length in bytes.
pub const SIGNATURE_LEN: usize = 64;
/// Length of a [`mac`] tag in bytes.
pub const MAC_LEN: usize = 8;

const PAIR_CONTEXT: &str = "aegismanet pair key v1";

/// The node id a public key stands for: its first 16 bytes.
#[must_use]
pub fn node_id_of(public: &[u8; PUBLIC_LEN]) -> [u8; 16] {
    let mut id = [0u8; 16];
    id.copy_from_slice(&public[..16]);
    id
}

/// A node's Ed25519 signing key.
#[cfg(feature = "suite-default")]
#[derive(Clone)]
pub struct NodeKey(ed25519_dalek::SigningKey);

#[cfg(feature = "suite-default")]
impl core::fmt::Debug for NodeKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("NodeKey")
            .field("node_id", &self.node_id())
            .finish_non_exhaustive()
    }
}

#[cfg(feature = "suite-default")]
impl NodeKey {
    /// The key for a 32-byte secret seed (from a CSPRNG, or a key file).
    #[must_use]
    pub fn from_seed(seed: &[u8; 32]) -> Self {
        Self(ed25519_dalek::SigningKey::from_bytes(seed))
    }

    /// The secret seed, for storing the key.
    #[must_use]
    pub fn seed(&self) -> [u8; 32] {
        self.0.to_bytes()
    }

    /// The public key.
    #[must_use]
    pub fn public(&self) -> [u8; PUBLIC_LEN] {
        self.0.verifying_key().to_bytes()
    }

    /// The node id: the first 16 bytes of the public key.
    #[must_use]
    pub fn node_id(&self) -> [u8; 16] {
        node_id_of(&self.public())
    }

    /// Sign `msg`.
    #[must_use]
    pub fn sign(&self, msg: &[u8]) -> [u8; SIGNATURE_LEN] {
        use ed25519_dalek::Signer;
        self.0.sign(msg).to_bytes()
    }

    /// The key this node shares with the node whose public key is `theirs`: both get
    /// the same key, and no one else can. `None` if `theirs` is not a usable key.
    #[must_use]
    pub fn pair_key(&self, theirs: &[u8; PUBLIC_LEN]) -> Option<[u8; 32]> {
        let peer = ed25519_dalek::VerifyingKey::from_bytes(theirs).ok()?;
        if peer.is_weak() {
            return None;
        }
        let dh = x25519_dalek::x25519(self.0.to_scalar_bytes(), peer.to_montgomery().to_bytes());
        if dh == [0; 32] {
            return None;
        }
        let mine = self.public();
        let (lo, hi) = if mine <= *theirs {
            (&mine, theirs)
        } else {
            (theirs, &mine)
        };
        let mut kdf = blake3::Hasher::new_derive_key(PAIR_CONTEXT);
        kdf.update(&dh);
        kdf.update(lo);
        kdf.update(hi);
        Some(*kdf.finalize().as_bytes())
    }
}

/// Bytes in a delivery receipt's secret.
pub const RECEIPT_LEN: usize = 16;
/// Bytes of a receipt's check, which goes with the bundle.
pub const RECEIPT_CHECK_LEN: usize = 12;
#[cfg(feature = "suite-default")]
const RECEIPT_CONTEXT: &str = "aegismanet 2026-12-28 delivery receipt v1";
#[cfg(feature = "suite-default")]
const RECEIPT_CHECK_CONTEXT: &str = "aegismanet 2026-12-28 delivery receipt check v1";

/// The secret that proves that a bundle reached its destination. Only the two nodes that
/// share `pair` ([`NodeKey::pair_key`]), its originator and its destination, can make it.
/// The originator puts the secret's [`receipt_check`] in the bundle; the destination
/// shows the secret once it has the bundle; anyone who holds the bundle can compare.
#[cfg(feature = "suite-default")]
#[must_use]
pub fn receipt_secret(pair: &[u8; 32], src: &[u8; 16], seq: u32) -> [u8; RECEIPT_LEN] {
    let mut kdf = blake3::Hasher::new_derive_key(RECEIPT_CONTEXT);
    kdf.update(pair);
    kdf.update(src);
    kdf.update(&seq.to_be_bytes());
    let mut out = [0u8; RECEIPT_LEN];
    out.copy_from_slice(&kdf.finalize().as_bytes()[..RECEIPT_LEN]);
    out
}

/// The check of a receipt's secret: it tells nothing of the secret itself.
#[cfg(feature = "suite-default")]
#[must_use]
pub fn receipt_check(secret: &[u8; RECEIPT_LEN]) -> [u8; RECEIPT_CHECK_LEN] {
    let h = blake3::derive_key(RECEIPT_CHECK_CONTEXT, secret);
    let mut out = [0u8; RECEIPT_CHECK_LEN];
    out.copy_from_slice(&h[..RECEIPT_CHECK_LEN]);
    out
}

/// A short tag over `msg` under `key` (keyed BLAKE3, cut to [`MAC_LEN`] bytes).
#[cfg(feature = "suite-default")]
#[must_use]
pub fn mac(key: &[u8; 32], msg: &[u8]) -> [u8; MAC_LEN] {
    let mut tag = [0u8; MAC_LEN];
    tag.copy_from_slice(&blake3::keyed_hash(key, msg).as_bytes()[..MAC_LEN]);
    tag
}

/// Whether `tag` is the [`mac`] of `msg` under `key` (compared in constant time).
#[cfg(feature = "suite-default")]
#[must_use]
pub fn mac_ok(key: &[u8; 32], msg: &[u8], tag: &[u8; MAC_LEN]) -> bool {
    let want = mac(key, msg);
    want.iter().zip(tag).fold(0u8, |d, (a, b)| d | (a ^ b)) == 0
}

/// Check an Ed25519 signature (strict: no malleable or small-order keys).
#[cfg(feature = "suite-default")]
#[must_use]
pub fn verify(public: &[u8; PUBLIC_LEN], msg: &[u8], sig: &[u8; SIGNATURE_LEN]) -> bool {
    let Ok(key) = ed25519_dalek::VerifyingKey::from_bytes(public) else {
        return false;
    };
    key.verify_strict(msg, &ed25519_dalek::Signature::from_bytes(sig))
        .is_ok()
}

#[cfg(all(test, feature = "suite-default"))]
mod tests {
    use super::*;

    #[test]
    fn sign_and_verify() {
        let k = NodeKey::from_seed(&[7; 32]);
        let sig = k.sign(b"hello");
        assert!(verify(&k.public(), b"hello", &sig));
        assert!(!verify(&k.public(), b"hellp", &sig));
        let other = NodeKey::from_seed(&[8; 32]);
        assert!(!verify(&other.public(), b"hello", &sig));
        assert_eq!(k.node_id(), node_id_of(&k.public()));
        assert_eq!(NodeKey::from_seed(&k.seed()).public(), k.public());
    }

    #[test]
    fn a_receipt_can_be_made_by_the_two_ends_only_and_for_one_bundle() {
        let a = NodeKey::from_seed(&[1; 32]);
        let b = NodeKey::from_seed(&[2; 32]);
        let c = NodeKey::from_seed(&[3; 32]);
        let secret = |k: &NodeKey, other: &NodeKey, src: &NodeKey, seq| {
            receipt_secret(&k.pair_key(&other.public()).unwrap(), &src.node_id(), seq)
        };
        let check = receipt_check(&secret(&a, &b, &a, 7));
        assert_eq!(receipt_check(&secret(&b, &a, &a, 7)), check);
        for other in [
            secret(&b, &a, &a, 8),
            secret(&b, &a, &b, 7),
            secret(&c, &a, &a, 7),
            secret(&c, &b, &a, 7),
        ] {
            assert_ne!(receipt_check(&other), check);
        }
    }

    #[test]
    fn two_nodes_share_a_pair_key_that_a_third_does_not() {
        let a = NodeKey::from_seed(&[1; 32]);
        let b = NodeKey::from_seed(&[2; 32]);
        let c = NodeKey::from_seed(&[3; 32]);
        let ab = a.pair_key(&b.public()).unwrap();
        assert_eq!(Some(ab), b.pair_key(&a.public()));
        assert_ne!(Some(ab), c.pair_key(&a.public()));
        assert_ne!(Some(ab), c.pair_key(&b.public()));
        let t = mac(&ab, b"ack");
        assert!(mac_ok(&ab, b"ack", &t));
        assert!(!mac_ok(&ab, b"acl", &t));
        assert!(!mac_ok(&c.pair_key(&a.public()).unwrap(), b"ack", &t));
        // Not a point, or a small-order one: no key.
        assert_eq!(a.pair_key(&[0; 32]), None);
        let mut identity = [0u8; 32];
        identity[0] = 1;
        assert_eq!(a.pair_key(&identity), None);
    }
}
