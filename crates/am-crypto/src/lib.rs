//! # am-crypto
//!
//! CryptoSuite abstraction. The default suite uses only standard published primitives: Ed25519, X25519, ChaCha20-Poly1305.
//!
//! [`NodeKey`] is a node's Ed25519 identity. The node id is the first 16 bytes of the
//! public key, so a bundle or tombstone that carries the full public key proves which
//! node signed it without a key directory.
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
#[cfg(feature = "suite-default")]
use x25519_dalek as _;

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
}
