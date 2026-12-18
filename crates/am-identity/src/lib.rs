//! # am-identity
//!
//! Person identities, separate from node identities (see
//! `docs/design/person-identity.md`).
//!
//! - A person is a **root key** (Ed25519). Its [`IdentityId`] is the first 16 bytes of
//!   `BLAKE3("aegis-person-id" ‖ root public key)`. The [`Handle`] (`janesmith-123456`)
//!   is for people to read; it is never a security check.
//! - The root certifies **device keys** ([`DeviceKey`], [`DeviceCert`]) for phones,
//!   archive sessions and shared-terminal sessions, and signs the [`IdentityDoc`], which
//!   lists the current devices and the archive key. A newer document revokes every
//!   certificate issued before it that it does not list.
//! - [`ContactBook`] keeps the newest document per identity id and marks an identity
//!   **disputed** when its root signs two different documents with the same version.
//! - Board author keys are certified per incident with an [`AuthorCert`].
//! - [`PersonKey`] is the narrow signing interface other crates (the board, mail) use.
//! - [`RecoveryCard`] holds the root seed as a 52-character code.
//! - With the `std` feature, [`archive`] reads and writes the password-protected archive,
//!   and [`pass`] issues and opens printed boarding passes (a paper device key sealed
//!   under a password).
//!
//! Role credentials and their chains are checked in `am-trust`, which uses this crate for
//! device certificates (trust model rule 5).
#![cfg_attr(not(feature = "std"), no_std)]
#![forbid(unsafe_code)]

extern crate alloc;

mod author;
mod card;
mod codec;
mod contacts;
mod doc;
mod handle;
mod id;
mod keys;
mod succession;

#[cfg(feature = "std")]
pub mod archive;
#[cfg(feature = "std")]
pub mod pass;

pub use am_types::{DeviceRef, IdentityId, RecipientTag};
pub use author::AuthorCert;
pub use card::{card_secret, RecoveryCard};
pub use contacts::{Accepted, Contact, ContactBook, ContactState};
pub use doc::{DeviceCert, DeviceFlags, Equivocation, IdentityDoc, MAX_DEVICES};
pub use handle::{Handle, PERSON_DOMAIN};
pub use id::{fingerprint, identity_id, recipient_tag, recipient_tags, supersede_key, utc_day};
pub use keys::{ArchiveKey, DeviceKey, DeviceSigner, PersonKey, RootKey};
pub use succession::{Attestation, Succession};

/// Ed25519 public key.
pub type PublicKey = [u8; 32];
/// Ed25519 signature.
pub type Signature = [u8; 64];
/// Unix time in minutes, as identity documents and certificates carry it.
pub type Minutes = u32;

/// Longest a device certificate of a credential holder may last: 72 hours (trust model
/// rule 5).
pub const CREDENTIAL_HOLDER_MAX_CERT: Minutes = 72 * 60;
/// Default lifetime of a phone's device certificate: 90 days.
pub const PHONE_CERT_LIFETIME: Minutes = 90 * 24 * 60;
/// Default lifetime of a boarding pass's device certificate: 90 days, like a phone.
pub const PASS_CERT_LIFETIME: Minutes = 90 * 24 * 60;
/// Default lifetime of a shared-terminal session certificate: 8 hours.
pub const TERMINAL_CERT_LIFETIME: Minutes = 8 * 60;

/// What went wrong.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    /// Bytes do not decode as the expected structure.
    Malformed,
    /// A signature does not verify.
    BadSignature,
    /// The handle or address is not of the form `name-NNNNNN[@user.aegis.mesh]`.
    BadHandle,
    /// More than [`MAX_DEVICES`] devices.
    TooManyDevices,
    /// A certificate or key belongs to another identity.
    WrongIdentity,
    /// Not valid yet at the time given.
    NotYetValid,
    /// Expired at the time given.
    Expired,
    /// Revoked by a newer identity document.
    Revoked,
    /// The device is not certified by this identity.
    UnknownDevice,
    /// The identity is disputed (its root signed two conflicting documents).
    Disputed,
    /// The identity has been frozen by a succession or moved to a successor.
    Frozen,
    /// The recovery code is mistyped (bad character or checksum).
    BadRecoveryCode,
    /// The archive cannot be opened (wrong password or card, damaged, or truncated).
    ArchiveLocked,
    /// The archive needs the recovery card as a second factor.
    CardRequired,
    /// The archive's key derivation parameters are below the reader's minimum or above
    /// its maximum.
    WeakParameters,
    /// The archive was written by a newer format version.
    UnsupportedVersion,
}

impl core::fmt::Display for Error {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let s = match self {
            Self::Malformed => "malformed",
            Self::BadSignature => "bad signature",
            Self::BadHandle => "not a person handle",
            Self::TooManyDevices => "too many devices",
            Self::WrongIdentity => "belongs to another identity",
            Self::NotYetValid => "not valid yet",
            Self::Expired => "expired",
            Self::Revoked => "revoked",
            Self::UnknownDevice => "device not certified",
            Self::Disputed => "identity disputed",
            Self::Frozen => "identity frozen",
            Self::BadRecoveryCode => "recovery code mistyped",
            Self::ArchiveLocked => "wrong password or card, or archive damaged",
            Self::CardRequired => "archive needs the recovery card",
            Self::WeakParameters => "archive key derivation parameters out of range",
            Self::UnsupportedVersion => "archive format too new",
        };
        f.write_str(s)
    }
}

#[cfg(feature = "std")]
impl std::error::Error for Error {}

pub(crate) fn verify(public: &PublicKey, msg: &[u8], sig: &Signature) -> bool {
    let Ok(key) = ed25519_dalek::VerifyingKey::from_bytes(public) else {
        return false;
    };
    key.verify_strict(msg, &ed25519_dalek::Signature::from_bytes(sig))
        .is_ok()
}

pub(crate) fn check_sig(public: &PublicKey, msg: &[u8], sig: &Signature) -> Result<(), Error> {
    if verify(public, msg, sig) {
        Ok(())
    } else {
        Err(Error::BadSignature)
    }
}
