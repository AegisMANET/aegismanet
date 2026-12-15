//! # am-trust
//!
//! Level 2 of the trust model (`docs/design/trust-model.md`): may key K make statement S,
//! in scope X, at time T? Answered without any network, from:
//!
//! - the deployment's [`TrustConfig`]: root keys and the roles each may issue;
//! - a chain of [`Credential`]s from the statement's credential up to a root;
//! - for statements signed by a person's device key, the person's device certificate
//!   (and identity document, if known) from `am-identity`: trust model rule 5;
//! - what the verifier knows of revocations and suspect keys ([`Revocations`]).
//!
//! Role credentials name **person** root keys, so a responder keeps their roles across
//! phones and terminals; only `time.anchor` names a node key.
//!
//! Not here yet: level 1 behaviour scores and misbehaviour proofs, field-raised
//! credentials (endorsements), and threshold (FROST) signing of root credentials.
#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

mod credential;
mod revocation;
mod verify;

pub use am_geo::Cell;
pub use am_types::{CredentialRef, Role, RoleSet};
pub use credential::{Credential, CredentialBody, MAX_CELLS};
pub use revocation::{RevocationList, Revocations};
pub use verify::{
    verify_chain, verify_death_cosign, verify_statement, verify_succession, Request, Root, Signer,
    TrustConfig, Verified, MAX_CHAIN,
};

/// Ed25519 public key.
pub type PublicKey = [u8; 32];
/// Ed25519 signature.
pub type Signature = [u8; 64];
/// Unix minutes.
pub type Minutes = u32;

/// Why a statement or chain is refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrustError {
    /// Bytes do not decode.
    Malformed,
    /// A credential or statement signature does not verify.
    BadSignature,
    /// No credentials, or more than [`MAX_CHAIN`].
    ChainLength,
    /// The top credential's issuer is not a configured root.
    UnknownRoot,
    /// A credential's issuer is not the subject of the next credential up.
    BrokenChain,
    /// A credential was issued by a key without `credential.issue`.
    NotAnIssuer,
    /// A credential has roles its issuer may not give.
    RoleNotAllowed,
    /// The leaf does not hold the requested role.
    MissingRole,
    /// A credential's cells are not within its issuer's, or the request is outside them.
    OutOfArea,
    /// A credential's incident differs from its issuer's, or from the request's.
    WrongIncident,
    /// A credential's validity is not within its issuer's.
    ValidityWidened,
    /// Delegation depth exhausted.
    DepthExceeded,
    /// A credential's organisation tag differs from its issuer's.
    OrgMismatch,
    /// Not valid yet.
    NotYetValid,
    /// Expired.
    Expired,
    /// Revoked.
    Revoked,
    /// The subject key is marked suspect by a level 1 proof.
    Suspect,
    /// Signed by a device key with no valid device certificate from the subject person.
    Device(am_identity::Error),
    /// A device certificate of a credential holder is longer than 72 hours.
    DeviceCertTooLong,
    /// Two signatures that must come from different persons come from one.
    SamePerson,
}

impl core::fmt::Display for TrustError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Device(e) => write!(f, "device certificate: {e}"),
            other => write!(f, "{other:?}"),
        }
    }
}

pub(crate) fn check_sig(public: &PublicKey, msg: &[u8], sig: &Signature) -> Result<(), TrustError> {
    let ok = ed25519_dalek::VerifyingKey::from_bytes(public).is_ok_and(|k| {
        k.verify_strict(msg, &ed25519_dalek::Signature::from_bytes(sig))
            .is_ok()
    });
    if ok {
        Ok(())
    } else {
        Err(TrustError::BadSignature)
    }
}
