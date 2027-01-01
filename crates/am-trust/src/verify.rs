//! Chain and statement verification: the five rules of the trust model's "Credentials"
//! section.

use alloc::vec::Vec;

use am_identity::{DeviceCert, IdentityDoc, Succession, CREDENTIAL_HOLDER_MAX_CERT};
use am_types::{CredentialRef, DeviceRef, Role, RoleSet};

use crate::credential::Credential;
use crate::revocation::Revocations;
use crate::{check_sig, Minutes, PublicKey, Signature, TrustError};
use am_geo::Cell;

/// Longest chain accepted, root's credential included.
pub const MAX_CHAIN: usize = 6;

/// A configured root: an organisation's key and the roles it may issue at all.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Root {
    /// The root's public key.
    pub key: PublicKey,
    /// Roles it may issue (`credential.issue` is implied for its intermediates).
    pub roles: RoleSet,
}

/// The deployment's roots.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TrustConfig {
    /// Roots, scoped by role.
    pub roots: Vec<Root>,
}

/// What is being asked: may the chain's subject act in `role`, in `cell`, for
/// `incident`, at `now`?
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Request {
    /// The role needed.
    pub role: Role,
    /// Where the statement applies, if it has a place.
    pub cell: Option<Cell>,
    /// The incident it is for, if any.
    pub incident: Option<[u8; 8]>,
    /// Verifier's time, unix minutes.
    pub now: Minutes,
}

/// A chain that passed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Verified {
    /// The leaf's subject: the person (or, for `time.anchor`, node) key.
    pub subject: PublicKey,
    /// The leaf's roles.
    pub roles: RoleSet,
    /// Organisation lineage.
    pub org: [u8; 4],
    /// The earliest expiry along the chain.
    pub not_after: Minutes,
    /// The leaf's reference.
    pub credential: CredentialRef,
    /// The device certificate used, if a device key signed.
    pub device: Option<DeviceRef>,
}

/// Who signed a statement.
#[derive(Debug, Clone, Copy)]
pub enum Signer<'a> {
    /// The credential's subject key itself.
    Subject,
    /// A device key of the subject person, with its certificate and, if the verifier has
    /// it, the person's newest identity document (which may revoke the certificate).
    Device {
        /// The certificate.
        cert: &'a DeviceCert,
        /// The person's identity document.
        doc: Option<&'a IdentityDoc>,
    },
}

/// Check a chain, leaf first, against `cfg` for `req`.
///
/// # Errors
/// The first rule the chain breaks.
pub fn verify_chain(
    cfg: &TrustConfig,
    chain: &[Credential],
    req: &Request,
    rev: &Revocations,
) -> Result<Verified, TrustError> {
    if chain.is_empty() || chain.len() > MAX_CHAIN {
        return Err(TrustError::ChainLength);
    }
    let top = chain.last().expect("non-empty");
    // Rule 1: the chain ends at a root allowed to issue these roles.
    let root = cfg
        .roots
        .iter()
        .find(|r| r.key == top.issuer)
        .ok_or(TrustError::UnknownRoot)?;
    let issuable = RoleSet(root.roles.0 | RoleSet::of(&[Role::CredentialIssue]).0);
    // Roles of a later version grant nothing here, and do not spoil the others.
    if !top.roles.known().within(issuable) {
        return Err(TrustError::RoleNotAllowed);
    }

    // Walk from the top down, carrying the effective scope.
    let mut eff_cells: &[Cell] = &[];
    let mut not_after = Minutes::MAX;
    for i in (0..chain.len()).rev() {
        let c = &chain[i];
        // Rule 4: time, revocation, suspect subject.
        if req.now < c.not_before {
            return Err(TrustError::NotYetValid);
        }
        if req.now > c.not_after {
            return Err(TrustError::Expired);
        }
        let authorities: Vec<&PublicKey> = chain[i..].iter().map(|x| &x.issuer).collect();
        if rev.is_revoked(&c.serial, &c.subject, &authorities) {
            return Err(TrustError::Revoked);
        }
        if rev.is_suspect(&c.subject) {
            return Err(TrustError::Suspect);
        }
        not_after = not_after.min(c.not_after);

        if let Some(parent) = chain.get(i + 1) {
            // Rule 2: attenuation only.
            if c.issuer != parent.subject {
                return Err(TrustError::BrokenChain);
            }
            if !parent.roles.has(Role::CredentialIssue) {
                return Err(TrustError::NotAnIssuer);
            }
            if parent.depth == 0 || c.depth >= parent.depth {
                return Err(TrustError::DepthExceeded);
            }
            if !c.roles.known().within(parent.roles) {
                return Err(TrustError::RoleNotAllowed);
            }
            if c.not_before < parent.not_before || c.not_after > parent.not_after {
                return Err(TrustError::ValidityWidened);
            }
            if parent.incident.is_some() && c.incident != parent.incident {
                return Err(TrustError::WrongIncident);
            }
            // Rule 3: organisation inherited.
            if c.org != parent.org {
                return Err(TrustError::OrgMismatch);
            }
        }
        if !c.cells.is_empty() {
            if !eff_cells.is_empty()
                && !c
                    .cells
                    .iter()
                    .all(|x| eff_cells.iter().any(|p| p.contains(x)))
            {
                return Err(TrustError::OutOfArea);
            }
            eff_cells = &c.cells;
        }
    }

    let leaf = &chain[0];
    if !leaf.roles.has(req.role) {
        return Err(TrustError::MissingRole);
    }
    if let Some(cell) = &req.cell {
        if !eff_cells.is_empty() && !eff_cells.iter().any(|p| p.contains(cell)) {
            return Err(TrustError::OutOfArea);
        }
    }
    if let (Some(want), Some(have)) = (req.incident, leaf.incident) {
        if want != have {
            return Err(TrustError::WrongIncident);
        }
    }
    Ok(Verified {
        subject: leaf.subject,
        roles: leaf.roles.known(),
        org: leaf.org,
        not_after,
        credential: leaf.reference(),
        device: None,
    })
}

/// Check a statement: `sig` over `msg` by `signer_key`, which is the chain's subject or a
/// device key certified by the subject person (rule 5), and the chain for `req`.
///
/// # Errors
/// [`TrustError::BadSignature`], a device certificate error, or a chain error.
#[allow(clippy::too_many_arguments)]
pub fn verify_statement(
    cfg: &TrustConfig,
    chain: &[Credential],
    signer_key: &PublicKey,
    msg: &[u8],
    sig: &Signature,
    signer: Signer<'_>,
    req: &Request,
    rev: &Revocations,
) -> Result<Verified, TrustError> {
    check_sig(signer_key, msg, sig)?;
    let mut v = verify_chain(cfg, chain, req, rev)?;
    match signer {
        Signer::Subject => {
            if signer_key != &v.subject {
                return Err(TrustError::Device(am_identity::Error::UnknownDevice));
            }
        }
        Signer::Device { cert, doc } => {
            // Node-key roles have no devices.
            if req.role.names_node() {
                return Err(TrustError::Device(am_identity::Error::UnknownDevice));
            }
            if cert.root() != &v.subject {
                return Err(TrustError::Device(am_identity::Error::WrongIdentity));
            }
            if cert.device() != signer_key {
                return Err(TrustError::Device(am_identity::Error::UnknownDevice));
            }
            if cert.lifetime() > CREDENTIAL_HOLDER_MAX_CERT {
                return Err(TrustError::DeviceCertTooLong);
            }
            match doc {
                Some(d) if d.root() == cert.root() => d.check_device(cert, req.now),
                Some(_) => Err(am_identity::Error::WrongIdentity),
                None => cert.check_time(req.now),
            }
            .map_err(TrustError::Device)?;
            v.not_after = v.not_after.min(cert.not_after());
            v.device = Some(cert.reference());
        }
    }
    Ok(v)
}

/// A verified `deceased` report needs two signatures from different persons, both with
/// `reunif.report.death`. (Whether at least one is medical or medico-legal is the
/// organisation policy of the board, by `org`.)
///
/// # Errors
/// [`TrustError::MissingRole`] or [`TrustError::SamePerson`].
pub fn verify_death_cosign(a: &Verified, b: &Verified) -> Result<(), TrustError> {
    if !a.roles.has(Role::ReunifReportDeath) || !b.roles.has(Role::ReunifReportDeath) {
        return Err(TrustError::MissingRole);
    }
    if a.subject == b.subject {
        return Err(TrustError::SamePerson);
    }
    Ok(())
}

/// Check a succession: both attestations verify, each by a holder of `reunif.desk` (or
/// one of their devices), and the two are different persons. `chains[i]` and
/// `devices[i]` belong to `s.attestations()[i]`.
///
/// # Errors
/// Signature, chain, device or [`TrustError::SamePerson`] errors.
pub fn verify_succession(
    cfg: &TrustConfig,
    s: &Succession,
    chains: [&[Credential]; 2],
    devices: [Signer<'_>; 2],
    now: Minutes,
    rev: &Revocations,
) -> Result<[Verified; 2], TrustError> {
    s.check_signatures().map_err(TrustError::Device)?;
    let req = Request {
        role: Role::ReunifDesk,
        cell: None,
        incident: None,
        now,
    };
    let mut out = [None, None];
    for (i, a) in s.attestations().iter().enumerate() {
        let v = verify_chain(cfg, chains[i], &req, rev)?;
        if v.credential != a.credential {
            return Err(TrustError::BrokenChain);
        }
        let v = match devices[i] {
            Signer::Subject if a.signer == v.subject && a.device.is_none() => v,
            Signer::Device { cert, doc } if a.device == Some(cert.reference()) => {
                // The signature was checked above; re-run rule 5 on the device.
                let mut v = v;
                if cert.root() != &v.subject || cert.device() != &a.signer {
                    return Err(TrustError::Device(am_identity::Error::WrongIdentity));
                }
                if cert.lifetime() > CREDENTIAL_HOLDER_MAX_CERT {
                    return Err(TrustError::DeviceCertTooLong);
                }
                match doc {
                    Some(d) => d.check_device(cert, now),
                    None => cert.check_time(now),
                }
                .map_err(TrustError::Device)?;
                v.device = Some(cert.reference());
                v
            }
            _ => return Err(TrustError::Device(am_identity::Error::UnknownDevice)),
        };
        out[i] = Some(v);
    }
    let [Some(a), Some(b)] = out else {
        return Err(TrustError::Malformed);
    };
    if a.subject == b.subject {
        return Err(TrustError::SamePerson);
    }
    Ok([a, b])
}

#[cfg(test)]
mod tests;
