use alloc::vec;
use alloc::vec::Vec;

use am_identity::{DeviceFlags, DeviceKey, Handle, PersonKey, RootKey};
use ed25519_dalek::{Signer as _, SigningKey};

use super::*;
use crate::credential::CredentialBody;
use crate::revocation::RevocationList;

const ORG: [u8; 4] = *b"ESRC";
const INC: [u8; 8] = *b"VLC-2026";

fn org_key(n: u8) -> SigningKey {
    SigningKey::from_bytes(&[n; 32])
}

fn body(issuer: PublicKey, subject: PublicKey, roles: &[Role]) -> CredentialBody {
    CredentialBody {
        serial: [subject[0], issuer[0], 0, 0, 0, 0, 0, 1],
        issuer,
        subject,
        subject_x25519: None,
        roles: RoleSet::of(roles),
        incident: None,
        cells: vec![],
        not_before: 0,
        not_after: 100_000,
        depth: 0,
        org: ORG,
    }
}

struct World {
    cfg: TrustConfig,
    root: SigningKey,
    branch: SigningKey,
    person: RootKey,
    chain: Vec<Credential>,
}

/// Valencia at a resolution.
fn vlc(res: u8) -> Cell {
    Cell::from_lat_lng(39.4699, -0.3763, res).unwrap()
}

/// A cell next to Valencia's area cell, inside the same region cell.
fn vlc_neighbour() -> Cell {
    let area = vlc(Cell::AREA_RES);
    let region = vlc(Cell::REGION_RES);
    area.disk(1)
        .into_iter()
        .find(|c| *c != area && region.contains(c))
        .unwrap()
}

/// Madrid's area cell, outside Valencia's region.
fn madrid() -> Cell {
    Cell::from_lat_lng(40.4168, -3.7038, Cell::AREA_RES).unwrap()
}

/// National society root -> Valencia branch (may issue desk, depth 1, Valencia's region
/// cell) -> a person with `reunif.desk` in Valencia's area cell for one incident.
fn world() -> World {
    let root = org_key(1);
    let branch = org_key(2);
    let person = RootKey::from_seed(&[3; 32]);
    let cfg = TrustConfig {
        roots: vec![Root {
            key: root.verifying_key().to_bytes(),
            roles: RoleSet::of(&[
                Role::ReunifDesk,
                Role::ReunifReportCare,
                Role::ReunifReportDeath,
            ]),
        }],
    };
    let mut b = body(
        root.verifying_key().to_bytes(),
        branch.verifying_key().to_bytes(),
        &[
            Role::CredentialIssue,
            Role::ReunifDesk,
            Role::ReunifReportDeath,
        ],
    );
    b.depth = 1;
    b.cells = vec![vlc(Cell::REGION_RES)];
    let branch_cred = b.sign(|m| root.sign(m).to_bytes()).unwrap();
    let mut l = body(
        branch.verifying_key().to_bytes(),
        person.public(),
        &[Role::ReunifDesk, Role::ReunifReportDeath],
    );
    l.cells = vec![vlc(Cell::AREA_RES)];
    l.incident = Some(INC);
    l.not_before = 1_000;
    l.not_after = 5_000;
    let leaf = l.sign(|m| branch.sign(m).to_bytes()).unwrap();
    World {
        cfg,
        root,
        branch,
        person,
        chain: vec![leaf, branch_cred],
    }
}

fn req(now: Minutes) -> Request {
    Request {
        role: Role::ReunifDesk,
        cell: Some(vlc(7)),
        incident: Some(INC),
        now,
    }
}

#[test]
fn good_chain_and_round_trip() {
    let w = world();
    let v = verify_chain(&w.cfg, &w.chain, &req(2_000), &Revocations::new()).unwrap();
    assert_eq!(v.subject, w.person.public());
    assert_eq!(v.org, ORG);
    assert_eq!(v.not_after, 5_000);
    assert_eq!(v.credential, w.chain[0].reference());

    let bytes = Credential::encode_chain(&w.chain);
    assert_eq!(Credential::decode_chain(&bytes).unwrap(), w.chain);
    assert!(w.chain[0].encode().len() < 200);
    let mut bad = bytes.clone();
    bad[60] ^= 1;
    assert!(Credential::decode_chain(&bad).is_err());
}

/// A branch of a later version adds a role that we do not know.
#[test]
fn a_role_of_a_later_version_does_not_spoil_the_others() {
    let w = world();
    let later = |c: &Credential, by: &SigningKey| {
        let mut b = c.encode();
        b.truncate(b.len() - 64);
        b[73] |= 0x80; // the top role bit, after serial, issuer, subject and no X25519 key
        let sig = by.sign(&[&b"aegis-credential-v2"[..], &b].concat());
        b.extend_from_slice(&sig.to_bytes());
        b
    };
    let bytes = [later(&w.chain[0], &w.branch), later(&w.chain[1], &w.root)].concat();
    let chain = Credential::decode_chain(&bytes).unwrap();
    assert!(chain[0].roles.has_unknown());
    assert_eq!(Credential::encode_chain(&chain), bytes);
    let v = verify_chain(&w.cfg, &chain, &req(2_000), &Revocations::new()).unwrap();
    assert_eq!(v.roles, w.chain[0].roles);
    // We do not sign what we do not know.
    let mut b = body(w.root.verifying_key().to_bytes(), [3; 32], &[]);
    b.roles = RoleSet(1 << 31);
    let r = b.sign(|m| w.root.sign(m).to_bytes());
    assert_eq!(r.err(), Some(TrustError::Malformed));
}

#[test]
fn chain_rules() {
    let w = world();
    let rev = Revocations::new();
    let check = |chain: &[Credential], r: Request| verify_chain(&w.cfg, chain, &r, &rev);

    assert_eq!(check(&[], req(2_000)), Err(TrustError::ChainLength));
    assert_eq!(check(&w.chain, req(999)), Err(TrustError::NotYetValid));
    assert_eq!(check(&w.chain, req(5_001)), Err(TrustError::Expired));
    let mut r = req(2_000);
    r.role = Role::Triage;
    assert_eq!(check(&w.chain, r), Err(TrustError::MissingRole));
    r = req(2_000);
    r.cell = Some(vlc_neighbour());
    assert_eq!(check(&w.chain, r), Err(TrustError::OutOfArea));
    r = req(2_000);
    r.incident = Some(*b"OTHER-01");
    assert_eq!(check(&w.chain, r), Err(TrustError::WrongIncident));

    // Unknown root.
    let other = TrustConfig { roots: vec![] };
    assert_eq!(
        verify_chain(&other, &w.chain, &req(2_000), &rev),
        Err(TrustError::UnknownRoot)
    );

    let leaf_with = |f: &dyn Fn(&mut CredentialBody)| {
        let mut b = w.chain[0].body().clone();
        f(&mut b);
        let leaf = b.sign(|m| w.branch.sign(m).to_bytes()).unwrap();
        check(&[leaf, w.chain[1].clone()], req(2_000))
    };
    assert_eq!(
        leaf_with(&|b| b.roles = RoleSet::of(&[Role::ReunifDesk, Role::Triage])),
        Err(TrustError::RoleNotAllowed)
    );
    assert_eq!(
        leaf_with(&|b| b.cells = vec![madrid()]),
        Err(TrustError::OutOfArea)
    );
    assert_eq!(leaf_with(&|b| b.depth = 1), Err(TrustError::DepthExceeded));
    assert_eq!(
        leaf_with(&|b| b.not_after = 200_000),
        Err(TrustError::ValidityWidened)
    );
    assert_eq!(
        leaf_with(&|b| b.org = *b"XXXX"),
        Err(TrustError::OrgMismatch)
    );
    // An empty cell list inherits the branch's whole scope, so the neighbour is now inside.
    let mut wide = req(2_000);
    wide.cell = Some(vlc_neighbour());
    let mut b = w.chain[0].body().clone();
    b.cells = vec![];
    let leaf = b.sign(|m| w.branch.sign(m).to_bytes()).unwrap();
    assert!(check(&[leaf.clone(), w.chain[1].clone()], wide).is_ok());
    wide.cell = Some(madrid());
    assert_eq!(
        check(&[leaf, w.chain[1].clone()], wide),
        Err(TrustError::OutOfArea)
    );

    // Leaf signed by someone else than the branch.
    let mut b = w.chain[0].body().clone();
    let stranger = org_key(9);
    b.issuer = stranger.verifying_key().to_bytes();
    let leaf = b.sign(|m| stranger.sign(m).to_bytes()).unwrap();
    assert_eq!(
        check(&[leaf, w.chain[1].clone()], req(2_000)),
        Err(TrustError::BrokenChain)
    );

    // Branch without credential.issue, or with depth 0.
    let branch_with = |f: &dyn Fn(&mut CredentialBody)| {
        let mut b = w.chain[1].body().clone();
        f(&mut b);
        let c = b.sign(|m| w.root.sign(m).to_bytes()).unwrap();
        check(&[w.chain[0].clone(), c], req(2_000))
    };
    assert_eq!(
        branch_with(&|b| b.roles = RoleSet::of(&[Role::ReunifDesk, Role::ReunifReportDeath])),
        Err(TrustError::NotAnIssuer)
    );
    assert_eq!(
        branch_with(&|b| b.depth = 0),
        Err(TrustError::DepthExceeded)
    );
    assert_eq!(
        branch_with(&|b| b.incident = Some(*b"OTHER-01")),
        Err(TrustError::WrongIncident)
    );
    // A root may not give roles outside its scope.
    assert_eq!(
        branch_with(&|b| b.roles = RoleSet::of(&[
            Role::CredentialIssue,
            Role::ReunifDesk,
            Role::ReunifReportDeath,
            Role::ModeDeclare
        ])),
        Err(TrustError::RoleNotAllowed)
    );
}

#[test]
fn revocation_and_suspects() {
    let w = world();
    let mut rev = Revocations::new();
    let list = RevocationList::sign(
        w.branch.verifying_key().to_bytes(),
        1,
        vec![w.chain[0].serial],
        vec![],
        |m| w.branch.sign(m).to_bytes(),
    )
    .unwrap();
    let list = RevocationList::decode(&list.encode()).unwrap();
    assert!(rev.apply(list.clone()));
    assert!(!rev.apply(list));
    assert_eq!(
        verify_chain(&w.cfg, &w.chain, &req(2_000), &rev),
        Err(TrustError::Revoked)
    );

    // The root revokes everything given to the person, anywhere below it.
    let mut rev = Revocations::new();
    rev.apply(
        RevocationList::sign(
            w.root.verifying_key().to_bytes(),
            1,
            vec![],
            vec![w.person.public()],
            |m| w.root.sign(m).to_bytes(),
        )
        .unwrap(),
    );
    assert_eq!(
        verify_chain(&w.cfg, &w.chain, &req(2_000), &rev),
        Err(TrustError::Revoked)
    );

    // The root's list cannot revoke the branch's serials by number.
    let mut rev = Revocations::new();
    rev.apply(
        RevocationList::sign(
            w.root.verifying_key().to_bytes(),
            1,
            vec![w.chain[0].serial],
            vec![],
            |m| w.root.sign(m).to_bytes(),
        )
        .unwrap(),
    );
    assert!(verify_chain(&w.cfg, &w.chain, &req(2_000), &rev).is_ok());

    let mut rev = Revocations::new();
    rev.mark_suspect(w.person.public());
    assert_eq!(
        verify_chain(&w.cfg, &w.chain, &req(2_000), &rev),
        Err(TrustError::Suspect)
    );
}

#[test]
fn statements_from_devices() {
    let w = world();
    let rev = Revocations::new();
    let msg = b"aegis-board-report-v1 example";
    // The person key itself.
    let sig = w.person.sign(msg);
    let v = verify_statement(
        &w.cfg,
        &w.chain,
        &w.person.public(),
        msg,
        &sig,
        Signer::Subject,
        &req(2_000),
        &rev,
    )
    .unwrap();
    assert!(v.device.is_none());
    assert_eq!(
        verify_statement(
            &w.cfg,
            &w.chain,
            &w.person.public(),
            b"other",
            &sig,
            Signer::Subject,
            &req(2_000),
            &rev
        ),
        Err(TrustError::BadSignature)
    );

    // A phone with a 72 h certificate.
    let phone = DeviceKey::from_seed(&[7; 32]);
    let cert = w
        .person
        .certify_device(&phone, 1_500, 2_500, DeviceFlags::PHONE);
    let sig = phone.sign(msg);
    let dev = Signer::Device {
        cert: &cert,
        doc: None,
    };
    let v = verify_statement(
        &w.cfg,
        &w.chain,
        &phone.public(),
        msg,
        &sig,
        dev,
        &req(2_000),
        &rev,
    )
    .unwrap();
    assert_eq!(v.device, Some(cert.reference()));
    assert_eq!(v.subject, w.person.public());
    // Signing with the device key but claiming to be the subject fails.
    assert!(verify_statement(
        &w.cfg,
        &w.chain,
        &phone.public(),
        msg,
        &sig,
        Signer::Subject,
        &req(2_000),
        &rev
    )
    .is_err());
    // Expired certificate.
    assert_eq!(
        verify_statement(
            &w.cfg,
            &w.chain,
            &phone.public(),
            msg,
            &sig,
            dev,
            &req(2_501),
            &rev
        ),
        Err(TrustError::Device(am_identity::Error::Expired))
    );
    // A 90-day phone certificate is too long for a credential holder.
    let long = w
        .person
        .certify_device(&phone, 1_500, 1_500 + 90 * 24 * 60, DeviceFlags::PHONE);
    assert_eq!(
        verify_statement(
            &w.cfg,
            &w.chain,
            &phone.public(),
            msg,
            &sig,
            Signer::Device {
                cert: &long,
                doc: None
            },
            &req(2_000),
            &rev
        ),
        Err(TrustError::DeviceCertTooLong)
    );
    // Another person's device.
    let other =
        RootKey::from_seed(&[8; 32]).certify_device(&phone, 1_500, 1_600, DeviceFlags::PHONE);
    assert_eq!(
        verify_statement(
            &w.cfg,
            &w.chain,
            &phone.public(),
            msg,
            &sig,
            Signer::Device {
                cert: &other,
                doc: None
            },
            &req(1_550),
            &rev
        ),
        Err(TrustError::Device(am_identity::Error::WrongIdentity))
    );
    // The phone was lost: a newer identity document without it revokes it.
    let doc = IdentityDoc::sign(
        &w.person,
        Handle::parse("desk-000001").unwrap(),
        2,
        1_600,
        vec![],
        [0; 32],
        None,
    )
    .unwrap();
    assert_eq!(
        verify_statement(
            &w.cfg,
            &w.chain,
            &phone.public(),
            msg,
            &sig,
            Signer::Device {
                cert: &cert,
                doc: Some(&doc)
            },
            &req(2_000),
            &rev
        ),
        Err(TrustError::Device(am_identity::Error::Revoked))
    );
}

#[test]
fn death_needs_two_persons() {
    let w = world();
    let rev = Revocations::new();
    let mut r = req(2_000);
    r.role = Role::ReunifReportDeath;
    let a = verify_chain(&w.cfg, &w.chain, &r, &rev).unwrap();
    assert_eq!(verify_death_cosign(&a, &a), Err(TrustError::SamePerson));
    let mut b = a;
    b.subject = [9; 32];
    assert!(verify_death_cosign(&a, &b).is_ok());
    b.roles = RoleSet::of(&[Role::ReunifDesk]);
    assert_eq!(verify_death_cosign(&a, &b), Err(TrustError::MissingRole));
}

#[test]
fn succession_by_two_desks() {
    let w = world();
    let rev = Revocations::new();
    // A second desk operator from the same branch.
    let op2 = RootKey::from_seed(&[4; 32]);
    let mut l = w.chain[0].body().clone();
    l.subject = op2.public();
    l.serial = [4; 8];
    let leaf2 = l.sign(|m| w.branch.sign(m).to_bytes()).unwrap();
    let chain2 = vec![leaf2.clone(), w.chain[1].clone()];

    let lost = RootKey::from_seed(&[20; 32]).identity_id();
    let new = RootKey::from_seed(&[21; 32]);
    let mut s = Succession::new(lost, new.public(), 2_000);
    s.attest(&w.person, w.chain[0].reference());
    // Operator 2 signs from a phone.
    let phone = DeviceKey::from_seed(&[22; 32]);
    let cert = op2.certify_device(&phone, 1_500, 1_600 + 60, DeviceFlags::PHONE);
    let signer = am_identity::DeviceSigner::new(phone, cert.clone()).unwrap();
    s.attest(&signer, leaf2.reference());
    let s = Succession::decode(&s.encode()).unwrap();
    let ok = verify_succession(
        &w.cfg,
        &s,
        [&w.chain, &chain2],
        [
            Signer::Subject,
            Signer::Device {
                cert: &cert,
                doc: None,
            },
        ],
        1_600,
        &rev,
    )
    .unwrap();
    assert_eq!(ok[1].device, Some(cert.reference()));

    // Two devices of the same person are one person.
    let p1 = DeviceKey::from_seed(&[30; 32]);
    let p2 = DeviceKey::from_seed(&[31; 32]);
    let c1 = w
        .person
        .certify_device(&p1, 1_500, 1_700, DeviceFlags::PHONE);
    let c2 = w
        .person
        .certify_device(&p2, 1_500, 1_700, DeviceFlags::SHARED_TERMINAL);
    let mut s = Succession::new(lost, new.public(), 2_000);
    s.attest(
        &am_identity::DeviceSigner::new(p1, c1.clone()).unwrap(),
        w.chain[0].reference(),
    );
    s.attest(
        &am_identity::DeviceSigner::new(p2, c2.clone()).unwrap(),
        w.chain[0].reference(),
    );
    assert_eq!(
        verify_succession(
            &w.cfg,
            &s,
            [&w.chain, &w.chain],
            [
                Signer::Device {
                    cert: &c1,
                    doc: None
                },
                Signer::Device {
                    cert: &c2,
                    doc: None
                }
            ],
            1_600,
            &rev,
        ),
        Err(TrustError::SamePerson)
    );

    // A responder without reunif.desk cannot attest.
    let mut r = w.chain[0].body().clone();
    r.roles = RoleSet::of(&[Role::ReunifReportDeath]);
    let not_desk = r.sign(|m| w.branch.sign(m).to_bytes()).unwrap();
    let mut s = Succession::new(lost, new.public(), 2_000);
    s.attest(&w.person, not_desk.reference());
    s.attest(&op2, leaf2.reference());
    assert_eq!(
        verify_succession(
            &w.cfg,
            &s,
            [&[not_desk, w.chain[1].clone()], &chain2],
            [Signer::Subject, Signer::Subject],
            1_600,
            &rev
        ),
        Err(TrustError::MissingRole)
    );
}
