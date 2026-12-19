//! Persons signed in at this node (see `docs/design/person-identity.md`, "Shared
//! terminals" and "Credentials bind to people").
//!
//! A person signs in by handing the node their archive and password (and recovery card,
//! if the archive needs it). The node opens the archive in memory, has the root certify
//! a fresh **session device key** for a few hours, and then forgets the root. The session
//! keeps the identity document, the session key and certificate, the archive key (so
//! mail wrapped to it can be read) and the person's credential chains. Signing out, or
//! the session certificate expiring, erases all of it.
//!
//! A person may also sign in with a **boarding pass** (see `am_identity::pass`) and
//! its password. The pass's own device key, already certified by the root, signs for
//! the session; the root never reaches the node, so a pass session has no role
//! credentials and no archive key, and lasts a few hours however long the pass is valid.
//!
//! A signed-in person is a [`Principal`] named by their handle, with a random session
//! secret as their token, so REST, SMTP and IMAP work unchanged. Their responder role
//! comes from a verified credential chain naming their root key, not from a local flag;
//! their admin rights from this node's own list (see [`crate::admins`]). There are no
//! other accounts: the node's own admin is a person too (see [`crate::vault`]).

use std::sync::{Mutex, RwLock};

use am_identity::archive::{self, ReadPolicy};
use am_identity::pass::Pass;
use am_identity::{
    recipient_tags, utc_day, ArchiveKey, DeviceFlags, DeviceKey, DeviceSigner, IdentityDoc,
    RecipientTag, RecoveryCard, TERMINAL_CERT_LIFETIME,
};
use am_trust::{Credential, Request, Revocations, Role, TrustConfig};
use serde::{Deserialize, Serialize};

use crate::auth::{new_token, Authenticator, Principal};
use crate::error::HostError;
use crate::util;

/// The person behind a [`Principal`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PersonRef {
    /// Identity id, 32 hex digits.
    pub identity_id: String,
    /// Person address, `<handle>@user.aegis.mesh`.
    pub address: String,
    /// Identity fingerprint (`1a2b-3c4d-…`), for people to compare.
    #[serde(default)]
    pub fingerprint: String,
    /// Reference of the session's device certificate, 16 hex digits.
    pub device: String,
    /// When the session ends, unix minutes.
    pub expires_min: u32,
}

/// How long held mail is matched back: the longest class lifetime is 14 days.
pub const TAG_DAYS_BACK: u32 = 14;

/// A sign-in request.
pub struct SignIn<'a> {
    /// The archive file.
    pub archive: &'a [u8],
    /// Its password.
    pub password: &'a [u8],
    /// The recovery card code, if the archive needs it.
    pub card: Option<&'a str>,
    /// The person's choice to be listed in this node's directory (see
    /// [`crate::directory`]). Sign-in forms show it ticked; only the person changes it.
    pub list_in_directory: bool,
    /// Keep a copy of the (sealed) archive at this node, so the person can sign in here
    /// later with their name and password (see [`crate::vault`]).
    pub keep: bool,
}

/// How the node sees a person who signs in: set by the node, not the person.
#[derive(Debug, Clone, Default)]
pub struct Standing {
    /// Admin rights on this node.
    pub admin: bool,
    /// The node's own admin: signs in as `admin` with this address.
    pub node_admin_address: Option<String>,
}

/// A successful sign-in.
#[derive(Debug, Clone, Serialize)]
pub struct SignedIn {
    /// Who signed in.
    pub principal: Principal,
    /// The session secret: the bearer token, and the password for SMTP and IMAP.
    pub token: String,
}

struct Session {
    token: String,
    // Keyed hash of the password, so a mail client logging in again while the session
    // lasts need not open the archive again.
    password: Option<[u8; 32]>,
    principal: Principal,
    doc: IdentityDoc,
    signer: DeviceSigner,
    // Held so mail wrapped to the archive key can be read during the session; none for a
    // boarding pass session.
    #[allow(dead_code, reason = "read by person mail delivery, which comes next")]
    archive_key: Option<ArchiveKey>,
    expires: u32,
}

/// What [`PersonSessions::start`] records.
struct Start<'a> {
    doc: IdentityDoc,
    signer: DeviceSigner,
    password: &'a [u8],
    responder: bool,
    archive_key: Option<ArchiveKey>,
    standing: &'a Standing,
    expires: u32,
    now: u32,
}

/// The node's signed-in persons.
pub struct PersonSessions {
    sessions: RwLock<Vec<Session>>,
    // Key for the password hashes, made fresh at start.
    pw_key: [u8; 32],
    // Argon2id at 256 MiB per attempt: one sign-in at a time, so a flood of attempts
    // cannot exhaust memory.
    gate: Mutex<()>,
}

impl std::fmt::Debug for PersonSessions {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PersonSessions")
            .field("signed_in", &self.sessions.read().expect("lock").len())
            .finish()
    }
}

fn now_min() -> u32 {
    u32::try_from(util::now_ms() / 60_000).unwrap_or(u32::MAX)
}

impl Default for PersonSessions {
    fn default() -> Self {
        Self {
            sessions: RwLock::default(),
            pw_key: util::random_bytes(),
            gate: Mutex::default(),
        }
    }
}

impl PersonSessions {
    /// No one signed in.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Sign a person in from their archive. Blocks for the archive's key derivation
    /// (about a second); call it off the async runtime. `standing` is how this node
    /// sees the person (`standing(identity id)`), asked once the archive is open.
    ///
    /// # Errors
    /// [`HostError::Unauthorized`] for a wrong password or card, [`HostError::Refused`]
    /// for an archive that needs the card or cannot be read, [`HostError::Conflict`] if
    /// another person with the same handle is signed in.
    pub fn sign_in(
        &self,
        req: &SignIn<'_>,
        trust: &TrustConfig,
        standing: &dyn Fn(&str) -> Standing,
    ) -> Result<(SignedIn, IdentityDoc), HostError> {
        self.sign_in_with(req, trust, standing, &ReadPolicy::default(), now_min())
    }

    /// Open an archive (one at a time: each opening takes 256 MiB for a second).
    /// Blocks; call it off the async runtime.
    ///
    /// # Errors
    /// [`HostError::Unauthorized`] for a wrong password or card, [`HostError::Refused`]
    /// for an archive that needs the card or cannot be read.
    pub fn open(
        &self,
        archive: &[u8],
        password: &[u8],
        card: Option<&str>,
    ) -> Result<archive::Contents, HostError> {
        self.open_with(archive, password, card, &ReadPolicy::default())
    }

    fn open_with(
        &self,
        archive: &[u8],
        password: &[u8],
        card: Option<&str>,
        policy: &ReadPolicy,
    ) -> Result<archive::Contents, HostError> {
        let card = card
            .map(RecoveryCard::parse)
            .transpose()
            .map_err(|_| HostError::Refused("the recovery code is mistyped".into()))?;
        let _one = self.gate.lock().expect("lock");
        archive::open(archive, password, card.as_ref(), policy).map_err(|e| match e {
            am_identity::Error::ArchiveLocked => HostError::Unauthorized,
            am_identity::Error::CardRequired => {
                HostError::Refused("this archive also needs its recovery card".into())
            }
            other => HostError::Refused(format!("archive: {other}")),
        })
    }

    fn pw_hash(&self, password: &[u8]) -> [u8; 32] {
        *blake3::keyed_hash(&self.pw_key, password).as_bytes()
    }

    fn sign_in_with(
        &self,
        req: &SignIn<'_>,
        trust: &TrustConfig,
        standing: &dyn Fn(&str) -> Standing,
        policy: &ReadPolicy,
        now: u32,
    ) -> Result<(SignedIn, IdentityDoc), HostError> {
        let contents = self.open_with(req.archive, req.password, req.card, policy)?;
        let doc = contents.identity.clone();
        if doc.successor().is_some() {
            return Err(HostError::Refused(
                "this identity has moved to a successor".into(),
            ));
        }
        let st = standing(&util::hex(&doc.identity_id().0));

        // A session key for a few hours; the root is dropped (and zeroed) at the end of
        // this function.
        let key = DeviceKey::from_seed(&util::random_bytes::<32>());
        // A certificate counts only if issued after the document (or listed in it), so
        // for a document issued this very minute (a person just created) it starts at
        // the next one.
        let not_before = if doc.issued() == now { now + 1 } else { now };
        let cert = contents.root.certify_device(
            &key,
            not_before,
            now.saturating_add(TERMINAL_CERT_LIFETIME),
            DeviceFlags::SHARED_TERMINAL,
        );
        let signer = DeviceSigner::new(key, cert)
            .map_err(|e| HostError::Refused(format!("session key: {e}")))?;

        let responder = verified_role(
            &contents.credentials,
            trust,
            Role::Responder,
            doc.root(),
            now,
        );
        let signed = self.start(Start {
            doc: doc.clone(),
            signer,
            password: req.password,
            responder,
            archive_key: Some(contents.archive_key.clone()),
            standing: &st,
            expires: now.saturating_add(TERMINAL_CERT_LIFETIME),
            now,
        })?;
        Ok((signed, doc))
    }

    /// Sign a person in with a boarding pass (its text, as scanned) and its password.
    /// Blocks for the pass's key derivation (about a second); call it off the async
    /// runtime. `known` is the newest identity document this node holds for the person,
    /// if any: when it is newer than the one on the pass and no longer lists the pass,
    /// the pass is revoked. Returns the session and the newer of the two documents.
    ///
    /// # Errors
    /// [`HostError::Unauthorized`] for a wrong password, [`HostError::Refused`] for text
    /// that is not a pass, or a pass that is expired, revoked or for an identity that
    /// has moved on, [`HostError::Conflict`] as for [`PersonSessions::sign_in`].
    pub fn sign_in_pass(
        &self,
        text: &str,
        password: &[u8],
        known: &dyn Fn(&str) -> Option<IdentityDoc>,
        standing: &dyn Fn(&str) -> Standing,
    ) -> Result<(SignedIn, IdentityDoc), HostError> {
        self.sign_in_pass_with(
            text,
            password,
            known,
            standing,
            &ReadPolicy::default(),
            now_min(),
        )
    }

    fn sign_in_pass_with(
        &self,
        text: &str,
        password: &[u8],
        known: &dyn Fn(&str) -> Option<IdentityDoc>,
        standing: &dyn Fn(&str) -> Standing,
        policy: &ReadPolicy,
        now: u32,
    ) -> Result<(SignedIn, IdentityDoc), HostError> {
        let pass = Pass::from_text(text)
            .map_err(|e| HostError::Refused(format!("not a readable boarding pass: {e}")))?;
        let identity_id = util::hex(&pass.cert().identity_id().0);
        let doc = pass.check(known(&identity_id).as_ref(), now).map_err(|e| {
            HostError::Refused(match e {
                am_identity::Error::Expired => {
                    "this boarding pass has expired: print a new one".into()
                }
                am_identity::Error::Revoked => {
                    "this boarding pass was revoked or replaced by a newer one".into()
                }
                am_identity::Error::Frozen => "this identity has moved to a successor".into(),
                am_identity::Error::UnknownDevice => {
                    "this node cannot check this older boarding pass yet: sign in with \
                         your archive once, or print a new pass"
                        .into()
                }
                other => format!("boarding pass: {other}"),
            })
        })?;
        let signer = {
            let _one = self.gate.lock().expect("lock");
            pass.open(password, policy).map_err(|e| match e {
                am_identity::Error::ArchiveLocked => HostError::Unauthorized,
                other => HostError::Refused(format!("boarding pass: {other}")),
            })?
        };
        let st = standing(&identity_id);
        let expires = signer
            .cert()
            .not_after()
            .min(now.saturating_add(TERMINAL_CERT_LIFETIME));
        let signed = self.start(Start {
            doc: doc.clone(),
            signer,
            password,
            responder: false,
            archive_key: None,
            standing: &st,
            expires,
            now,
        })?;
        Ok((signed, doc))
    }

    /// Record a session: the person, their signer and how they may act here.
    fn start(&self, s: Start<'_>) -> Result<SignedIn, HostError> {
        let doc = s.doc;
        let identity_id = util::hex(&doc.identity_id().0);
        let (handle, address) = match &s.standing.node_admin_address {
            Some(a) => (crate::vault::ADMIN_NAME.to_string(), a.clone()),
            None => (doc.handle().as_str().to_string(), doc.handle().address()),
        };
        let cert = s.signer.cert();
        let principal = Principal {
            name: handle.clone(),
            full_name: String::new(),
            admin: s.standing.admin || s.standing.node_admin_address.is_some(),
            responder: s.responder,
            person: Some(PersonRef {
                identity_id,
                address,
                fingerprint: am_identity::fingerprint(&doc.identity_id()),
                device: util::hex(&cert.reference().0),
                expires_min: s.expires,
            }),
        };
        let token = new_token();
        let session = Session {
            token: token.clone(),
            password: Some(self.pw_hash(s.password)),
            principal: principal.clone(),
            doc,
            signer: s.signer,
            archive_key: s.archive_key,
            expires: s.expires,
        };
        let mut sessions = self.sessions.write().expect("lock");
        sessions.retain(|x| x.expires >= s.now);
        let id = session.doc.identity_id();
        if sessions
            .iter()
            .any(|x| x.principal.name == handle && x.doc.identity_id() != id)
        {
            return Err(HostError::Conflict(format!(
                "another person with handle {handle} is signed in here"
            )));
        }
        // Signing in again replaces the earlier session of the same person.
        sessions.retain(|x| x.doc.identity_id() != id);
        sessions.push(session);
        tracing::info!(person = %handle, "person signed in");
        Ok(SignedIn { principal, token })
    }

    /// The person signed in as `user` (handle, address or `admin`) whose password is
    /// `password`, while their session lasts: what a mail client logging in again gets
    /// without the archive being opened again.
    #[must_use]
    pub fn by_password(&self, user: &str, password: &str) -> Option<Principal> {
        let now = now_min();
        let h = self.pw_hash(password.as_bytes());
        self.sessions
            .read()
            .expect("lock")
            .iter()
            .find(|s| {
                s.expires >= now
                    && s.password.is_some_and(|p| util::ct_eq(&p, &h))
                    && names(&s.principal, user)
            })
            .map(|s| s.principal.clone())
    }

    /// Give or take admin rights from a signed-in person at once.
    pub fn set_admin(&self, identity_id: &str, admin: bool) {
        for s in self.sessions.write().expect("lock").iter_mut() {
            let node_admin = s.principal.name == crate::vault::ADMIN_NAME;
            if s.principal
                .person
                .as_ref()
                .is_some_and(|p| p.identity_id == identity_id)
                && !node_admin
            {
                s.principal.admin = admin;
            }
        }
    }

    /// End every session of a person. Returns how many.
    pub fn sign_out_person(&self, identity_id: &str) -> usize {
        let mut sessions = self.sessions.write().expect("lock");
        let before = sessions.len();
        sessions.retain(|s| {
            !s.principal
                .person
                .as_ref()
                .is_some_and(|p| p.identity_id == identity_id)
        });
        before - sessions.len()
    }

    /// The person whose session secret this is.
    #[must_use]
    pub fn by_token(&self, token: &str) -> Option<Principal> {
        let now = now_min();
        let sessions = self.sessions.read().expect("lock");
        let mut found = None;
        for s in sessions.iter() {
            if util::ct_eq(s.token.as_bytes(), token.as_bytes()) && s.expires >= now {
                found = Some(s.principal.clone());
            }
        }
        found
    }

    /// Sign out: erase the session. Returns whether there was one.
    pub fn sign_out(&self, token: &str) -> bool {
        let mut sessions = self.sessions.write().expect("lock");
        let before = sessions.len();
        sessions.retain(|s| !util::ct_eq(s.token.as_bytes(), token.as_bytes()));
        before != sessions.len()
    }

    /// Persons signed in now.
    #[must_use]
    pub fn signed_in(&self) -> Vec<Principal> {
        let now = now_min();
        self.sessions
            .read()
            .expect("lock")
            .iter()
            .filter(|s| s.expires >= now)
            .map(|s| s.principal.clone())
            .collect()
    }

    /// The signed-in person a recipient tag belongs to, checking each person's tags for
    /// today and the [`TAG_DAYS_BACK`] days before.
    #[must_use]
    pub fn match_tag(&self, tag: &RecipientTag) -> Option<Principal> {
        let today = utc_day(util::now_ms() / 1000);
        self.sessions
            .read()
            .expect("lock")
            .iter()
            .find(|s| recipient_tags(&s.doc.identity_id(), today, TAG_DAYS_BACK).contains(tag))
            .map(|s| s.principal.clone())
    }

    /// The session's signer, for statements the person makes through this node.
    #[must_use]
    pub fn signer(&self, token: &str) -> Option<DeviceSigner> {
        self.sessions
            .read()
            .expect("lock")
            .iter()
            .find(|s| util::ct_eq(s.token.as_bytes(), token.as_bytes()))
            .map(|s| s.signer.clone())
    }

    /// The signed-in person's identity document, to hand to someone (QR code, first
    /// message).
    #[must_use]
    pub fn identity_doc(&self, token: &str) -> Option<IdentityDoc> {
        self.sessions
            .read()
            .expect("lock")
            .iter()
            .find(|s| util::ct_eq(s.token.as_bytes(), token.as_bytes()))
            .map(|s| s.doc.clone())
    }
}

/// Whether one of the archive's credential chains gives `root` `role` at `now`.
fn verified_role(
    chains: &[Vec<u8>],
    trust: &TrustConfig,
    role: Role,
    root: &[u8; 32],
    now: u32,
) -> bool {
    let req = Request {
        role,
        cell: None,
        incident: None,
        now,
    };
    chains.iter().any(|b| {
        Credential::decode_chain(b)
            .ok()
            .and_then(|chain| am_trust::verify_chain(trust, &chain, &req, &Revocations::new()).ok())
            .is_some_and(|v| &v.subject == root)
    })
}

/// Whether `user` names the principal: their handle (`admin` for the node admin) or
/// address, case ignored.
fn names(p: &Principal, user: &str) -> bool {
    let user = user.trim();
    p.name.eq_ignore_ascii_case(user)
        || p.person
            .as_ref()
            .is_some_and(|x| x.address.eq_ignore_ascii_case(user))
}

/// The [`Authenticator`]: everyone is a signed-in person.
pub struct PersonAuth {
    persons: std::sync::Arc<PersonSessions>,
}

impl PersonAuth {
    /// Over the node's sessions.
    #[must_use]
    pub fn new(persons: std::sync::Arc<PersonSessions>) -> Self {
        Self { persons }
    }
}

impl Authenticator for PersonAuth {
    fn kind(&self) -> &'static str {
        "persons"
    }
    fn by_token(&self, token: &str) -> Option<Principal> {
        self.persons.by_token(token)
    }
    fn by_password(&self, user: &str, password: &str) -> Option<Principal> {
        self.persons
            .by_token(password)
            .filter(|p| names(p, user))
            .or_else(|| self.persons.by_password(user, password))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use am_identity::archive::{Contents, KdfParams};
    use am_identity::RootKey;
    use am_trust::{CredentialBody, RoleSet, Root};

    const FAST: KdfParams = KdfParams {
        m_kib: 64,
        t: 1,
        p: 1,
    };
    const LAX: ReadPolicy = ReadPolicy {
        min_m_kib: 8,
        max_m_kib: 1 << 20,
        min_t: 1,
        max_t: 64,
    };

    fn sign_in(
        p: &PersonSessions,
        a: &[u8],
        pw: &[u8],
        trust: &TrustConfig,
    ) -> Result<SignedIn, HostError> {
        let req = SignIn {
            archive: a,
            password: pw,
            card: None,
            list_in_directory: true,
            keep: false,
        };
        p.sign_in_with(&req, trust, &|_| Standing::default(), &LAX, now_min())
            .map(|(s, _)| s)
    }

    #[test]
    fn archive_sign_in_and_out() {
        let (c, _) = Contents::create("jane", now_min()).unwrap();
        let a = archive::seal(&c, b"pw", false, FAST).unwrap();
        let p = PersonSessions::new();
        let trust = TrustConfig::default();
        assert!(matches!(
            sign_in(&p, &a, b"nope", &trust),
            Err(HostError::Unauthorized)
        ));
        let s = sign_in(&p, &a, b"pw", &trust).unwrap();
        assert_eq!(s.principal.name, c.identity.handle().as_str());
        assert!(!s.principal.responder && !s.principal.admin);
        let person = s.principal.person.clone().unwrap();
        assert!(person.address.ends_with("@user.aegis.mesh"));
        assert_eq!(p.by_token(&s.token).unwrap(), s.principal);
        // The session key acts for the person.
        let signer = p.signer(&s.token).unwrap();
        assert_eq!(
            am_identity::PersonKey::person(&signer),
            c.identity.identity_id()
        );
        let tag = am_identity::recipient_tag(
            &c.identity.identity_id(),
            utc_day(util::now_ms() / 1000) - 3,
        );
        assert_eq!(p.match_tag(&tag).unwrap().name, s.principal.name);
        // Signing in again replaces the session.
        let s2 = sign_in(&p, &a, b"pw", &trust).unwrap();
        assert!(p.by_token(&s.token).is_none());
        assert_eq!(p.signed_in().len(), 1);
        assert!(p.sign_out(&s2.token));
        assert!(p.by_token(&s2.token).is_none());
        assert!(p.match_tag(&tag).is_none());
    }

    #[test]
    fn responder_role_from_credential() {
        let (mut c, _) = Contents::create("medic", now_min()).unwrap();
        let org = RootKey::from_seed(&[42; 32]);
        let cred = CredentialBody {
            serial: [1; 8],
            issuer: org.public(),
            subject: c.root.public(),
            subject_x25519: None,
            roles: RoleSet::of(&[Role::Responder]),
            incident: None,
            cells: vec![],
            not_before: 0,
            not_after: u32::MAX,
            depth: 0,
            org: *b"FIRE",
        }
        .sign(|m| am_identity::PersonKey::sign(&org, m))
        .unwrap();
        c.credentials.push(Credential::encode_chain(&[cred]));
        let a = archive::seal(&c, b"pw", false, FAST).unwrap();
        let p = PersonSessions::new();
        // No configured root: no role.
        assert!(
            !sign_in(&p, &a, b"pw", &TrustConfig::default())
                .unwrap()
                .principal
                .responder
        );
        let trust = TrustConfig {
            roots: vec![Root {
                key: org.public(),
                roles: RoleSet::of(&[Role::Responder]),
            }],
        };
        assert!(sign_in(&p, &a, b"pw", &trust).unwrap().principal.responder);
    }

    #[test]
    fn auth_by_token_or_password() {
        let persons = std::sync::Arc::new(PersonSessions::new());
        let auth = PersonAuth::new(persons.clone());
        let (c, _) = Contents::create("jane", now_min()).unwrap();
        let a = archive::seal(&c, b"pw", false, FAST).unwrap();
        let s = sign_in(&persons, &a, b"pw", &TrustConfig::default()).unwrap();
        let handle = c.identity.handle();
        assert_eq!(
            auth.by_password(handle.as_str(), &s.token).unwrap().name,
            handle.as_str()
        );
        assert!(auth.by_password(&handle.address(), &s.token).is_some());
        // The archive password works while the session lasts.
        assert!(auth.by_password(handle.as_str(), "pw").is_some());
        assert!(auth.by_password(handle.as_str(), "nope").is_none());
        assert!(auth.by_password("someone-000000", "pw").is_none());
        // Admin rights come and go with the node's list.
        persons.set_admin(&s.principal.person.as_ref().unwrap().identity_id, true);
        assert!(auth.by_token(&s.token).unwrap().admin);
        assert_eq!(
            persons.sign_out_person(&s.principal.person.unwrap().identity_id),
            1
        );
        assert!(auth.by_token(&s.token).is_none());
    }

    #[test]
    fn the_node_admin_signs_in_as_admin() {
        let p = PersonSessions::new();
        let (c, _) = Contents::create("admin", now_min()).unwrap();
        let a = archive::seal(&c, b"pw", false, FAST).unwrap();
        let req = SignIn {
            archive: &a,
            password: b"pw",
            card: None,
            list_in_directory: false,
            keep: false,
        };
        let st = |_: &str| Standing {
            admin: false,
            node_admin_address: Some("admin@ab.aegis.mesh".into()),
        };
        let (s, _) = p
            .sign_in_with(&req, &TrustConfig::default(), &st, &LAX, now_min())
            .unwrap();
        assert_eq!(s.principal.name, "admin");
        assert!(s.principal.admin);
        assert_eq!(s.principal.person.unwrap().address, "admin@ab.aegis.mesh");
        assert!(p.by_password("admin@ab.aegis.mesh", "pw").is_some());
    }
}
