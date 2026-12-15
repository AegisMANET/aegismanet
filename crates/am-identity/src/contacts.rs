//! The address book: contacts keyed by identity id, never by handle.
//!
//! It keeps the newest identity document of each contact, and notices when a contact's
//! root signs two different documents with the same version (a stolen phone or card).
//! Such an identity is **disputed**: its device certificates are no longer trusted until
//! the person settles it with a desk-attested succession.

use alloc::collections::BTreeMap;
use alloc::vec::Vec;

use am_types::IdentityId;

use crate::doc::{DeviceCert, Equivocation, IdentityDoc};
use crate::handle::Handle;
use crate::succession::Succession;
use crate::{Error, Minutes};

/// How far a contact is trusted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ContactState {
    /// Normal.
    Trusted,
    /// The root signed conflicting documents; here is the proof.
    Disputed(alloc::boxed::Box<Equivocation>),
    /// The identity ended: its own root named a successor, or the user accepted a
    /// desk-attested succession.
    Frozen {
        /// Where the person went, if known.
        successor: Option<IdentityId>,
    },
}

/// One contact.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Contact {
    /// The newest identity document received.
    pub doc: IdentityDoc,
    /// Trust state.
    pub state: ContactState,
}

/// What [`ContactBook::accept`] did with a document.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Accepted {
    /// A person not seen before.
    New,
    /// A newer version replaced the stored one.
    Updated,
    /// Same document as stored.
    Unchanged,
    /// Older than the stored one; ignored.
    Stale,
    /// Conflicts with the stored one; the contact is now disputed.
    Disputed,
    /// The document names a successor; the contact is now frozen.
    Moved(IdentityId),
}

/// Contacts by identity id.
#[derive(Debug, Clone, Default)]
pub struct ContactBook {
    contacts: BTreeMap<IdentityId, Contact>,
}

impl ContactBook {
    /// An empty book.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Take in a (decoded, so signature-checked) identity document.
    pub fn accept(&mut self, doc: IdentityDoc) -> Accepted {
        let id = doc.identity_id();
        let Some(c) = self.contacts.get_mut(&id) else {
            let state = match doc.successor() {
                Some(s) => ContactState::Frozen { successor: Some(s) },
                None => ContactState::Trusted,
            };
            let moved = doc.successor();
            self.contacts.insert(id, Contact { doc, state });
            return moved.map_or(Accepted::New, Accepted::Moved);
        };
        if let Some(proof) = c.doc.conflict(&doc) {
            if !matches!(c.state, ContactState::Frozen { .. }) {
                c.state = ContactState::Disputed(alloc::boxed::Box::new(proof));
            }
            return Accepted::Disputed;
        }
        if doc.version() < c.doc.version() {
            return Accepted::Stale;
        }
        if doc == c.doc {
            return Accepted::Unchanged;
        }
        let moved = doc.successor();
        c.doc = doc;
        if let Some(s) = moved {
            c.state = ContactState::Frozen { successor: Some(s) };
            return Accepted::Moved(s);
        }
        Accepted::Updated
    }

    /// Whether `cert` may act for its person at `now`, as far as this book knows. A
    /// person not in the book is unknown, not trusted.
    ///
    /// # Errors
    /// [`Error::UnknownDevice`] for a person not in the book, [`Error::Disputed`],
    /// [`Error::Frozen`], or an error from [`IdentityDoc::check_device`].
    pub fn check_device(&self, cert: &DeviceCert, now: Minutes) -> Result<(), Error> {
        let c = self
            .contacts
            .get(&cert.identity_id())
            .ok_or(Error::UnknownDevice)?;
        match c.state {
            ContactState::Trusted => c.doc.check_device(cert, now),
            ContactState::Disputed(_) => Err(Error::Disputed),
            ContactState::Frozen { .. } => Err(Error::Frozen),
        }
    }

    /// The user accepted a succession whose operators were checked (signatures here,
    /// desk credentials in `am-trust`): freeze the old identity and point it at the new
    /// one. The new identity becomes a contact when its document arrives.
    ///
    /// # Errors
    /// [`Error::UnknownDevice`] if the old identity is not a contact, or a signature error.
    pub fn accept_succession(&mut self, s: &Succession) -> Result<(), Error> {
        s.check_signatures()?;
        let c = self
            .contacts
            .get_mut(&s.old())
            .ok_or(Error::UnknownDevice)?;
        c.state = ContactState::Frozen {
            successor: Some(s.new_identity()),
        };
        Ok(())
    }

    /// A contact.
    #[must_use]
    pub fn get(&self, id: &IdentityId) -> Option<&Contact> {
        self.contacts.get(id)
    }

    /// Every contact using `handle`. More than one means different people who chose the
    /// same handle, or an impersonator: the UI shows them apart.
    #[must_use]
    pub fn by_handle(&self, handle: &Handle) -> Vec<&Contact> {
        self.contacts
            .values()
            .filter(|c| c.doc.handle() == handle)
            .collect()
    }

    /// Remove a contact.
    pub fn remove(&mut self, id: &IdentityId) -> Option<Contact> {
        self.contacts.remove(id)
    }

    /// All contacts.
    pub fn iter(&self) -> impl Iterator<Item = &Contact> {
        self.contacts.values()
    }

    /// Number of contacts.
    #[must_use]
    pub fn len(&self) -> usize {
        self.contacts.len()
    }

    /// Whether there are none.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.contacts.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::doc::DeviceFlags;
    use crate::keys::{DeviceKey, RootKey};
    use am_types::CredentialRef;

    fn doc(root: &RootKey, v: u32, devs: Vec<DeviceCert>, succ: Option<IdentityId>) -> IdentityDoc {
        IdentityDoc::sign(
            root,
            Handle::parse("jane-000001").unwrap(),
            v,
            v * 10,
            devs,
            [0; 32],
            succ,
        )
        .unwrap()
    }

    #[test]
    fn versions_and_disputes() {
        let root = RootKey::from_seed(&[1; 32]);
        let phone = root.certify_device(
            &DeviceKey::from_seed(&[2; 32]),
            0,
            1_000,
            DeviceFlags::PHONE,
        );
        let mut book = ContactBook::new();
        assert_eq!(
            book.accept(doc(&root, 1, alloc::vec![phone.clone()], None)),
            Accepted::New
        );
        assert!(book.check_device(&phone, 5).is_ok());
        assert_eq!(
            book.accept(doc(&root, 1, alloc::vec![phone.clone()], None)),
            Accepted::Unchanged
        );
        assert_eq!(
            book.accept(doc(&root, 2, alloc::vec![phone.clone()], None)),
            Accepted::Updated
        );
        assert_eq!(
            book.accept(doc(&root, 1, alloc::vec![], None)),
            Accepted::Stale
        );
        // Thief signs another version 2.
        assert_eq!(
            book.accept(doc(&root, 2, alloc::vec![], None)),
            Accepted::Disputed
        );
        assert_eq!(book.check_device(&phone, 5), Err(Error::Disputed));
        // Even a newer version does not clear the dispute.
        assert_eq!(
            book.accept(doc(&root, 3, alloc::vec![phone.clone()], None)),
            Accepted::Updated
        );
        assert_eq!(book.check_device(&phone, 5), Err(Error::Disputed));

        let other = RootKey::from_seed(&[9; 32]);
        let stranger = other.certify_device(
            &DeviceKey::from_seed(&[2; 32]),
            0,
            1_000,
            DeviceFlags::PHONE,
        );
        assert_eq!(book.check_device(&stranger, 5), Err(Error::UnknownDevice));
        book.accept(doc(&other, 1, alloc::vec![], None));
        assert_eq!(
            book.by_handle(&Handle::parse("jane-000001").unwrap()).len(),
            2
        );
    }

    #[test]
    fn succession_and_successor_freeze() {
        let root = RootKey::from_seed(&[1; 32]);
        let new = RootKey::from_seed(&[2; 32]);
        let mut book = ContactBook::new();
        book.accept(doc(&root, 1, alloc::vec![], None));
        let mut s = Succession::new(root.identity_id(), new.public(), 100);
        s.attest(&RootKey::from_seed(&[3; 32]), CredentialRef([1; 8]));
        s.attest(&RootKey::from_seed(&[4; 32]), CredentialRef([2; 8]));
        book.accept_succession(&s).unwrap();
        assert_eq!(
            book.get(&root.identity_id()).unwrap().state,
            ContactState::Frozen {
                successor: Some(new.identity_id())
            }
        );

        let r2 = RootKey::from_seed(&[5; 32]);
        book.accept(doc(&r2, 1, alloc::vec![], None));
        assert_eq!(
            book.accept(doc(&r2, 2, alloc::vec![], Some(new.identity_id()))),
            Accepted::Moved(new.identity_id())
        );
    }
}
