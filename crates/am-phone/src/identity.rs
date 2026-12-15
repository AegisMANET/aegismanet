//! Keys the app keeps: the phone's node key, and the person identity (root key, the
//! phone's device key and certificate, the archive key and the signed identity
//! document). See docs/design/person-identity.md.
//!
//! The core never stores a secret. It hands seeds to the native layer, which keeps them
//! in the Keychain (iOS) or under an Android Keystore key, with the root seed behind the
//! device passcode or biometrics on every use.

use am_identity::{
    fingerprint, ArchiveKey, DeviceFlags, DeviceKey, Handle, IdentityDoc, RootKey,
    PHONE_CERT_LIFETIME,
};

use crate::frame::hex;
use crate::PhoneError;

fn random32() -> Result<[u8; 32], PhoneError> {
    let mut b = [0u8; 32];
    getrandom::fill(&mut b).map_err(|_| PhoneError::NoRandomness)?;
    Ok(b)
}

fn seed(b: &[u8]) -> Result<[u8; 32], PhoneError> {
    b.try_into().map_err(|_| PhoneError::BadKey)
}

/// A fresh 32-byte seed for the phone's node key.
///
/// # Errors
/// The platform has no randomness.
#[uniffi::export]
pub fn new_node_seed() -> Result<Vec<u8>, PhoneError> {
    Ok(random32()?.to_vec())
}

/// The node id (32 hex digits) of a node key seed.
///
/// # Errors
/// The seed is not 32 bytes.
#[uniffi::export]
pub fn node_id_of_seed(node_seed: Vec<u8>) -> Result<String, PhoneError> {
    Ok(hex(
        &am_crypto::NodeKey::from_seed(&seed(&node_seed)?).node_id()
    ))
}

/// A new person identity, created on the phone. The native layer stores the three
/// seeds and both documents; it shows `address` and `fingerprint` to the person.
#[derive(Debug, Clone, uniffi::Record)]
pub struct NewPerson {
    /// `name-NNNNNN@user.aegis.mesh`.
    pub address: String,
    /// Identity id for people to compare, `1a2b-3c4d-…`.
    pub fingerprint: String,
    /// Root seed. Keep behind passcode or biometrics.
    pub root_seed: Vec<u8>,
    /// This phone's device key seed.
    pub device_seed: Vec<u8>,
    /// Archive key secret (for writing the identity archive later).
    pub archive_secret: Vec<u8>,
    /// This phone's device certificate, encoded.
    pub device_cert: Vec<u8>,
    /// The identity document, version 1, encoded.
    pub identity_doc: Vec<u8>,
}

/// The handle's name part for a display name: ASCII letters and digits kept and
/// lowercased, every other run of characters made one `.`, cut to 32 characters.
/// `Ana María López` becomes `ana.mar.a.l.pez`; the app shows it and lets the person
/// edit it before creating the identity.
#[uniffi::export]
#[must_use]
pub fn suggest_handle_name(display_name: String) -> String {
    let mut out = String::new();
    let mut gap = false;
    for c in display_name.chars() {
        if c.is_ascii_alphanumeric() {
            if gap && !out.is_empty() {
                out.push('.');
            }
            gap = false;
            out.push(c.to_ascii_lowercase());
        } else {
            gap = true;
        }
        if out.len() >= 32 {
            break;
        }
    }
    out.trim_end_matches('.').to_string()
}

/// Create a person identity with handle name part `name` (see [`suggest_handle_name`]) at `now_minutes` (Unix minutes),
/// with this phone as its first device.
///
/// # Errors
/// A name that cannot make a handle, or no randomness.
#[uniffi::export]
pub fn create_person(name: String, now_minutes: u32) -> Result<NewPerson, PhoneError> {
    let mut err = None;
    let handle = Handle::with_random_suffix(&name, || {
        let mut b = [0u8; 4];
        if getrandom::fill(&mut b).is_err() {
            err = Some(PhoneError::NoRandomness);
        }
        u32::from_le_bytes(b)
    })
    .map_err(|_| PhoneError::BadName)?;
    if let Some(e) = err {
        return Err(e);
    }
    let root = RootKey::from_seed(&random32()?);
    let device = DeviceKey::from_seed(&random32()?);
    let archive = ArchiveKey::from_secret(&random32()?);
    let cert = root.certify_device(
        &device,
        now_minutes,
        now_minutes.saturating_add(PHONE_CERT_LIFETIME),
        DeviceFlags::PHONE,
    );
    let doc = IdentityDoc::sign(
        &root,
        handle.clone(),
        1,
        now_minutes,
        vec![cert.clone()],
        archive.public(),
        None,
    )
    .map_err(|_| PhoneError::BadKey)?;
    Ok(NewPerson {
        address: handle.address(),
        fingerprint: fingerprint(&root.identity_id()),
        root_seed: root.seed().to_vec(),
        device_seed: device.seed().to_vec(),
        archive_secret: archive.secret().to_vec(),
        device_cert: cert.encode(),
        identity_doc: doc.encode(),
    })
}

/// A fresh certificate for this phone's device key (renewal before the 90 days run
/// out). Needs the root seed, so the native layer asks for passcode or biometrics first.
///
/// # Errors
/// A seed that is not 32 bytes.
#[uniffi::export]
pub fn renew_device_cert(
    root_seed: Vec<u8>,
    device_seed: Vec<u8>,
    now_minutes: u32,
) -> Result<Vec<u8>, PhoneError> {
    let root = RootKey::from_seed(&seed(&root_seed)?);
    let device = DeviceKey::from_seed(&seed(&device_seed)?);
    Ok(root
        .certify_device(
            &device,
            now_minutes,
            now_minutes.saturating_add(PHONE_CERT_LIFETIME),
            DeviceFlags::PHONE,
        )
        .encode())
}

#[cfg(test)]
mod tests {
    use super::*;
    use am_identity::DeviceCert;

    #[test]
    fn a_new_person_has_a_valid_document_and_phone_certificate() {
        let now = 29_400_000;
        assert_eq!(suggest_handle_name("  Ana López ".into()), "ana.l.pez");
        assert!(
            create_person("Ana Lopez".into(), now).is_err(),
            "not a name part"
        );
        let p = create_person(suggest_handle_name("Ana Lopez".into()), now).unwrap();
        assert!(p.address.starts_with("ana.lopez-"), "{}", p.address);
        assert!(p.address.ends_with("@user.aegis.mesh"), "{}", p.address);
        let doc = IdentityDoc::decode(&p.identity_doc).unwrap();
        let cert = DeviceCert::decode(&p.device_cert).unwrap();
        doc.check_device(&cert, now + 60).unwrap();
        assert!(cert.flags().contains(DeviceFlags::PHONE));
        assert_eq!(fingerprint(&doc.identity_id()), p.fingerprint);

        let renewed = renew_device_cert(p.root_seed, p.device_seed, now + 1000).unwrap();
        let renewed = DeviceCert::decode(&renewed).unwrap();
        assert_eq!(renewed.device(), cert.device());
        assert_eq!(renewed.not_before(), now + 1000);
    }
}
