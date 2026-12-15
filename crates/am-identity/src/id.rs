//! Identity ids, daily recipient tags, fingerprints and supersede keys.

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write;

use am_types::{IdentityId, RecipientTag};

use crate::PublicKey;

/// The identity id of a root public key: the first 16 bytes of
/// `BLAKE3("aegis-person-id" ‖ root)`.
#[must_use]
pub fn identity_id(root: &PublicKey) -> IdentityId {
    let mut h = blake3::Hasher::new();
    h.update(b"aegis-person-id");
    h.update(root);
    let mut id = [0u8; 16];
    id.copy_from_slice(&h.finalize().as_bytes()[..16]);
    IdentityId(id)
}

/// The UTC day number (days since 1970-01-01) of a unix time in seconds. This is the
/// `epoch` of a recipient tag.
#[must_use]
pub const fn utc_day(unix_secs: u64) -> u32 {
    (unix_secs / 86_400) as u32
}

/// The recipient tag of `id` on UTC day `day`: the first 8 bytes of
/// `BLAKE3("aegis-person-tag" ‖ id ‖ day)`, with the day as a big-endian `u32`.
#[must_use]
pub fn recipient_tag(id: &IdentityId, day: u32) -> RecipientTag {
    let mut h = blake3::Hasher::new();
    h.update(b"aegis-person-tag");
    h.update(&id.0);
    h.update(&day.to_be_bytes());
    let mut t = [0u8; 8];
    t.copy_from_slice(&h.finalize().as_bytes()[..8]);
    RecipientTag(t)
}

/// The tags of `id` for `today` and the `back` days before it, newest first. A node
/// checks held bundles against these when a person signs in.
#[must_use]
pub fn recipient_tags(id: &IdentityId, today: u32, back: u32) -> Vec<RecipientTag> {
    (0..=back.min(today))
        .map(|d| recipient_tag(id, today - d))
        .collect()
}

/// The identity id for people to compare when meeting or over voice: 32 hex digits in
/// eight groups of four (`1a2b-3c4d-…`).
#[must_use]
pub fn fingerprint(id: &IdentityId) -> String {
    let mut s = String::with_capacity(39);
    for (i, pair) in id.0.chunks(2).enumerate() {
        if i > 0 {
            s.push('-');
        }
        let _ = write!(s, "{:02x}{:02x}", pair[0], pair[1]);
    }
    s
}

/// The routing core's supersede key for a person's identity document:
/// the first 16 bytes of `BLAKE3(root ‖ "identity")`. Contacts and nodes keep only the
/// newest version under it.
#[must_use]
pub fn supersede_key(root: &PublicKey) -> [u8; 16] {
    let mut h = blake3::Hasher::new();
    h.update(root);
    h.update(b"identity");
    let mut k = [0u8; 16];
    k.copy_from_slice(&h.finalize().as_bytes()[..16]);
    k
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tags_rotate_daily_and_differ_per_person() {
        let a = identity_id(&[1; 32]);
        let b = identity_id(&[2; 32]);
        assert_ne!(a, b);
        assert_ne!(recipient_tag(&a, 20_000), recipient_tag(&a, 20_001));
        assert_ne!(recipient_tag(&a, 20_000), recipient_tag(&b, 20_000));
        assert_eq!(utc_day(86_400 * 3 + 5), 3);
        let tags = recipient_tags(&a, 20_000, 2);
        assert_eq!(tags.len(), 3);
        assert_eq!(tags[0], recipient_tag(&a, 20_000));
        assert_eq!(tags[2], recipient_tag(&a, 19_998));
        assert_eq!(recipient_tags(&a, 1, 5).len(), 2);
    }

    #[test]
    fn fingerprint_shape() {
        let f = fingerprint(&IdentityId([0xab; 16]));
        assert_eq!(f.len(), 39);
        assert!(f.starts_with("abab-abab-"));
    }
}
