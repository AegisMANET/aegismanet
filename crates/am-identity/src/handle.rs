//! Person handles (`janesmith-123456`) and addresses (`janesmith-123456@user.aegis.mesh`).
//!
//! The name part is free text the person chooses (a real name or a pseudonym such as
//! `blue-heron`); the six-digit suffix is random, drawn once when the identity is made,
//! and only tells apart people who chose the same name part. Nothing here is a security
//! check: the identity id is.

use alloc::string::String;
use core::fmt;

use crate::Error;

/// The domain of person addresses. `aegis.mesh` is not resolvable; it marks the namespace.
pub const PERSON_DOMAIN: &str = "user.aegis.mesh";

/// Longest handle, suffix included.
const MAX_LEN: usize = 40;
const SUFFIX_LEN: usize = 6;

/// A person's handle: a lowercase name part, a hyphen, and six digits.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Handle(String);

impl Handle {
    /// A handle from a name part and a suffix below 1,000,000. The name part is
    /// lowercased; it may hold ASCII letters, digits, and single `-` or `.` between them.
    ///
    /// # Errors
    /// [`Error::BadHandle`] if the name part is empty, too long or has other characters,
    /// or the suffix has more than six digits.
    pub fn new(name: &str, suffix: u32) -> Result<Self, Error> {
        if suffix >= 1_000_000 {
            return Err(Error::BadHandle);
        }
        let mut s = String::with_capacity(name.len() + 7);
        for c in name.chars() {
            s.push(c.to_ascii_lowercase());
        }
        let _ = fmt::Write::write_fmt(&mut s, format_args!("-{suffix:06}"));
        Self::parse(&s)
    }

    /// A handle with a random suffix. `random` is any value from a CSPRNG; it is reduced
    /// without bias by rejection, so callers pass a fresh value per try.
    ///
    /// # Errors
    /// As [`Handle::new`].
    pub fn with_random_suffix(name: &str, mut random: impl FnMut() -> u32) -> Result<Self, Error> {
        // 4_294_000_000 is the largest multiple of 1_000_000 below 2^32.
        let suffix = loop {
            let r = random();
            if r < 4_294_000_000 {
                break r % 1_000_000;
            }
        };
        Self::new(name, suffix)
    }

    /// Parse `name-NNNNNN`, case-insensitively.
    ///
    /// # Errors
    /// [`Error::BadHandle`].
    pub fn parse(s: &str) -> Result<Self, Error> {
        let s = s.trim();
        if s.len() > MAX_LEN || s.len() < SUFFIX_LEN + 2 || !s.is_ascii() {
            return Err(Error::BadHandle);
        }
        let (name, suffix) = s.split_at(s.len() - SUFFIX_LEN);
        let Some(name) = name.strip_suffix('-') else {
            return Err(Error::BadHandle);
        };
        if !suffix.bytes().all(|b| b.is_ascii_digit()) || !valid_name(name) {
            return Err(Error::BadHandle);
        }
        Ok(Self(s.to_ascii_lowercase()))
    }

    /// Parse a person address, `name-NNNNNN@user.aegis.mesh`.
    ///
    /// # Errors
    /// [`Error::BadHandle`] if the domain is not [`PERSON_DOMAIN`] or the handle is bad.
    pub fn parse_address(addr: &str) -> Result<Self, Error> {
        let (local, domain) = addr.trim().rsplit_once('@').ok_or(Error::BadHandle)?;
        if !domain.eq_ignore_ascii_case(PERSON_DOMAIN) {
            return Err(Error::BadHandle);
        }
        Self::parse(local)
    }

    /// The handle as text.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// The name part, without the suffix.
    #[must_use]
    pub fn name(&self) -> &str {
        &self.0[..self.0.len() - SUFFIX_LEN - 1]
    }

    /// The six-digit suffix.
    #[must_use]
    pub fn suffix(&self) -> u32 {
        self.0[self.0.len() - SUFFIX_LEN..].parse().unwrap_or(0)
    }

    /// The person's address, `<handle>@user.aegis.mesh`.
    #[must_use]
    pub fn address(&self) -> String {
        let mut s = self.0.clone();
        s.push('@');
        s.push_str(PERSON_DOMAIN);
        s
    }
}

fn valid_name(name: &str) -> bool {
    let b = name.as_bytes();
    !b.is_empty()
        && b.first().is_some_and(u8::is_ascii_alphanumeric)
        && b.last().is_some_and(u8::is_ascii_alphanumeric)
        && b.iter()
            .all(|c| c.is_ascii_alphanumeric() || *c == b'-' || *c == b'.')
        && !b
            .windows(2)
            .any(|w| !w[0].is_ascii_alphanumeric() && !w[1].is_ascii_alphanumeric())
}

impl fmt::Display for Handle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_and_address() {
        let h = Handle::parse("JaneSmith-123456").unwrap();
        assert_eq!(h.as_str(), "janesmith-123456");
        assert_eq!(h.name(), "janesmith");
        assert_eq!(h.suffix(), 123_456);
        assert_eq!(h.address(), "janesmith-123456@user.aegis.mesh");
        assert_eq!(
            Handle::parse_address("janesmith-123456@USER.aegis.mesh").unwrap(),
            h
        );
        assert_eq!(
            Handle::new("blue-heron", 48_213).unwrap().as_str(),
            "blue-heron-048213"
        );
    }

    #[test]
    fn rejects_bad_handles() {
        for bad in [
            "janesmith-12345",
            "janesmith123456",
            "-123456",
            "jane smith-123456",
            "jane--smith-123456",
            "jane.-smith-123456",
            "-jane-123456",
            "jöne-123456",
            "a-very-long-name-part-that-is-too-long-123456",
        ] {
            assert_eq!(Handle::parse(bad), Err(Error::BadHandle), "{bad}");
        }
        assert!(Handle::parse_address("janesmith-123456@aegis.mesh").is_err());
        assert!(Handle::parse_address("janesmith-123456@user.aegis.manet").is_err());
        assert!(Handle::new("jane", 1_000_000).is_err());
    }

    #[test]
    fn random_suffix_rejects_biased_values() {
        let mut vals = [u32::MAX, 4_294_000_000, 7_123_456].into_iter();
        let h = Handle::with_random_suffix("jane", || vals.next().unwrap()).unwrap();
        assert_eq!(h.suffix(), 123_456);
    }
}
