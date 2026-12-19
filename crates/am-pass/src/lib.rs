//! # am-pass
//!
//! Prints **boarding passes**: one single-sided A4 or A5 page that, with a short
//! password, signs a person in at any AegisMANET node, so they need not type their
//! handle and archive passphrase.
//!
//! A pass is a paper device (see `am_identity::pass`): a device key certified by the
//! person's root, sealed under the password, in one QR code. It never holds the root
//! key. Printing a pass re-signs the person's identity document to list it (and to drop
//! any earlier pass), so the program writes the `.aegis` archive back.
//!
//! The pass also carries the person's identity document, so a node that has never seen
//! them signs them in offline: in the node's web page, scan it into the name field with
//! a USB barcode scanner (or with the camera button where the browser allows it), then
//! type the password.
//!
//! The page also carries four cut-off strips with only the person's address and its QR
//! code, to give to family or a help desk.
//!
//! Text is in the PDF standard fonts, except a full name outside Latin-1 (Cyrillic,
//! Arabic, Devanagari, Chinese, …): that is shaped in fonts installed on the computer, or
//! given with `--font`, and embedded as a subset (see [`text`]). If no font has all its
//! characters, the name prints with `?` for the missing ones and `print` says so.

#![forbid(unsafe_code)]

pub mod pdf;
pub mod sheet;
pub mod text;

use am_identity::archive::{self, Contents, KdfParams, ReadPolicy};
use am_identity::pass::{self, Pass};
use am_identity::{fingerprint, Minutes, RecoveryCard};

pub use sheet::Paper;

/// Least zxcvbn guess count, as log10, for a pass password: about 33 bits. Every
/// guess costs an Argon2id run at 256 MiB, but the paper can be photographed and
/// guessed offline, so a PIN or a common word is refused.
pub const MIN_GUESSES_LOG10: f64 = 10.0;

/// Why a pass could not be made.
#[derive(Debug)]
pub enum PassError {
    /// From the identity layer (wrong password, damaged archive, no free device slot …).
    Identity(am_identity::Error),
    /// The pass password is too easy to guess.
    WeakPassword {
        /// zxcvbn's feedback, if any.
        hint: Option<String>,
    },
    /// QR encoding failed.
    Qr,
}

impl std::fmt::Display for PassError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Identity(e) => write!(f, "{e}"),
            Self::WeakPassword { hint } => {
                f.write_str(
                    "that password is too easy to guess for a printed pass, which anyone \
                     holding the paper can try offline; use --new-password to choose a \
                     longer one for the pass",
                )?;
                if let Some(h) = hint {
                    write!(f, " ({h})")?;
                }
                Ok(())
            }
            Self::Qr => f.write_str("the pass does not fit in a QR code"),
        }
    }
}

impl std::error::Error for PassError {}

impl From<am_identity::Error> for PassError {
    fn from(e: am_identity::Error) -> Self {
        Self::Identity(e)
    }
}

/// Check a pass password's strength. `context` is words an attacker would try first
/// (the handle's name part, the full name).
///
/// # Errors
/// [`PassError::WeakPassword`].
pub fn check_strength(password: &str, context: &[&str]) -> Result<(), PassError> {
    let e = zxcvbn::zxcvbn(password, context);
    if e.guesses_log10() >= MIN_GUESSES_LOG10 {
        return Ok(());
    }
    let hint = e.feedback().and_then(|f| {
        f.warning()
            .map(|w| w.to_string())
            .or_else(|| f.suggestions().first().map(ToString::to_string))
    });
    Err(PassError::WeakPassword { hint })
}

/// An opened archive and how it was sealed, so it can be written back the same way.
pub struct Opened {
    /// What it holds.
    pub contents: Contents,
    /// Its password.
    pub password: Vec<u8>,
    /// Whether it needs the recovery card.
    pub card_factor: bool,
    /// Its key derivation parameters.
    pub params: KdfParams,
}

impl Opened {
    /// Open archive bytes.
    ///
    /// # Errors
    /// As [`archive::open`].
    pub fn open(
        bytes: &[u8],
        password: &[u8],
        card: Option<&RecoveryCard>,
    ) -> Result<Self, PassError> {
        let info = archive::header_info(bytes)?;
        let contents = archive::open(bytes, password, card, &ReadPolicy::default())?;
        Ok(Self {
            contents,
            password: password.to_vec(),
            card_factor: info.needs_card,
            params: info.params,
        })
    }

    /// Seal it again, under the same password, card factor and parameters.
    ///
    /// # Errors
    /// As [`archive::seal`].
    pub fn seal(&self) -> Result<Vec<u8>, PassError> {
        Ok(archive::seal(
            &self.contents,
            &self.password,
            self.card_factor,
            self.params,
        )?)
    }
}

/// What [`print`] makes.
pub struct Printed {
    /// The pass.
    pub pass: Pass,
    /// The page.
    pub pdf: Vec<u8>,
    /// The full name needed a font that has none of some of its characters, and prints
    /// with `?` for them.
    pub name_incomplete: bool,
}

/// Issue a pass from an opened archive and lay out its page. `pass_password` is the
/// archive's own password unless the person chose another for the pass; it must pass
/// [`check_strength`]. The archive's identity document is updated in place: seal and
/// write it back afterwards.
///
/// # Errors
/// [`PassError::WeakPassword`], or an identity error from issuing the pass.
#[allow(clippy::too_many_arguments)]
pub fn print(
    opened: &mut Opened,
    pass_password: &str,
    name: Option<&str>,
    now: Minutes,
    lifetime: Minutes,
    params: KdfParams,
    paper: Paper,
    fonts: Option<&text::FontSet>,
) -> Result<Printed, PassError> {
    let handle = opened.contents.identity.handle().clone();
    let mut context = vec![handle.name(), handle.as_str()];
    context.extend(name.into_iter().flat_map(str::split_whitespace));
    check_strength(pass_password, &context)?;
    let pass = pass::issue(
        &mut opened.contents,
        pass_password.as_bytes(),
        now,
        lifetime,
        params,
    )?;
    let address = handle.address();
    let fp = fingerprint(&opened.contents.identity.identity_id());
    let id = pass.id();
    let text = pass.to_text();
    let issued = sheet::date(pass.cert().not_before());
    let until = sheet::date(pass.cert().not_after());
    let name = name.map(str::trim).filter(|n| !n.is_empty());
    let needs_font = name.is_some_and(|n| !text::standard_fonts_suffice(n));
    let shaped = name
        .filter(|_| needs_font)
        .and_then(|n| text::shape(fonts?, n));
    let pdf = sheet::render(
        &sheet::Sheet {
            pass_text: &text,
            name,
            shaped_name: shaped.as_ref(),
            address: &address,
            fingerprint: &fp,
            pass_id: &id,
            issued: &issued,
            valid_until: &until,
        },
        paper,
    )
    .map_err(|_| PassError::Qr)?;
    Ok(Printed {
        pass,
        pdf,
        name_incomplete: needs_font && shaped.is_none(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const FAST: KdfParams = KdfParams {
        m_kib: 64,
        t: 1,
        p: 1,
    };
    const NOW: Minutes = 29_000_000;

    #[test]
    fn strength() {
        assert!(check_strength("1234", &[]).is_err());
        assert!(check_strength("password1", &[]).is_err());
        assert!(check_strength("ana.lopez2026", &["ana.lopez"]).is_err());
        assert!(check_strength("tulip-ferry-orbit-42", &[]).is_ok());
    }

    #[test]
    fn print_updates_the_archive_and_the_pass_opens() {
        let (c, _) = Contents::create("ana.lopez", NOW).unwrap();
        let bytes = archive::seal(&c, b"archive words here", false, KdfParams::LOW_MEMORY).unwrap();
        let mut o = Opened::open(&bytes, b"archive words here", None).unwrap();
        let v = o.contents.identity.version();
        assert!(matches!(
            print(&mut o, "1234", None, NOW, 60, FAST, Paper::A4, None),
            Err(PassError::WeakPassword { .. })
        ));
        assert_eq!(o.contents.identity.version(), v);
        let out = print(
            &mut o,
            "tulip-ferry-orbit-42",
            Some("Ana López"),
            NOW,
            am_identity::PASS_CERT_LIFETIME,
            FAST,
            Paper::A5,
            None,
        )
        .unwrap();
        assert!(out.pdf.starts_with(b"%PDF-1.4"));
        assert!(out.pdf.len() < 200_000, "{}", out.pdf.len());
        let back = Opened::open(&o.seal().unwrap(), b"archive words here", None).unwrap();
        assert_eq!(back.contents.identity.version(), v + 1);
        assert_eq!(pass::passes(&back.contents.identity), vec![out.pass.cert()]);
        let scanned = Pass::from_text(&out.pass.to_text()).unwrap();
        let lax = ReadPolicy {
            min_m_kib: 8,
            min_t: 1,
            ..ReadPolicy::default()
        };
        let signer = scanned.open(b"tulip-ferry-orbit-42", &lax).unwrap();
        back.contents
            .identity
            .check_device(signer.cert(), NOW + 1)
            .unwrap();
    }

    #[test]
    fn a_new_password_reseals_the_archive_and_keeps_its_passes() {
        let (c, _) = Contents::create("ana.lopez", NOW).unwrap();
        let bytes = archive::seal(&c, b"archive words here", false, KdfParams::LOW_MEMORY).unwrap();
        let mut o = Opened::open(&bytes, b"archive words here", None).unwrap();
        print(
            &mut o,
            "tulip-ferry-orbit-42",
            None,
            NOW,
            60,
            FAST,
            Paper::A4,
            None,
        )
        .unwrap();
        let before = o.contents.identity.clone();
        o.password = b"harbour-quince-lantern-9".to_vec();
        let sealed = o.seal().unwrap();
        assert!(Opened::open(&sealed, b"archive words here", None).is_err());
        let back = Opened::open(&sealed, b"harbour-quince-lantern-9", None).unwrap();
        assert_eq!(back.contents.identity, before);
        assert_eq!(back.params, o.params);
    }
}
