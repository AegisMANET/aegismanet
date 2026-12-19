//! The boarding pass page. Drawn on A4 (595 x 842 pt); A5 is the same drawing scaled
//! by 1/sqrt 2, which is exactly the ratio between the two sizes.
//!
//! Top: title, name and address. Middle: the sign-in QR code beside the fingerprint,
//! pass id, dates and how to use it. Then a warning box. Bottom: four address strips
//! behind dashed cut lines, to give to family or a reunification desk. The strips carry
//! nothing secret.

use qrcodegen::{QrCode, QrCodeEcc};

use crate::pdf::{Font, Page};

/// Paper size.
#[derive(Debug, Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
pub enum Paper {
    /// 210 x 297 mm.
    A4,
    /// 148 x 210 mm.
    A5,
}

/// Address strips at the bottom of the page.
pub const STRIPS: usize = 4;

/// What goes on the page.
pub struct Sheet<'a> {
    /// The pass in text form (the sign-in QR code).
    pub pass_text: &'a str,
    /// The person's full name, if they gave one.
    pub name: Option<&'a str>,
    /// The name shaped in embedded fonts, when the standard fonts cannot print it (see
    /// [`crate::text`]).
    pub shaped_name: Option<&'a crate::text::Line>,
    /// `handle@user.aegis.mesh`.
    pub address: &'a str,
    /// Identity fingerprint.
    pub fingerprint: &'a str,
    /// Pass id.
    pub pass_id: &'a str,
    /// Issue date, `YYYY-MM-DD`.
    pub issued: &'a str,
    /// Last valid date, `YYYY-MM-DD`.
    pub valid_until: &'a str,
}

const W: f32 = 595.0;
const M: f32 = 40.0;

/// Cut `text` to fit `width` points, with an ellipsis.
fn fit(font: Font, size: f32, width: f32, text: &str) -> String {
    if font.width(text, size) <= width {
        return text.to_string();
    }
    let mut s: String = text.to_string();
    while !s.is_empty() && font.width(&s, size) + font.width("...", size) > width {
        s.pop();
    }
    s.push_str("...");
    s
}

/// The person's name at (`x`, `y`): shaped in embedded fonts when it has them, made
/// smaller to fit `width`; otherwise in the standard bold font, cut to fit.
fn name_at(p: &mut Page, sheet: &Sheet<'_>, name: &str, size: f32, x: f32, y: f32, width: f32) {
    match sheet.shaped_name {
        Some(line) => {
            let w = line.width(size);
            let size = if w > width { size * width / w } else { size };
            p.line_of(line, size, x, y);
        }
        None => p.text(
            Font::SansBold,
            size,
            x,
            y,
            &fit(Font::SansBold, size, width, name),
        ),
    }
}

/// The PDF.
///
/// # Errors
/// A text too long for a QR code (a pass is far below the limit).
pub fn render(sheet: &Sheet<'_>, paper: Paper) -> Result<Vec<u8>, qrcodegen::DataTooLong> {
    let pass_qr = QrCode::encode_text(sheet.pass_text, QrCodeEcc::Medium)?;
    let addr_qr = QrCode::encode_text(sheet.address, QrCodeEcc::Medium)?;
    let mut p = Page::default();
    let inner = W - 2.0 * M;

    // Title and who.
    p.gray(0.0);
    p.text(Font::SansBold, 24.0, M, 790.0, "AegisMANET boarding pass");
    p.line(M, 778.0, W - M, 778.0, 1.0, false);
    let mut y = 750.0;
    if let Some(name) = sheet.name.filter(|n| !n.trim().is_empty()) {
        name_at(&mut p, sheet, name, 18.0, M, y, inner);
        y -= 22.0;
    }
    p.text(
        Font::MonoBold,
        13.0,
        M,
        y,
        &fit(Font::MonoBold, 13.0, inner, sheet.address),
    );

    // The sign-in code, and the facts beside it.
    let qr_size = 210.0;
    let qr_top = 712.0;
    p.qr(&pass_qr, M - 8.0, qr_top - qr_size, qr_size);
    let x = M + qr_size + 12.0;
    let col = W - M - x;
    p.gray(0.0);
    p.text(Font::SansBold, 13.0, x, 690.0, "To sign in");
    let steps = [
        "1. Scan this code at any AegisMANET node.",
        "2. Type your password.",
        "No connection to the internet is needed.",
    ];
    for (i, s) in steps.iter().enumerate() {
        p.text(
            Font::Sans,
            11.0,
            x,
            672.0 - 15.0 * i as f32,
            &fit(Font::Sans, 11.0, col, s),
        );
    }
    let facts = [
        ("Identity fingerprint", sheet.fingerprint, true),
        ("Pass id", sheet.pass_id, true),
        ("Issued", sheet.issued, false),
        ("Valid until", sheet.valid_until, false),
    ];
    let mut fy = 612.0;
    for (label, value, mono) in facts {
        p.gray(0.35);
        p.text(Font::Sans, 9.0, x, fy, label);
        p.gray(0.0);
        let (f, s) = if mono {
            (Font::Mono, 10.0)
        } else {
            (Font::SansBold, 12.0)
        };
        p.text(f, s, x, fy - 13.0, &fit(f, s, col, value));
        fy -= 30.0;
    }

    // Warning.
    let box_top = 488.0;
    let box_h = 92.0;
    p.gray(0.0);
    p.stroke_rect(M, box_top - box_h, inner, box_h, 1.5);
    p.text(
        Font::SansBold,
        12.0,
        M + 10.0,
        box_top - 18.0,
        "Keep this page like a key.",
    );
    let warn = [
        "Never write your password on it. With this page and your password, anyone can",
        "read your new mail and send as you until the pass expires or is revoked.",
        "If it is lost: sign in with your .aegis file, your phone or your recovery card and",
        "revoke this pass, or ask at a help desk. Printing a new pass revokes this one.",
    ];
    for (i, s) in warn.iter().enumerate() {
        p.text(
            Font::Sans,
            10.0,
            M + 10.0,
            box_top - 36.0 - 13.0 * i as f32,
            &fit(Font::Sans, 10.0, inner - 20.0, s),
        );
    }

    // Address strips to cut off and give away.
    let strips_top = 380.0;
    let strip_h = (strips_top - 30.0) / STRIPS as f32;
    p.gray(0.45);
    p.text(
        Font::Sans,
        8.0,
        M,
        strips_top + 6.0,
        "Cut along the dashed lines. These strips hold only your address: give them to family or a help desk.",
    );
    for i in 0..STRIPS {
        let top = strips_top - strip_h * i as f32;
        let bottom = top - strip_h;
        p.gray(0.45);
        p.line(M - 20.0, top, W - M + 20.0, top, 0.6, true);
        let q = strip_h - 14.0;
        p.qr(&addr_qr, M - 4.0, bottom + 7.0, q);
        let tx = M + q + 6.0;
        let tw = W - M - tx;
        p.gray(0.35);
        p.text(
            Font::Sans,
            9.0,
            tx,
            top - 20.0,
            "Write to me over AegisMANET:",
        );
        p.gray(0.0);
        let mut ty = top - 38.0;
        if let Some(name) = sheet.name.filter(|n| !n.trim().is_empty()) {
            name_at(&mut p, sheet, name, 13.0, tx, ty, tw);
            ty -= 16.0;
        }
        p.text(
            Font::MonoBold,
            11.0,
            tx,
            ty,
            &fit(Font::MonoBold, 11.0, tw, sheet.address),
        );
        p.gray(0.35);
        p.text(
            Font::Mono,
            8.0,
            tx,
            ty - 13.0,
            &format!("Fingerprint {}", sheet.fingerprint),
        );
    }
    p.gray(0.45);
    p.line(M - 20.0, 30.0, W - M + 20.0, 30.0, 0.6, true);

    Ok(match paper {
        Paper::A4 => p.finish(W, 842.0, 1.0),
        Paper::A5 => p.finish(419.53, 595.28, std::f32::consts::FRAC_1_SQRT_2),
    })
}

/// `YYYY-MM-DD` (UTC) for unix minutes.
#[must_use]
pub fn date(minutes: u32) -> String {
    // Howard Hinnant's civil-from-days.
    let z = i64::from(minutes / (24 * 60)) + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!("{y:04}-{m:02}-{d:02}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dates() {
        assert_eq!(date(0), "1970-01-01");
        // 2026-12-18 00:00 UTC is day 20_805.
        assert_eq!(date(20_805 * 1_440), "2026-12-18");
        assert_eq!(date(20_805 * 1_440 + 1_439), "2026-12-18");
        // 2028-02-29 is day 21_243.
        assert_eq!(date(21_243 * 1_440), "2028-02-29");
    }

    #[test]
    fn fit_cuts_long_text() {
        assert_eq!(fit(Font::Mono, 10.0, 60.5, "0123456789"), "0123456789");
        assert_eq!(fit(Font::Mono, 10.0, 60.5, "0123456789x"), "0123456...");
    }
}
