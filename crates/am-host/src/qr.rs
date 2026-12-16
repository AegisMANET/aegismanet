//! QR codes for showing a person's address on screen.

use serde::Serialize;

/// A QR code as a square of modules, for a page to draw.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct QrMatrix {
    /// Modules per side (no quiet zone: leave four modules of margin when drawing).
    pub size: u32,
    /// One string per row, `1` for a dark module and `0` for a light one.
    pub rows: Vec<String>,
}

/// Encode `text` at error-correction level M.
///
/// # Errors
/// The text does not fit in a QR code (about 2,300 characters).
pub fn encode(text: &str) -> Result<QrMatrix, crate::HostError> {
    let qr = qrcodegen::QrCode::encode_text(text, qrcodegen::QrCodeEcc::Medium)
        .map_err(|_| crate::HostError::Refused("too long for a QR code".into()))?;
    let n = qr.size();
    let rows = (0..n)
        .map(|y| {
            (0..n)
                .map(|x| if qr.get_module(x, y) { '1' } else { '0' })
                .collect()
        })
        .collect();
    Ok(QrMatrix {
        size: n.unsigned_abs(),
        rows,
    })
}

#[cfg(test)]
mod tests {
    #[test]
    fn address_fits_a_small_code() {
        let q = super::encode("mcalsyn-042817@user.aegis.mesh").unwrap();
        // Version 3 (29 modules) holds 30 characters at level M in byte mode.
        assert!(q.size <= 33, "{}", q.size);
        assert_eq!(q.rows.len() as u32, q.size);
        // Finder pattern in the top-left corner.
        assert!(q.rows[0].starts_with("1111111"));
    }
}
