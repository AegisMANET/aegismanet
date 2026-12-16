//! QR codes, so a person can show their address for someone to scan.

use crate::PhoneError;

/// A QR code as a square of modules. The app draws each dark module as a black square
/// and leaves four modules of white margin around it.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct QrCode {
    /// Modules per side.
    pub size: u32,
    /// `size * size` entries, row by row: 1 for dark, 0 for light.
    pub modules: Vec<u8>,
}

/// Encode `text` (a person address, say) at error-correction level M.
///
/// # Errors
/// [`PhoneError::TooLarge`] if the text does not fit in a QR code.
#[uniffi::export]
pub fn qr_code(text: String) -> Result<QrCode, PhoneError> {
    let qr = qrcodegen::QrCode::encode_text(&text, qrcodegen::QrCodeEcc::Medium)
        .map_err(|_| PhoneError::TooLarge { limit: 2331 })?;
    let n = qr.size();
    let mut modules = Vec::with_capacity(n.unsigned_abs() as usize * n.unsigned_abs() as usize);
    for y in 0..n {
        for x in 0..n {
            modules.push(u8::from(qr.get_module(x, y)));
        }
    }
    Ok(QrCode {
        size: n.unsigned_abs(),
        modules,
    })
}

#[cfg(test)]
mod tests {
    #[test]
    fn address_code() {
        let q = super::qr_code("ana.lopez-042817@user.aegis.mesh".into()).unwrap();
        assert_eq!(q.modules.len(), (q.size * q.size) as usize);
        // The top-left finder pattern starts with seven dark modules.
        assert!(q.modules[..7].iter().all(|&m| m == 1));
    }
}
