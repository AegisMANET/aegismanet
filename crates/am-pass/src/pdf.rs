//! A one-page PDF writer: the PDF standard fonts (nothing embedded), filled rectangles
//! and lines. Enough for a boarding pass, with no dependency.
//!
//! Text uses WinAnsiEncoding, so characters outside Latin-1 print as `?`. Handles and
//! addresses are ASCII; only a full name can be affected (see the crate docs).

use std::fmt::Write as _;

/// The fonts a page can use: the four PDF standard fonts the layout needs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Font {
    /// Helvetica.
    Sans,
    /// Helvetica-Bold.
    SansBold,
    /// Courier.
    Mono,
    /// Courier-Bold.
    MonoBold,
}

impl Font {
    fn name(self) -> &'static str {
        match self {
            Self::Sans => "F1",
            Self::SansBold => "F2",
            Self::Mono => "F3",
            Self::MonoBold => "F4",
        }
    }

    /// Approximate advance width of `text` at `size` points: exact for Courier, an
    /// average for Helvetica (good enough to keep lines inside a box).
    pub fn width(self, text: &str, size: f32) -> f32 {
        let per = match self {
            Self::Mono | Self::MonoBold => 0.6,
            Self::Sans => 0.52,
            Self::SansBold => 0.56,
        };
        text.chars().count() as f32 * per * size
    }
}

/// Page content, in PDF points (1/72 inch), origin at the bottom left.
#[derive(Default)]
pub struct Page {
    ops: Vec<u8>,
}

fn esc(text: &str) -> Vec<u8> {
    let mut v = Vec::with_capacity(text.len() + 2);
    v.push(b'(');
    for c in text.chars() {
        let b = match u32::from(c) {
            0x20..=0x7e => c as u8,
            // Latin-1 letters and signs are the same bytes in WinAnsiEncoding.
            0xa0..=0xff => u32::from(c) as u8,
            _ => b'?',
        };
        if matches!(b, b'(' | b')' | b'\\') {
            v.push(b'\\');
        }
        v.push(b);
    }
    v.push(b')');
    v
}

impl Page {
    fn op(&mut self, s: &str) {
        self.ops.extend_from_slice(s.as_bytes());
        self.ops.push(b'\n');
    }

    /// Fill and stroke grey level, 0 black to 1 white.
    pub fn gray(&mut self, g: f32) {
        self.op(&format!("{g:.2} g {g:.2} G"));
    }

    /// Text with its baseline starting at (`x`, `y`).
    pub fn text(&mut self, font: Font, size: f32, x: f32, y: f32, text: &str) {
        self.op(&format!(
            "BT /{} {size:.1} Tf {x:.2} {y:.2} Td",
            font.name()
        ));
        self.ops.extend_from_slice(&esc(text));
        self.op(" Tj ET");
    }

    /// A filled rectangle.
    pub fn fill_rect(&mut self, x: f32, y: f32, w: f32, h: f32) {
        self.op(&format!("{x:.3} {y:.3} {w:.3} {h:.3} re f"));
    }

    /// A rectangle outline.
    pub fn stroke_rect(&mut self, x: f32, y: f32, w: f32, h: f32, width: f32) {
        self.op(&format!(
            "[] 0 d {width:.2} w {x:.2} {y:.2} {w:.2} {h:.2} re S"
        ));
    }

    /// A straight line, dashed when `dash` is set.
    pub fn line(&mut self, x0: f32, y0: f32, x1: f32, y1: f32, width: f32, dash: bool) {
        let d = if dash { "[4 3] 0 d" } else { "[] 0 d" };
        self.op(&format!(
            "{d} {width:.2} w {x0:.2} {y0:.2} m {x1:.2} {y1:.2} l S"
        ));
    }

    /// A QR code with its bottom-left corner at (`x`, `y`) and `size` points per side,
    /// quiet zone included (four modules on each side).
    pub fn qr(&mut self, qr: &qrcodegen::QrCode, x: f32, y: f32, size: f32) {
        let n = qr.size();
        let m = size / (n + 8) as f32;
        self.gray(0.0);
        for row in 0..n {
            // One rectangle per run of dark modules keeps the file small.
            let mut col = 0;
            while col < n {
                if qr.get_module(col, row) {
                    let start = col;
                    while col < n && qr.get_module(col, row) {
                        col += 1;
                    }
                    let px = x + (start + 4) as f32 * m;
                    let py = y + size - (row + 5) as f32 * m;
                    self.fill_rect(px, py, (col - start) as f32 * m, m);
                } else {
                    col += 1;
                }
            }
        }
    }

    /// The finished document: one page of `width` by `height` points, whose content was
    /// drawn for a page `scale` times larger (A5 is A4 at 1/sqrt 2).
    #[must_use]
    pub fn finish(self, width: f32, height: f32, scale: f32) -> Vec<u8> {
        let mut content = format!("q {scale:.5} 0 0 {scale:.5} 0 0 cm\n").into_bytes();
        content.extend_from_slice(&self.ops);
        content.extend_from_slice(b"Q\n");

        let font = |base: &str| {
            format!(
                "<< /Type /Font /Subtype /Type1 /BaseFont /{base} /Encoding /WinAnsiEncoding >>"
            )
            .into_bytes()
        };
        let mut objs: Vec<Vec<u8>> = vec![
            b"<< /Type /Catalog /Pages 2 0 R >>".to_vec(),
            b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>".to_vec(),
            format!(
                "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 {width:.2} {height:.2}] \
                 /Resources << /Font << /F1 5 0 R /F2 6 0 R /F3 7 0 R /F4 8 0 R >> >> \
                 /Contents 4 0 R >>"
            )
            .into_bytes(),
        ];
        let mut stream = format!("<< /Length {} >>\nstream\n", content.len()).into_bytes();
        stream.extend_from_slice(&content);
        stream.extend_from_slice(b"endstream");
        objs.push(stream);
        for base in ["Helvetica", "Helvetica-Bold", "Courier", "Courier-Bold"] {
            objs.push(font(base));
        }

        let mut out = b"%PDF-1.4\n%\xe2\xe3\xcf\xd3\n".to_vec();
        let mut offsets = Vec::with_capacity(objs.len());
        for (i, o) in objs.iter().enumerate() {
            offsets.push(out.len());
            out.extend_from_slice(format!("{} 0 obj\n", i + 1).as_bytes());
            out.extend_from_slice(o);
            out.extend_from_slice(b"\nendobj\n");
        }
        let xref = out.len();
        let mut x = format!("xref\n0 {}\n0000000000 65535 f \n", objs.len() + 1);
        for off in offsets {
            let _ = writeln!(x, "{off:010} 00000 n ");
        }
        let _ = write!(
            x,
            "trailer\n<< /Size {} /Root 1 0 R >>\nstartxref\n{xref}\n%%EOF\n",
            objs.len() + 1
        );
        out.extend_from_slice(x.as_bytes());
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn escapes_and_maps_to_winansi() {
        assert_eq!(esc("a(b)c\\"), b"(a\\(b\\)c\\\\)".to_vec());
        assert_eq!(esc("López"), b"(L\xf3pez)".to_vec());
        assert_eq!(esc("Ана"), b"(???)".to_vec());
    }

    #[test]
    fn xref_offsets_point_at_objects() {
        let mut p = Page::default();
        p.text(Font::Sans, 12.0, 10.0, 10.0, "hi");
        let pdf = p.finish(100.0, 100.0, 1.0);
        assert!(pdf.starts_with(b"%PDF-1.4"));
        let find = |hay: &[u8], needle: &[u8]| {
            hay.windows(needle.len())
                .rposition(|w| w == needle)
                .unwrap()
        };
        let sx = find(&pdf, b"startxref\n") + 10;
        let tail = std::str::from_utf8(&pdf[sx..]).unwrap();
        let xref_at: usize = tail.lines().next().unwrap().parse().unwrap();
        let table = std::str::from_utf8(&pdf[xref_at..]).unwrap();
        assert!(table.starts_with("xref"));
        for (i, line) in table.lines().skip(3).take(8).enumerate() {
            let off: usize = line[..10].parse().unwrap();
            assert!(
                pdf[off..].starts_with(format!("{} 0 obj", i + 1).as_bytes()),
                "object {}",
                i + 1
            );
        }
    }
}
