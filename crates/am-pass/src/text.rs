//! Text in any script: fonts found on this computer (or given with `--font`), shaped
//! with HarfRust so Arabic joins and Indic scripts form their clusters, laid out in
//! visual order with the Unicode bidirectional algorithm, and embedded in the PDF as a
//! subset (see [`crate::pdf::Page::embed`]).
//!
//! Only names need this: everything else on the page is ASCII and uses the PDF
//! standard fonts. Nothing is bundled; the fonts are the computer's own, and only the
//! glyphs a name uses go into the PDF.

use std::sync::Arc;

/// One font face, loaded.
#[derive(Clone)]
pub struct Face {
    /// The font file.
    pub data: Arc<Vec<u8>>,
    /// Face index within a collection.
    pub index: u32,
    /// Family name, for the PDF and messages.
    pub name: String,
}

impl std::fmt::Debug for Face {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Face({} #{})", self.name, self.index)
    }
}

/// Families tried first, in order, when they are installed: common sans faces of
/// macOS, Windows and Linux with wide coverage. Any other installed face that has the
/// glyph comes after.
const PREFERRED: &[&str] = &[
    "Noto Sans",
    "Arial",
    "Helvetica Neue",
    "Helvetica",
    "Segoe UI",
    "DejaVu Sans",
    "Liberation Sans",
    "Noto Sans Arabic",
    "Noto Naskh Arabic",
    "Geeza Pro",
    "Noto Sans Hebrew",
    "Noto Sans Devanagari",
    "Kohinoor Devanagari",
    "Noto Sans Bengali",
    "Noto Sans Thai",
    "Thonburi",
    "Noto Sans Ethiopic",
    "Kefa",
    "Noto Sans CJK SC",
    "Noto Sans SC",
    "PingFang SC",
    "Hiragino Sans",
    "Apple SD Gothic Neo",
    "Microsoft YaHei",
    "Arial Unicode MS",
];

/// Where glyphs come from: a fallback chain of faces.
pub struct FontSet {
    db: fontdb::Database,
    // Faces in the order they are tried: the caller's own files, then the preferred
    // families, then everything else installed.
    order: Vec<fontdb::ID>,
    loaded: std::cell::RefCell<std::collections::HashMap<fontdb::ID, Face>>,
}

impl std::fmt::Debug for FontSet {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "FontSet({} faces)", self.order.len())
    }
}

fn usable(data: &[u8], index: u32) -> bool {
    let Ok(f) = skrifa::FontRef::from_index(data, index) else {
        return false;
    };
    let has = |t: &[u8; 4]| f.table_data(skrifa::Tag::new(t)).is_some();
    // Outlines we can embed; no colour-bitmap-only faces (emoji).
    (has(b"glyf") || has(b"CFF ")) && !has(b"CBDT") && !has(b"sbix")
}

impl FontSet {
    /// The fonts in `files` (tried first), then the fonts installed on this computer,
    /// bold faces before regular where a family has both (the name is printed bold).
    #[must_use]
    pub fn new(files: &[std::path::PathBuf], system: bool) -> Self {
        let mut db = fontdb::Database::new();
        let mut own = Vec::new();
        for f in files {
            let before: std::collections::HashSet<_> = db.faces().map(|f| f.id).collect();
            if let Err(e) = db.load_font_file(f) {
                eprintln!("am-pass: font {}: {e}", f.display());
            }
            own.extend(db.faces().map(|f| f.id).filter(|id| !before.contains(id)));
        }
        if system {
            db.load_system_fonts();
        }
        let family = |i: &fontdb::FaceInfo| {
            i.families
                .first()
                .map(|(n, _)| n.clone())
                .unwrap_or_default()
        };
        let rank = |i: &fontdb::FaceInfo| {
            let fam = family(i);
            let pref = PREFERRED
                .iter()
                .position(|p| p.eq_ignore_ascii_case(&fam))
                .unwrap_or(PREFERRED.len());
            let style = usize::from(i.style != fontdb::Style::Normal);
            // Bold first, then regular, then the rest by distance from bold.
            let weight = (i32::from(i.weight.0) - 700).unsigned_abs();
            (pref, style, weight, fam)
        };
        let mut rest: Vec<&fontdb::FaceInfo> = db
            .faces()
            .filter(|i| !own.contains(&i.id))
            .filter(|i| !family(i).to_ascii_lowercase().contains("emoji"))
            .collect();
        rest.sort_by_key(|i| rank(i));
        let order = own.into_iter().chain(rest.iter().map(|i| i.id)).collect();
        Self {
            db,
            order,
            loaded: std::cell::RefCell::default(),
        }
    }

    fn face(&self, id: fontdb::ID) -> Option<Face> {
        if let Some(f) = self.loaded.borrow().get(&id) {
            return Some(f.clone());
        }
        let name = self
            .db
            .face(id)?
            .families
            .first()
            .map(|(n, _)| n.clone())
            .unwrap_or_default();
        let face = self.db.with_face_data(id, |data, index| {
            usable(data, index).then(|| Face {
                data: Arc::new(data.to_vec()),
                index,
                name,
            })
        })??;
        self.loaded.borrow_mut().insert(id, face.clone());
        Some(face)
    }

    fn covers(&self, id: fontdb::ID, text: &str) -> bool {
        self.db
            .with_face_data(id, |data, index| {
                use skrifa::MetadataProvider as _;
                let Ok(f) = skrifa::FontRef::from_index(data, index) else {
                    return false;
                };
                let map = f.charmap();
                text.chars()
                    .filter(|c| !c.is_whitespace() && !is_mark_or_control(*c))
                    .all(|c| map.map(c).is_some())
            })
            .unwrap_or(false)
    }

    /// The first face that has every character of `text`, if any.
    fn for_text(&self, text: &str) -> Option<Face> {
        self.order
            .iter()
            .find(|id| self.covers(**id, text) && self.face(**id).is_some())
            .and_then(|id| self.face(*id))
    }
}

fn is_mark_or_control(c: char) -> bool {
    // Joiners and direction marks need no glyph of their own.
    matches!(c, '\u{200b}'..='\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
}

/// One positioned glyph, in font units of its face.
#[derive(Debug, Clone, PartialEq)]
pub struct Glyph {
    /// Glyph id in the face.
    pub id: u16,
    /// Advance.
    pub advance: i32,
    /// Offsets.
    pub dx: i32,
    /// Offsets.
    pub dy: i32,
    /// The text this glyph starts, for copy and search in the PDF (empty when it
    /// continues a cluster).
    pub text: String,
}

/// A run of glyphs from one face, in visual order.
#[derive(Debug, Clone)]
pub struct Run {
    /// The face.
    pub face: Face,
    /// Units per em of the face.
    pub upem: u16,
    /// Glyphs, left to right.
    pub glyphs: Vec<Glyph>,
}

impl Run {
    /// Width at `size` points.
    #[must_use]
    pub fn width(&self, size: f32) -> f32 {
        let units: i32 = self.glyphs.iter().map(|g| g.advance).sum();
        units as f32 * size / f32::from(self.upem)
    }
}

/// A line of text shaped for printing, left to right.
#[derive(Debug, Clone)]
pub struct Line {
    /// Runs, left to right.
    pub runs: Vec<Run>,
    /// The text in reading order, for copying and searching the PDF.
    pub text: String,
}

impl Line {
    /// Width at `size` points.
    #[must_use]
    pub fn width(&self, size: f32) -> f32 {
        self.runs.iter().map(|r| r.width(size)).sum()
    }
}

/// Split `text` into pieces that one face covers, preferring the longest pieces.
fn font_runs<'a>(fonts: &FontSet, text: &'a str) -> Option<Vec<(Face, &'a str)>> {
    if let Some(f) = fonts.for_text(text) {
        return Some(vec![(f, text)]);
    }
    // Word by word, then character by character within a word no face covers.
    let mut out: Vec<(Face, &'a str)> = Vec::new();
    let push = |f: Face, s: &'a str, out: &mut Vec<(Face, &'a str)>| {
        if let Some((last, prev)) = out.last_mut() {
            if Arc::ptr_eq(&last.data, &f.data) && last.index == f.index {
                // Pieces are adjacent slices of `text`: extend.
                let start = prev.as_ptr() as usize - text.as_ptr() as usize;
                let end = s.as_ptr() as usize - text.as_ptr() as usize + s.len();
                *prev = &text[start..end];
                return;
            }
        }
        out.push((f, s));
    };
    let mut pos = 0;
    for word in text.split_inclusive(char::is_whitespace) {
        let w = &text[pos..pos + word.len()];
        pos += word.len();
        if let Some(f) = fonts.for_text(w) {
            push(f, w, &mut out);
            continue;
        }
        let mut cpos = 0;
        for c in w.chars() {
            let s = &w[cpos..cpos + c.len_utf8()];
            cpos += c.len_utf8();
            push(fonts.for_text(s)?, s, &mut out);
        }
    }
    Some(out)
}

fn shape_run(face: &Face, text: &str, rtl: bool) -> Option<Run> {
    let data: Arc<dyn AsRef<[u8]> + Send + Sync> = face.data.clone();
    let f = harfrust::Font::new(data, face.index)?;
    let shaper = harfrust::ShaperFont::new(&f);
    let mut out = harfrust::Buffer::new();
    out.push_str(text);
    out.guess_segment_properties();
    out.set_direction(if rtl {
        harfrust::Direction::RightToLeft
    } else {
        harfrust::Direction::LeftToRight
    });
    harfrust::shape(&shaper, &mut out, harfrust::ShapeOptions::new()).ok()?;
    let infos = out.glyph_infos();
    let pos = out.glyph_positions();
    // Cluster starts, in text order, to cut the text each glyph starts.
    let mut starts: Vec<usize> = infos.iter().map(|i| i.cluster as usize).collect();
    starts.sort_unstable();
    starts.dedup();
    let mut seen = std::collections::HashSet::new();
    let glyphs = infos
        .iter()
        .zip(pos)
        .map(|(i, p)| {
            let c = i.cluster as usize;
            let text = if seen.insert(c) {
                let end = starts
                    .iter()
                    .find(|s| **s > c)
                    .copied()
                    .unwrap_or(text.len());
                text.get(c..end).unwrap_or_default().to_string()
            } else {
                String::new()
            };
            Glyph {
                id: u16::try_from(i.glyph_id).unwrap_or(0),
                advance: p.x_advance,
                dx: p.x_offset,
                dy: p.y_offset,
                text,
            }
        })
        .collect();
    Some(Run {
        face: face.clone(),
        upem: f.units_per_em().max(1),
        glyphs,
    })
}

/// Shape one line of `text` for printing. `None` when some character has no glyph in
/// any face.
#[must_use]
pub fn shape(fonts: &FontSet, text: &str) -> Option<Line> {
    let bidi = unicode_bidi::BidiInfo::new(text, None);
    let mut runs = Vec::new();
    for para in &bidi.paragraphs {
        let line = para.range.clone();
        let (levels, vruns) = bidi.visual_runs(para, line);
        for vr in vruns {
            let rtl = levels[vr.start].is_rtl();
            let piece = &text[vr.clone()];
            let mut parts = font_runs(fonts, piece)?;
            if rtl {
                parts.reverse();
            }
            for (face, s) in parts {
                runs.push(shape_run(&face, s, rtl)?);
            }
        }
    }
    Some(Line {
        runs,
        text: text.to_string(),
    })
}

/// Whether the PDF standard fonts can print `text` (Latin-1 only).
#[must_use]
pub fn standard_fonts_suffice(text: &str) -> bool {
    text.chars()
        .all(|c| matches!(u32::from(c), 0x20..=0x7e | 0xa0..=0xff))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn latin1_needs_no_font() {
        assert!(standard_fonts_suffice("Ana María López"));
        assert!(!standard_fonts_suffice("Олена"));
        assert!(!standard_fonts_suffice("فاطمة"));
    }

    // These depend on the fonts installed, so they only check what holds whenever a
    // covering font exists.
    #[test]
    fn shapes_what_installed_fonts_cover() {
        let fonts = FontSet::new(&[], true);
        for name in [
            "Олена Коваленко",
            "فاطمة الزهراء",
            "王小明",
            "Ana López",
            "मीरा",
        ] {
            let Some(line) = shape(&fonts, name) else {
                eprintln!("no installed font covers {name}");
                continue;
            };
            assert!(line.width(12.0) > 0.0, "{name}");
            let text: String = line
                .runs
                .iter()
                .flat_map(|r| r.glyphs.iter().map(|g| g.text.clone()))
                .collect();
            // Every character is accounted for (in visual order for right-to-left).
            assert_eq!(text.chars().count(), name.chars().count(), "{name}");
        }
    }

    #[test]
    fn arabic_is_joined_and_right_to_left() {
        let fonts = FontSet::new(&[], true);
        let Some(line) = shape(&fonts, "فاطمة") else {
            eprintln!("no Arabic font installed");
            return;
        };
        let glyphs: Vec<&Glyph> = line.runs.iter().flat_map(|r| &r.glyphs).collect();
        // Visual order: the last letter (ة) comes first on the left.
        assert_eq!(glyphs[0].text, "ة");
        // Joined forms: the initial fa differs from the isolated one.
        let run = &line.runs[0];
        let iso = shape_run(&run.face, "ف", true).unwrap().glyphs[0].id;
        assert_ne!(glyphs.last().unwrap().id, iso);
    }
}
