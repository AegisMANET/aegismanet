//! Geographic cells: H3 hexagons for routing and scopes, Maidenhead locators for people.
//!
//! Every place the mesh names a piece of the map uses a [`Cell`], an
//! [H3](https://h3geo.org) cell: area addresses, credential scopes, board regions and,
//! later, backbone gateway regions. H3 was chosen over geohash for three reasons:
//!
//! - **Uniform neighbours.** A hexagon has six neighbours, all sharing an edge and all
//!   the same distance away, so "within k cells" is close to "within a distance" and a
//!   zone of a cell and its ring has no corner artefacts.
//! - **Near-uniform area.** Cells at one resolution have about the same area at any
//!   latitude; a geohash cell at 60° N is half as wide as one at the equator.
//! - **A hierarchy.** Each cell has one parent per coarser resolution (aperture 7). The
//!   containment is logical: a child's parent is fixed by the index, even though child
//!   hexagons only roughly cover the parent's outline.
//!
//! Hams know Maidenhead locators, so [`maidenhead`] renders a position (or a cell's
//! centre) for display. Locators are a label only; nothing routes on them.
//!
//! Resolutions in use (average cell area):
//!
//! | Constant | Resolution | Area | Across | Use |
//! | --- | --- | --- | --- | --- |
//! | [`Cell::REGION_RES`] | 3 | 12,400 km² | ~120 km | backbone gateway regions |
//! | [`Cell::AREA_RES`] | 5 | 253 km² | ~17 km | area addresses, board cells |
//!
//! Text form is the usual lowercase H3 hex string, for example `85394d0bfffffff`.

#![no_std]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

extern crate alloc;

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;
use core::str::FromStr;

use h3o::{CellIndex, LatLng, Resolution};

/// A malformed cell, coordinate or resolution.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GeoError;

impl fmt::Display for GeoError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("invalid H3 cell, coordinate or resolution")
    }
}

/// An H3 cell at any resolution from 0 (continent-sized) to 15.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Cell(CellIndex);

impl Cell {
    /// Resolution of backbone gateway regions (about 12,400 km²).
    pub const REGION_RES: u8 = 3;
    /// Resolution of area addresses and board cells (about 253 km²).
    pub const AREA_RES: u8 = 5;

    /// The cell at `res` that contains a position in degrees.
    ///
    /// # Errors
    /// [`GeoError`] if a coordinate is not finite or `res > 15`.
    pub fn from_lat_lng(lat: f64, lng: f64, res: u8) -> Result<Self, GeoError> {
        let p = LatLng::new(lat, lng).map_err(|_| GeoError)?;
        Ok(Self(p.to_cell(resolution(res)?)))
    }

    /// Parse the H3 hex form (case ignored).
    ///
    /// # Errors
    /// [`GeoError`] if it is not a valid H3 cell index.
    pub fn parse(s: &str) -> Result<Self, GeoError> {
        if s.is_empty() || s.len() > 16 {
            return Err(GeoError);
        }
        CellIndex::from_str(s).map(Self).map_err(|_| GeoError)
    }

    /// The 64-bit index.
    #[must_use]
    pub fn to_u64(self) -> u64 {
        u64::from(self.0)
    }

    /// From a 64-bit index.
    ///
    /// # Errors
    /// [`GeoError`] if it is not a valid H3 cell index.
    pub fn from_u64(v: u64) -> Result<Self, GeoError> {
        CellIndex::try_from(v).map(Self).map_err(|_| GeoError)
    }

    /// Big-endian bytes of the index, for signed encodings.
    #[must_use]
    pub fn to_bytes(self) -> [u8; 8] {
        self.to_u64().to_be_bytes()
    }

    /// From big-endian bytes.
    ///
    /// # Errors
    /// [`GeoError`] if they are not a valid H3 cell index.
    pub fn from_bytes(b: [u8; 8]) -> Result<Self, GeoError> {
        Self::from_u64(u64::from_be_bytes(b))
    }

    /// The resolution, 0 to 15.
    #[must_use]
    pub fn resolution(self) -> u8 {
        u8::from(self.0.resolution())
    }

    /// The ancestor at a coarser (or the same) resolution.
    #[must_use]
    pub fn parent(self, res: u8) -> Option<Self> {
        self.0.parent(resolution(res).ok()?).map(Self)
    }

    /// Whether `other` is this cell or one of its descendants. Containment follows the
    /// index hierarchy, not the outline.
    #[must_use]
    pub fn contains(&self, other: &Self) -> bool {
        other.parent(self.resolution()) == Some(*self)
    }

    /// Grid distance in cells to another cell at the same resolution, if H3 can compute
    /// it (it cannot across some pentagon distortions or very far apart).
    #[must_use]
    pub fn distance(self, other: Self) -> Option<u32> {
        if self.resolution() != other.resolution() {
            return None;
        }
        self.0
            .grid_distance(other.0)
            .ok()
            .and_then(|d| u32::try_from(d).ok())
    }

    /// This cell and every cell within `k` steps of it (`3k(k+1)+1` cells away from
    /// pentagons).
    #[must_use]
    pub fn disk(self, k: u32) -> Vec<Self> {
        self.0
            .grid_disk::<Vec<CellIndex>>(k)
            .into_iter()
            .map(Self)
            .collect()
    }

    /// Great-circle distance between the centres of two cells, in km. Unlike
    /// [`Cell::distance`] it works at any resolution and across the whole globe.
    #[must_use]
    pub fn distance_km(self, other: Self) -> f64 {
        LatLng::from(self.0).distance_km(LatLng::from(other.0))
    }

    /// The centre in degrees, `(lat, lng)`.
    #[must_use]
    pub fn center(self) -> (f64, f64) {
        let p = LatLng::from(self.0);
        (p.lat(), p.lng())
    }

    /// The outline in degrees, `(lat, lng)` per corner, in order (six corners, five for
    /// a pentagon, a few more where the edge crosses an icosahedron face).
    #[must_use]
    pub fn boundary(self) -> Vec<(f64, f64)> {
        self.0
            .boundary()
            .iter()
            .map(|p| (p.lat(), p.lng()))
            .collect()
    }

    /// Whether the cell is one of the twelve pentagons of its resolution (five
    /// neighbours instead of six; almost all lie at sea).
    #[must_use]
    pub fn is_pentagon(self) -> bool {
        self.0.is_pentagon()
    }

    /// Area in square kilometres.
    #[must_use]
    pub fn area_km2(self) -> f64 {
        self.0.area_km2()
    }
}

impl fmt::Display for Cell {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

impl fmt::Debug for Cell {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Cell({})", self.0)
    }
}

impl FromStr for Cell {
    type Err = GeoError;
    fn from_str(s: &str) -> Result<Self, GeoError> {
        Self::parse(s)
    }
}

fn resolution(res: u8) -> Result<Resolution, GeoError> {
    Resolution::try_from(res).map_err(|_| GeoError)
}

/// The Maidenhead locator of a position in degrees, with `pairs` character pairs (1 to
/// 4): 2 gives a grid square such as `JN11`, 3 a subsquare such as `JN11cj`.
///
/// # Errors
/// [`GeoError`] if a coordinate is out of range or `pairs` is not 1 to 4.
pub fn maidenhead(lat: f64, lng: f64, pairs: u8) -> Result<String, GeoError> {
    if !(-90.0..=90.0).contains(&lat)
        || !(-180.0..=180.0).contains(&lng)
        || !(1..=4).contains(&pairs)
    {
        return Err(GeoError);
    }
    // Shift to 0..360 and 0..180, and keep the top edge inside the last field.
    let mut x = (lng + 180.0).min(359.999_999_9);
    let mut y = (lat + 90.0).min(179.999_999_9);
    let mut out = String::new();
    // Field (18 letters), square (10 digits), subsquare (24 letters), extended (10).
    let steps: [(f64, f64, u8, u8); 4] = [
        (20.0, 10.0, b'A', 18),
        (2.0, 1.0, b'0', 10),
        (5.0 / 60.0, 2.5 / 60.0, b'a', 24),
        (0.5 / 60.0, 0.25 / 60.0, b'0', 10),
    ];
    for &(w, h, base, n) in steps.iter().take(pairs as usize) {
        let ix = ((x / w) as u8).min(n - 1);
        let iy = ((y / h) as u8).min(n - 1);
        out.push(char::from(base + ix));
        out.push(char::from(base + iy));
        x -= f64::from(ix) * w;
        y -= f64::from(iy) * h;
    }
    Ok(out)
}

/// A position in degrees from text people write: latitude and longitude with a comma or
/// space between, or a Maidenhead locator of 4 to 8 characters (the middle of its square).
///
/// # Errors
/// [`GeoError`] if it is neither, or out of range.
pub fn parse_place(text: &str) -> Result<(f64, f64), GeoError> {
    let text = text.trim();
    let mut n = text
        .split(|c: char| c == ',' || c.is_whitespace())
        .filter(|x| !x.is_empty());
    if let (Some(a), Some(b), None) = (n.next(), n.next(), n.next()) {
        let (lat, lng): (f64, f64) = (
            a.parse().map_err(|_| GeoError)?,
            b.parse().map_err(|_| GeoError)?,
        );
        return if (-90.0..=90.0).contains(&lat) && (-180.0..=180.0).contains(&lng) {
            Ok((lat, lng))
        } else {
            Err(GeoError)
        };
    }
    if !matches!(text.len(), 4 | 6 | 8) || !text.is_ascii() {
        return Err(GeoError);
    }
    let (mut lng, mut lat) = (-180.0, -90.0);
    let steps: [(f64, f64, u8, u8); 4] = [
        (20.0, 10.0, b'A', 18),
        (2.0, 1.0, b'0', 10),
        (5.0 / 60.0, 2.5 / 60.0, b'A', 24),
        (0.5 / 60.0, 0.25 / 60.0, b'0', 10),
    ];
    let mut size = (0.0, 0.0);
    for (pair, &(w, h, base, n)) in text.as_bytes().chunks(2).zip(&steps) {
        let digit = |c: u8| {
            let d = c.to_ascii_uppercase().wrapping_sub(base);
            if d < n {
                Ok(f64::from(d))
            } else {
                Err(GeoError)
            }
        };
        lng += digit(pair[0])? * w;
        lat += digit(pair[1])? * h;
        size = (w, h);
    }
    Ok((lat + size.1 / 2.0, lng + size.0 / 2.0))
}

#[cfg(test)]
mod tests {
    #[test]
    fn places_as_people_write_them() {
        assert_eq!(parse_place("39.47, -0.38"), Ok((39.47, -0.38)));
        assert_eq!(parse_place(" 39.47 -0.38 "), Ok((39.47, -0.38)));
        let (lat, lng) = parse_place("im99tl").unwrap();
        assert_eq!(maidenhead(lat, lng, 3).unwrap(), "IM99tl");
        assert!((lat - 39.47).abs() < 0.05 && (lng + 0.38).abs() < 0.1);
        for bad in ["", "39,47, -0,38", "91, 0", "IM9", "ZZ99", "home", "nan, 1"] {
            assert!(parse_place(bad).is_err(), "{bad}");
        }
    }

    use super::*;

    // Valencia, Spain.
    const VLC: (f64, f64) = (39.4699, -0.3763);

    #[test]
    fn boundary_surrounds_the_centre() {
        let c = Cell::from_lat_lng(VLC.0, VLC.1, Cell::REGION_RES).unwrap();
        let b = c.boundary();
        assert_eq!(b.len(), 6);
        let (lat, lng) = c.center();
        // Every corner is within one cell width (~120 km, about 1.5 degrees) of the centre.
        assert!(b
            .iter()
            .all(|&(a, o)| (a - lat).abs() < 1.5 && (o - lng).abs() < 2.0));
    }

    #[test]
    fn round_trips() {
        let c = Cell::from_lat_lng(VLC.0, VLC.1, Cell::AREA_RES).unwrap();
        assert_eq!(c.resolution(), 5);
        assert_eq!(Cell::parse(&alloc::format!("{c}")).unwrap(), c);
        assert_eq!(Cell::from_bytes(c.to_bytes()).unwrap(), c);
        assert_eq!(Cell::from_u64(c.to_u64()).unwrap(), c);
        assert!(Cell::parse("").is_err());
        assert!(Cell::parse("ezpb").is_err());
        assert!(Cell::parse("zzzzzzzzzzzzzzz").is_err());
        assert!(Cell::from_u64(0).is_err());
        assert!(Cell::from_lat_lng(f64::NAN, 0.0, 5).is_err());
        assert!(Cell::from_lat_lng(0.0, 0.0, 16).is_err());
    }

    #[test]
    fn hierarchy() {
        let fine = Cell::from_lat_lng(VLC.0, VLC.1, 7).unwrap();
        let area = fine.parent(Cell::AREA_RES).unwrap();
        let region = fine.parent(Cell::REGION_RES).unwrap();
        assert!(region.contains(&area));
        assert!(region.contains(&fine));
        assert!(area.contains(&fine));
        assert!(area.contains(&area));
        assert!(!fine.contains(&area));
        // A neighbour of the area cell is not inside it.
        let n = area.disk(1).into_iter().find(|c| *c != area).unwrap();
        assert!(!area.contains(&n));
        assert!(fine.parent(9).is_none());
    }

    #[test]
    fn neighbours() {
        let c = Cell::from_lat_lng(VLC.0, VLC.1, Cell::AREA_RES).unwrap();
        assert_eq!(c.disk(1).len(), 7);
        assert_eq!(c.disk(2).len(), 19);
        for n in c.disk(1) {
            assert!(n == c || c.distance(n) == Some(1));
        }
        let region = c.parent(Cell::REGION_RES).unwrap();
        assert_eq!(c.distance(region), None);
        assert!(!c.is_pentagon());
        let a = c.area_km2();
        assert!((150.0..350.0).contains(&a), "{a}");
    }

    #[test]
    fn locators() {
        // Munich is JN58td, the textbook example.
        assert_eq!(maidenhead(48.146, 11.608, 3).unwrap(), "JN58td");
        assert_eq!(maidenhead(VLC.0, VLC.1, 2).unwrap(), "IM99");
        assert_eq!(maidenhead(90.0, 180.0, 1).unwrap(), "RR");
        assert_eq!(maidenhead(-90.0, -180.0, 4).unwrap(), "AA00aa00");
        assert!(maidenhead(91.0, 0.0, 2).is_err());
        assert!(maidenhead(0.0, 0.0, 5).is_err());
    }
}
