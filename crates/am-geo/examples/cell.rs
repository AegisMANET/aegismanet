//! Print the H3 cell of a position: `cargo run -p am-geo --example cell -- LAT LNG [RES]`.
fn main() {
    let a: Vec<String> = std::env::args().skip(1).collect();
    let (lat, lng): (f64, f64) = (a[0].parse().unwrap(), a[1].parse().unwrap());
    let res = a
        .get(2)
        .map_or(am_geo::Cell::AREA_RES, |r| r.parse().unwrap());
    let c = am_geo::Cell::from_lat_lng(lat, lng, res).unwrap();
    println!("{c} {}", am_geo::maidenhead(lat, lng, 3).unwrap());
}
