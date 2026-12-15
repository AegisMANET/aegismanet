//! On macOS, embed an Info.plist in the binary. Without its Bluetooth usage
//! description, macOS kills a process that touches CoreBluetooth.

fn main() {
    println!("cargo:rerun-if-changed=packaging/macos/Info.plist");
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("macos") {
        let dir = std::env::var("CARGO_MANIFEST_DIR").expect("set by cargo");
        println!(
            "cargo:rustc-link-arg-bins=-Wl,-sectcreate,__TEXT,__info_plist,{dir}/packaging/macos/Info.plist"
        );
    }
}
