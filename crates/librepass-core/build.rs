fn main() {
    println!("cargo:rerun-if-changed=macos/LibrePassHid.m");
    println!("cargo:rerun-if-changed=macos/LibrePassHid.h");

    // The IOHIDUserDevice shim is only compiled for macOS targets; other
    // platforms use their own backend (or the TCP transport).
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("macos") {
        cc::Build::new()
            .file("macos/LibrePassHid.m")
            .flag("-fobjc-arc")
            .compile("librepass_hid_macos");
        println!("cargo:rustc-link-lib=framework=IOKit");
        println!("cargo:rustc-link-lib=framework=CoreFoundation");
    }
}