fn main() {
    let target_os = std::env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();
    let target_env = std::env::var("CARGO_CFG_TARGET_ENV").unwrap_or_default();
    if target_os == "macos" {
        let preferences = "src/desktop_core/preferences/macos.m";
        println!("cargo:rerun-if-changed={preferences}");
        cc::Build::new().file(preferences).flag("-fobjc-arc").compile("native_preferences");
        println!("cargo:rustc-link-lib=framework=WebKit");
        println!("cargo:rerun-if-changed=src/native_alert.m");
        cc::Build::new().file("src/native_alert.m").flag("-fobjc-arc").compile("lunport_native_alert");
        println!("cargo:rustc-link-lib=framework=AppKit");
        println!("cargo:rerun-if-changed=src/os_auth.m");
        cc::Build::new().file("src/os_auth.m").flag("-fobjc-arc").compile("os_auth");
        println!("cargo:rustc-link-lib=framework=LocalAuthentication");
        println!("cargo:rerun-if-changed=src/macos_credential_peer.c");
        cc::Build::new().file("src/macos_credential_peer.c").compile("lunport_credential_peer");
        println!("cargo:rustc-link-lib=framework=Security");
        println!("cargo:rustc-link-lib=framework=CoreFoundation");
        println!("cargo:rustc-link-lib=bsm");
    }
    if target_os == "linux" {
        let preferences = "src/desktop_core/preferences/linux.c";
        println!("cargo:rerun-if-changed={preferences}");
        let webkit = pkg_config::Config::new()
            .cargo_metadata(false)
            .probe("webkit2gtk-4.1")
            .expect("WebKitGTK headers for the preferences migration reader");
        let mut reader = cc::Build::new();
        reader.file(preferences).includes(webkit.include_paths);
        for (name, value) in &webkit.defines {
            reader.define(name, value.as_deref());
        }
        reader.compile("native_preferences");
        println!("cargo:rustc-link-lib=dl");
    }
    if target_os == "windows" && target_env == "msvc" {
        let manifest = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("windows-app-manifest.xml");
        println!("cargo:rerun-if-changed=windows-app-manifest.xml");
        println!("cargo:rustc-link-arg=/MANIFEST:EMBED");
        println!("cargo:rustc-link-arg=/MANIFESTINPUT:{}", manifest.display());
    }
    println!("cargo:rerun-if-env-changed=LUNPORT_PACKAGE_KIND");
}
