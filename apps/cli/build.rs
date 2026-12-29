fn main() {
    println!("cargo:rerun-if-changed=app.manifest");
    let target_os = std::env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();
    let target_env = std::env::var("CARGO_CFG_TARGET_ENV").unwrap_or_default();
    if target_os == "windows" && target_env == "msvc" {
        let manifest_dir =
            std::env::var("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR must be set by Cargo");
        let manifest_path = std::path::Path::new(&manifest_dir).join("app.manifest");
        println!("cargo:rustc-link-arg-bin=diskpulse-cli=/MANIFEST:EMBED");
        println!(
            "cargo:rustc-link-arg-bin=diskpulse-cli=/MANIFESTINPUT:{}",
            manifest_path.display()
        );
    }
}
