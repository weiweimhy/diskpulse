// Prevents an additional console window on Windows in release builds.
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

/// Compile-time build version stamp audited by `scripts/package-portable.ps1` (P2-06).
#[used]
static DISKPULSE_BUILD_VERSION: &[u8] =
    concat!("DISKPULSE_BUILD_VERSION=", env!("CARGO_PKG_VERSION"), "\0").as_bytes();

fn main() {
    std::hint::black_box(DISKPULSE_BUILD_VERSION);
    diskpulse_desktop_lib::run();
}
