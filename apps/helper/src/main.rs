//! Entrypoint for the V1 on-demand elevated Helper process (`diskpulse-helper.exe`).

#[cfg(windows)]
fn harden_dll_search_order() {
    // Restrict implicit DLL loading (e.g. virtdisk.dll / wintrust.dll / rstrtmgr.dll) to
    // System32 so running the portable binary from a user-writable directory like Downloads
    // cannot suffer application-directory DLL planting.
    const LOAD_LIBRARY_SEARCH_SYSTEM32: u32 = 0x0000_0800;
    #[link(name = "kernel32")]
    extern "system" {
        fn SetDefaultDllDirectories(directory_flags: u32) -> i32;
    }
    // SAFETY: Standard Win32 hardening API with constant flag, safe to call at process startup.
    let _ = unsafe { SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32) };
}

/// Compile-time build version stamp audited by `scripts/package-portable.ps1` (P2-06).
#[used]
static DISKPULSE_BUILD_VERSION: &[u8] =
    concat!("DISKPULSE_BUILD_VERSION=", env!("CARGO_PKG_VERSION"), "\0").as_bytes();

fn main() {
    std::hint::black_box(DISKPULSE_BUILD_VERSION);
    #[cfg(windows)]
    harden_dll_search_order();

    let code = diskpulse_helper::server::run_from_env_args();
    std::process::exit(code);
}
