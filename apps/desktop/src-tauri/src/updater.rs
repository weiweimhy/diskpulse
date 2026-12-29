//! Self-update subsystem for DiskPulse desktop (inspired by Patchbay's GitHub Releases updater).
//!
//! Zero external crate dependencies: uses native Win32 WinHTTP (`Win32_Networking_WinHttp`) for
//! HTTPS metadata & streaming downloads, `sha2` for strict SHA-256 verification against release
//! checksum assets, and a detached `cmd.exe -> powershell.exe` helper reading a UTF-8 JSON config
//! to safely replace portable binaries in-place while preserving `<install_dir>\data\`.

use std::collections::HashMap;
use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::dto::CommandError;

/// Default GitHub repository fallback when `CARGO_PKG_REPOSITORY` cannot be parsed.
pub const DEFAULT_GITHUB_REPO_OWNER: &str = "weiweimhy";
/// Default GitHub repository name fallback.
pub const DEFAULT_GITHUB_REPO_NAME: &str = "diskpulse";
/// Tauri event emitted while downloading or verifying a release package.
pub const EVENT_UPDATE_DOWNLOAD_PROGRESS: &str = "diskpulse://update-download-progress";

/// Cooldown between automatic background update checks (2 hours).
pub const DEFAULT_AUTO_CHECK_COOLDOWN_MS: i64 = 2 * 60 * 60 * 1000;
/// Cooldown before retrying an automatic check after a network error (10 minutes).
pub const DEFAULT_ERROR_RETRY_COOLDOWN_MS: i64 = 10 * 60 * 1000;
/// Timeout for GitHub Releases API metadata fetches (8 seconds).
pub const DEFAULT_API_TIMEOUT_MS: u32 = 8_000;
/// Timeout for checksum file fetches (15 seconds).
pub const CHECKSUM_TIMEOUT_MS: u32 = 15_000;
/// Timeout per read during streaming downloads (45 seconds).
pub const DOWNLOAD_READ_TIMEOUT_MS: u32 = 45_000;

const MAX_API_RESPONSE_BYTES: usize = 512 * 1024;
const MAX_CHECKSUM_BYTES: usize = 256 * 1024;
const MAX_PACKAGE_BYTES: u64 = 256 * 1024 * 1024; // 256 MiB ceiling for portable zip
const MAX_RELEASE_NOTES_CHARS: usize = 8_000;
const MAX_ASSETS: usize = 16;
const MAX_REDIRECTS: usize = 5;
const PROGRESS_EMIT_INTERVAL: Duration = Duration::from_millis(120);

/// Classification of an attached GitHub Release asset.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AppUpdateAssetKind {
    PortableZip,
    Checksums,
    Other,
}

/// Sanitized GitHub Release asset metadata surfaced to the desktop UI.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppUpdateAssetSummaryDto {
    pub name: String,
    pub size_bytes: u64,
    pub download_url: String,
    pub kind: AppUpdateAssetKind,
}

/// High-level update check status.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AppUpdateCheckStatus {
    UpToDate,
    UpdateAvailable,
    Skipped,
    Error,
}

/// Request options for `check_app_updates`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct AppUpdateCheckRequest {
    pub force: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub include_prerelease: Option<bool>,
}

/// Result of checking GitHub Releases for a newer DiskPulse release.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppUpdateCheckResultDto {
    pub status: AppUpdateCheckStatus,
    pub current_version: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub latest_version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub release_tag: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub release_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub release_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub published_at: Option<String>,
    pub prerelease: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub release_notes: Option<String>,
    pub assets: Vec<AppUpdateAssetSummaryDto>,
    pub checked_at: i64,
    pub from_cache: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub skipped_version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error_message: Option<String>,
    pub repo_url: String,
}

/// Detected installation runtime mode governing whether in-place self-update is permitted.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AppInstallKind {
    Portable,
    Dev,
    ReadOnly,
    Unsupported,
}

/// Runtime installation environment capabilities.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppInstallEnvironment {
    pub install_kind: AppInstallKind,
    pub can_auto_install: bool,
    pub unsupported_reason: Option<String>,
    pub install_dir: Option<PathBuf>,
    pub target_exe_path: Option<PathBuf>,
}

/// Lifecycle phase of downloading, verifying, and applying an update package.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AppUpdateDownloadPhase {
    Idle,
    Downloading,
    Verifying,
    Ready,
    Installing,
    Error,
    Cancelled,
}

/// Live snapshot of update download / verification / install state.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppUpdateDownloadStateDto {
    pub revision: u64,
    pub phase: AppUpdateDownloadPhase,
    pub install_kind: AppInstallKind,
    pub can_auto_install: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unsupported_reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub release_tag: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub asset_name: Option<String>,
    pub downloaded_bytes: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub total_bytes: Option<u64>,
    pub bytes_per_second: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha256_expected: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha256_actual: Option<String>,
    pub verified: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub downloaded_file_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error_message: Option<String>,
    pub updated_at: i64,
}

/// Options accepted by `install_app_update`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct AppUpdateInstallRequest {
    pub confirmed_active_tasks: bool,
}

/// Result returned when launching the detached update installer helper.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppUpdateInstallResultDto {
    pub started: bool,
    pub should_exit: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub helper_pid: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// Parsed SemVer 2.0 identifier component.
#[derive(Debug, Clone, PartialEq, Eq)]
enum PrereleaseIdent {
    Numeric(u64),
    AlphaNumeric(String),
}

impl Ord for PrereleaseIdent {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        use std::cmp::Ordering;
        match (self, other) {
            (Self::Numeric(a), Self::Numeric(b)) => a.cmp(b),
            (Self::Numeric(_), Self::AlphaNumeric(_)) => Ordering::Less,
            (Self::AlphaNumeric(_), Self::Numeric(_)) => Ordering::Greater,
            (Self::AlphaNumeric(a), Self::AlphaNumeric(b)) => a.cmp(b),
        }
    }
}

impl PartialOrd for PrereleaseIdent {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

/// Strictly parsed SemVer 2.0 version (ignoring build metadata per SemVer §10 precedence).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SemVer {
    pub major: u64,
    pub minor: u64,
    pub patch: u64,
    prerelease: Vec<PrereleaseIdent>,
    pub normalized: String,
}

impl SemVer {
    /// Parses a SemVer string with optional leading `v`/`V`.
    pub fn parse(raw: &str) -> Option<Self> {
        let trimmed = raw.trim().trim_start_matches(['v', 'V']);
        if trimmed.is_empty() {
            return None;
        }
        let without_build = trimmed.split('+').next()?;
        let (core, pre_raw) = match without_build.split_once('-') {
            Some((c, p)) => (c, Some(p)),
            None => (without_build, None),
        };
        let mut parts = core.split('.');
        let major: u64 = parts.next()?.parse().ok()?;
        let minor: u64 = parts.next()?.parse().ok()?;
        let patch: u64 = parts.next()?.parse().ok()?;
        if parts.next().is_some() {
            return None;
        }
        let mut prerelease = Vec::new();
        let mut normalized = format!("{major}.{minor}.{patch}");
        if let Some(pre) = pre_raw {
            if pre.is_empty() {
                return None;
            }
            for seg in pre.split('.') {
                if seg.is_empty() || !seg.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-') {
                    return None;
                }
                if seg.bytes().all(|b| b.is_ascii_digit()) {
                    let num = seg.parse::<u64>().ok()?;
                    prerelease.push(PrereleaseIdent::Numeric(num));
                } else {
                    prerelease.push(PrereleaseIdent::AlphaNumeric(seg.to_string()));
                }
            }
            normalized.push('-');
            normalized.push_str(pre);
        }
        Some(Self {
            major,
            minor,
            patch,
            prerelease,
            normalized,
        })
    }
}

impl Ord for SemVer {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        use std::cmp::Ordering;
        self.major
            .cmp(&other.major)
            .then_with(|| self.minor.cmp(&other.minor))
            .then_with(|| self.patch.cmp(&other.patch))
            .then_with(
                || match (self.prerelease.is_empty(), other.prerelease.is_empty()) {
                    (true, true) => Ordering::Equal,
                    (true, false) => Ordering::Greater,
                    (false, true) => Ordering::Less,
                    (false, false) => self.prerelease.cmp(&other.prerelease),
                },
            )
    }
}

impl PartialOrd for SemVer {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

/// Normalizes a SemVer string (stripping leading `v` and build metadata) if valid.
pub fn normalize_semver_string(raw: &str) -> Option<String> {
    SemVer::parse(raw).map(|v| v.normalized)
}

/// Returns `true` when `candidate` is strictly newer than `current` under SemVer 2.0 rules.
pub fn is_version_newer(candidate: &str, current: &str) -> bool {
    match (SemVer::parse(candidate), SemVer::parse(current)) {
        (Some(c), Some(cur)) => c > cur,
        _ => false,
    }
}

/// Extracts `(owner, repo)` from a GitHub repository URL such as `https://github.com/owner/repo`.
pub fn parse_github_repo_slug(repo_url: &str) -> (String, String) {
    let trimmed = repo_url
        .trim()
        .trim_end_matches('/')
        .trim_end_matches(".git");
    if let Some(rest) = trimmed
        .strip_prefix("https://github.com/")
        .or_else(|| trimmed.strip_prefix("http://github.com/"))
    {
        let mut segs = rest.split('/').filter(|s| !s.is_empty());
        if let (Some(owner), Some(repo)) = (segs.next(), segs.next()) {
            let valid = |s: &str| {
                !s.is_empty()
                    && s.bytes()
                        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
            };
            if valid(owner) && valid(repo) {
                return (owner.to_string(), repo.to_string());
            }
        }
    }
    (
        DEFAULT_GITHUB_REPO_OWNER.to_string(),
        DEFAULT_GITHUB_REPO_NAME.to_string(),
    )
}

/// Default `(owner, repo)` resolved from compile-time `CARGO_PKG_REPOSITORY`.
pub fn default_repo_slug() -> (String, String) {
    parse_github_repo_slug(env!("CARGO_PKG_REPOSITORY"))
}

/// Splits an HTTPS URL into `(host, path_and_query)` after rejecting non-HTTPS schemes,
/// embedded credentials, custom ports, whitespace, or control characters.
fn parse_strict_https_url(raw: &str) -> Option<(String, String, String)> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.bytes().any(|b| b <= 0x20 || b == 0x7f)
        || !trimmed.to_ascii_lowercase().starts_with("https://")
    {
        return None;
    }
    let after_scheme = &trimmed["https://".len()..];
    let (authority, path_and_query) = match after_scheme.find('/') {
        Some(idx) => (&after_scheme[..idx], &after_scheme[idx..]),
        None => (after_scheme, "/"),
    };
    if authority.is_empty()
        || authority.contains('@')
        || authority.contains(':')
        || authority.contains('\\')
    {
        return None;
    }
    let host = authority.to_ascii_lowercase();
    if !host
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.'))
    {
        return None;
    }
    let canonical = format!("https://{host}{path_and_query}");
    Some((host, path_and_query.to_string(), canonical))
}

/// Sanitizes an HTTPS URL for GitHub Release pages and asset downloads.
pub fn sanitize_github_release_url(raw: &str, repo_owner: &str, repo_name: &str) -> Option<String> {
    let (host, path_and_query, canonical) = parse_strict_https_url(raw)?;
    match host.as_str() {
        "github.com" => {
            let expected_prefix = format!(
                "/{}/{}",
                repo_owner.to_ascii_lowercase(),
                repo_name.to_ascii_lowercase()
            );
            let lower_path = path_and_query.to_ascii_lowercase();
            if lower_path == expected_prefix
                || lower_path.starts_with(&format!("{expected_prefix}/"))
            {
                Some(canonical)
            } else {
                None
            }
        }
        "objects.githubusercontent.com" | "release-assets.githubusercontent.com" => Some(canonical),
        _ => None,
    }
}

/// Sanitizes a GitHub REST API URL (`https://api.github.com/repos/<owner>/<repo>/...`).
pub fn sanitize_github_api_url(raw: &str, repo_owner: &str, repo_name: &str) -> Option<String> {
    let (host, path_and_query, canonical) = parse_strict_https_url(raw)?;
    if host != "api.github.com" {
        return None;
    }
    let expected_prefix = format!(
        "/repos/{}/{}/",
        repo_owner.to_ascii_lowercase(),
        repo_name.to_ascii_lowercase()
    );
    if path_and_query
        .to_ascii_lowercase()
        .starts_with(&expected_prefix)
    {
        Some(canonical)
    } else {
        None
    }
}

/// Classifies a release asset filename into portable zip, checksum file, or other.
pub fn classify_asset_kind(name: &str) -> AppUpdateAssetKind {
    let lower = name.trim().to_ascii_lowercase();
    if lower.ends_with(".sha256")
        || lower == "sha256sums.txt"
        || (lower.contains("sha256") && lower.ends_with(".txt"))
    {
        return AppUpdateAssetKind::Checksums;
    }
    if lower.contains("portable") && lower.ends_with(".zip") {
        return AppUpdateAssetKind::PortableZip;
    }
    AppUpdateAssetKind::Other
}

/// Parses standard `SHA256SUMS.txt` or `<asset>.sha256` content into `filename -> lowercase sha256`.
pub fn parse_sha256_sums(content: &str) -> HashMap<String, String> {
    let mut map = HashMap::new();
    for raw_line in content.replace("\r\n", "\n").lines() {
        let line = raw_line.trim().trim_start_matches('\u{feff}');
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let mut parts = line.splitn(2, char::is_whitespace);
        let Some(hash_part) = parts.next() else {
            continue;
        };
        if hash_part.len() == 64 && hash_part.bytes().all(|b| b.is_ascii_hexdigit()) {
            let hash = hash_part.to_ascii_lowercase();
            if let Some(rest) = parts.next() {
                let name = rest
                    .trim()
                    .trim_start_matches('*')
                    .trim_start_matches("./")
                    .trim_start_matches(".\\")
                    .to_string();
                if !name.is_empty() {
                    map.insert(name, hash);
                }
            } else {
                // Single-token `.sha256` file without explicit filename.
                map.insert("*".to_string(), hash);
            }
        }
    }
    map
}

/// Looks up the expected SHA-256 digest for `asset_name` (exact, case-insensitive, basename, or single-hash fallback).
pub fn lookup_expected_sha256(sums: &HashMap<String, String>, asset_name: &str) -> Option<String> {
    if let Some(v) = sums.get(asset_name) {
        return Some(v.clone());
    }
    let lower_target = asset_name.to_ascii_lowercase();
    for (k, v) in sums {
        let lower_k = k.to_ascii_lowercase();
        if lower_k == lower_target {
            return Some(v.clone());
        }
        if let Some(base) = lower_k.rsplit(['/', '\\']).next() {
            if base == lower_target {
                return Some(v.clone());
            }
        }
    }
    if sums.len() == 1 {
        if let Some(v) = sums.get("*") {
            return Some(v.clone());
        }
    }
    None
}

fn sanitize_safe_segment(raw: &str, label: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed == "."
        || trimmed == ".."
        || trimmed.contains("..")
        || trimmed.bytes().any(|b| {
            b < 0x20
                || b == 0x7f
                || matches!(
                    b,
                    b'\\' | b'/' | b':' | b'*' | b'?' | b'"' | b'<' | b'>' | b'|'
                )
        })
    {
        return Err(format!("不安全的{label}：{raw}"));
    }
    Ok(trimmed.to_string())
}

/// Detects whether the currently running binary is a writable packaged portable distribution.
pub fn detect_install_environment(
    exe_path_override: Option<&Path>,
    is_debug_build: bool,
) -> AppInstallEnvironment {
    #[cfg(not(windows))]
    {
        let _ = (exe_path_override, is_debug_build);
        return AppInstallEnvironment {
            install_kind: AppInstallKind::Unsupported,
            can_auto_install: false,
            unsupported_reason: Some(
                "当前系统平台暂不支持一键自动更新，请前往 GitHub Releases 手动下载。".to_string(),
            ),
            install_dir: None,
            target_exe_path: None,
        };
    }

    #[cfg(windows)]
    {
        let exe_path = match exe_path_override {
            Some(p) => p.to_path_buf(),
            None => match std::env::current_exe() {
                Ok(p) => p,
                Err(_) => {
                    return AppInstallEnvironment {
                        install_kind: AppInstallKind::Unsupported,
                        can_auto_install: false,
                        unsupported_reason: Some(
                            "无法定位当前程序路径，暂不支持原地自动更新。".to_string(),
                        ),
                        install_dir: None,
                        target_exe_path: None,
                    };
                }
            },
        };
        let lower_full = exe_path.to_string_lossy().to_ascii_lowercase();
        if is_debug_build
            || lower_full.contains("\\target\\debug\\")
            || lower_full.contains("\\target\\release\\")
            || lower_full.contains("/target/debug/")
            || lower_full.contains("/target/release/")
        {
            return AppInstallEnvironment {
                install_kind: AppInstallKind::Dev,
                can_auto_install: false,
                unsupported_reason: Some(
                    "当前处于开发编译模式，仅打包后的绿色便携版支持应用内一键覆盖更新。"
                        .to_string(),
                ),
                install_dir: exe_path.parent().map(Path::to_path_buf),
                target_exe_path: Some(exe_path),
            };
        }

        let Some(install_dir) = exe_path.parent().map(Path::to_path_buf) else {
            return AppInstallEnvironment {
                install_kind: AppInstallKind::Unsupported,
                can_auto_install: false,
                unsupported_reason: Some(
                    "无法确定当前安装目录，请前往 GitHub Releases 手动更新。".to_string(),
                ),
                install_dir: None,
                target_exe_path: Some(exe_path),
            };
        };

        let probe_path =
            install_dir.join(format!(".diskpulse-update-probe-{}", std::process::id()));
        let writable = match OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .open(&probe_path)
        {
            Ok(f) => {
                drop(f);
                let _ = fs::remove_file(&probe_path);
                true
            }
            Err(_) => false,
        };

        if !writable {
            return AppInstallEnvironment {
                install_kind: AppInstallKind::ReadOnly,
                can_auto_install: false,
                unsupported_reason: Some(
                    "当前程序目录缺少写入权限（例如位于受保护目录），请手动下载便携包覆盖更新。"
                        .to_string(),
                ),
                install_dir: Some(install_dir),
                target_exe_path: Some(exe_path),
            };
        }

        AppInstallEnvironment {
            install_kind: AppInstallKind::Portable,
            can_auto_install: true,
            unsupported_reason: None,
            install_dir: Some(install_dir),
            target_exe_path: Some(exe_path),
        }
    }
}

/// Low-level HTTP text response returned by [`UpdateHttpClient`].
#[derive(Debug, Clone)]
pub struct HttpTextResponse {
    pub status: u16,
    pub headers: HashMap<String, String>,
    pub body: String,
}

/// Low-level download outcome returned by [`UpdateHttpClient::download_to_file`].
#[derive(Debug, Clone)]
pub struct HttpDownloadOutcome {
    pub status: u16,
    pub location: Option<String>,
    pub bytes_written: u64,
    pub total_bytes: Option<u64>,
    pub sha256_hex: String,
}

/// Streaming download progress callback payload.
#[derive(Debug, Clone, Copy)]
pub struct DownloadProgressSample {
    pub downloaded_bytes: u64,
    pub total_bytes: Option<u64>,
    pub bytes_per_second: u64,
}

/// Injectable HTTPS transport abstraction so production uses native WinHTTP while unit tests stay
/// 100% deterministic and offline.
pub trait UpdateHttpClient: Send + Sync {
    /// Performs a single HTTPS GET without auto-following redirects and returns UTF-8 text.
    fn get_text(
        &self,
        url: &str,
        headers: &[(&str, &str)],
        timeout_ms: u32,
        max_bytes: usize,
    ) -> Result<HttpTextResponse, String>;

    /// Performs a single HTTPS GET without auto-following redirects, streaming response bytes to
    /// `dest_path` while computing SHA-256 and reporting progress.
    fn download_to_file(
        &self,
        url: &str,
        headers: &[(&str, &str)],
        dest_path: &Path,
        max_bytes: u64,
        cancel_flag: &AtomicBool,
        on_progress: &mut dyn FnMut(DownloadProgressSample),
    ) -> Result<HttpDownloadOutcome, String>;
}

/// Production Win32 WinHTTP client (zero third-party HTTP crate dependencies).
#[cfg(windows)]
pub struct WinHttpUpdateClient;

#[cfg(windows)]
mod winhttp_impl {
    use super::*;
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;
    use windows::core::{PCWSTR, PWSTR};
    use windows::Win32::Networking::WinHttp::{
        WinHttpCloseHandle, WinHttpConnect, WinHttpOpen, WinHttpOpenRequest,
        WinHttpQueryDataAvailable, WinHttpQueryHeaders, WinHttpReadData, WinHttpReceiveResponse,
        WinHttpSendRequest, WinHttpSetOption, WinHttpSetTimeouts,
        WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY, WINHTTP_DISABLE_REDIRECTS, WINHTTP_FLAG_SECURE,
        WINHTTP_OPTION_DISABLE_FEATURE, WINHTTP_QUERY_CONTENT_LENGTH, WINHTTP_QUERY_ETAG,
        WINHTTP_QUERY_FLAG_NUMBER, WINHTTP_QUERY_LOCATION, WINHTTP_QUERY_STATUS_CODE,
    };

    struct WinHttpHandle(*mut core::ffi::c_void);
    impl Drop for WinHttpHandle {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe {
                    let _ = WinHttpCloseHandle(self.0);
                }
            }
        }
    }

    fn to_wide(s: &str) -> Vec<u16> {
        OsStr::new(s).encode_wide().chain(Some(0)).collect()
    }

    fn query_header_string(h_request: *mut core::ffi::c_void, query_flag: u32) -> Option<String> {
        let mut size_bytes: u32 = 0;
        let _ = unsafe {
            WinHttpQueryHeaders(
                h_request,
                query_flag,
                PCWSTR::null(),
                None,
                &mut size_bytes,
                std::ptr::null_mut(),
            )
        };
        if size_bytes == 0 || size_bytes > 32 * 1024 {
            return None;
        }
        let mut buf = vec![0u16; (size_bytes as usize).div_ceil(2)];
        let ok = unsafe {
            WinHttpQueryHeaders(
                h_request,
                query_flag,
                PCWSTR::null(),
                Some(buf.as_mut_ptr() as *mut core::ffi::c_void),
                &mut size_bytes,
                std::ptr::null_mut(),
            )
        };
        if ok.is_err() {
            return None;
        }
        let utf16_len = (size_bytes as usize) / 2;
        let slice = &buf[..utf16_len.min(buf.len())];
        let trimmed_len = slice.iter().position(|&c| c == 0).unwrap_or(slice.len());
        let text = String::from_utf16_lossy(&slice[..trimmed_len])
            .trim()
            .to_string();
        if text.is_empty() {
            None
        } else {
            Some(text)
        }
    }

    fn query_status_code(h_request: *mut core::ffi::c_void) -> Result<u16, String> {
        let mut status: u32 = 0;
        let mut size = std::mem::size_of::<u32>() as u32;
        unsafe {
            WinHttpQueryHeaders(
                h_request,
                WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
                PCWSTR::null(),
                Some((&mut status as *mut u32).cast()),
                &mut size,
                std::ptr::null_mut(),
            )
        }
        .map_err(|e| format!("读取 HTTP 状态码失败: {e}"))?;
        Ok(status as u16)
    }

    fn open_and_send(
        url: &str,
        headers: &[(&str, &str)],
        timeout_ms: u32,
        read_timeout_ms: u32,
    ) -> Result<(WinHttpHandle, WinHttpHandle, WinHttpHandle, u16), String> {
        let (host, path_and_query, _) =
            parse_strict_https_url(url).ok_or_else(|| format!("无效的 HTTPS URL: {url}"))?;
        let user_agent = headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case("user-agent"))
            .map(|(_, v)| *v)
            .unwrap_or("DiskPulse-Updater");
        let ua_w = to_wide(user_agent);
        let session = unsafe {
            WinHttpOpen(
                PCWSTR(ua_w.as_ptr()),
                WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY,
                PCWSTR::null(),
                PCWSTR::null(),
                0,
            )
        };
        if session.is_null() {
            return Err("初始化 Windows WinHTTP 会话失败".to_string());
        }
        let session = WinHttpHandle(session);

        let _ = unsafe {
            WinHttpSetTimeouts(
                session.0,
                timeout_ms as i32,
                timeout_ms as i32,
                timeout_ms as i32,
                read_timeout_ms as i32,
            )
        };

        let host_w = to_wide(&host);
        let connect = unsafe { WinHttpConnect(session.0, PCWSTR(host_w.as_ptr()), 443, 0) };
        if connect.is_null() {
            return Err(format!("连接主机 {host} 失败"));
        }
        let connect = WinHttpHandle(connect);

        let verb_w = to_wide("GET");
        let path_w = to_wide(&path_and_query);
        let request = unsafe {
            WinHttpOpenRequest(
                connect.0,
                PCWSTR(verb_w.as_ptr()),
                PCWSTR(path_w.as_ptr()),
                PCWSTR::null(),
                PCWSTR::null(),
                std::ptr::null(),
                WINHTTP_FLAG_SECURE,
            )
        };
        if request.is_null() {
            return Err("创建 WinHTTP 请求失败".to_string());
        }
        let request = WinHttpHandle(request);

        // Disable automatic redirects so every redirect hop is verified against our GitHub allowlist.
        let disable_flag: u32 = WINHTTP_DISABLE_REDIRECTS;
        unsafe {
            WinHttpSetOption(
                Some(request.0),
                WINHTTP_OPTION_DISABLE_FEATURE,
                Some(std::slice::from_raw_parts(
                    (&disable_flag as *const u32).cast::<u8>(),
                    std::mem::size_of::<u32>(),
                )),
            )
        }
        .map_err(|e| format!("配置 WinHTTP 重定向拦截失败: {e}"))?;

        let mut header_block = String::new();
        for (k, v) in headers {
            if k.eq_ignore_ascii_case("user-agent") {
                continue;
            }
            header_block.push_str(k);
            header_block.push_str(": ");
            header_block.push_str(v);
            header_block.push_str("\r\n");
        }
        let header_w = if header_block.is_empty() {
            None
        } else {
            Some(to_wide(&header_block))
        };

        unsafe {
            WinHttpSendRequest(
                request.0,
                header_w.as_deref().map(|w| &w[..w.len() - 1]),
                None,
                0,
                0,
                0,
            )
        }
        .map_err(|e| format!("发送网络请求失败（请检查网络连接或代理设置）: {e}"))?;

        unsafe { WinHttpReceiveResponse(request.0, std::ptr::null_mut()) }
            .map_err(|e| format!("接收服务器响应超时或失败: {e}"))?;

        let status = query_status_code(request.0)?;
        Ok((session, connect, request, status))
    }

    impl UpdateHttpClient for WinHttpUpdateClient {
        fn get_text(
            &self,
            url: &str,
            headers: &[(&str, &str)],
            timeout_ms: u32,
            max_bytes: usize,
        ) -> Result<HttpTextResponse, String> {
            let (_session, _connect, request, status) =
                open_and_send(url, headers, timeout_ms, timeout_ms)?;
            let mut resp_headers = HashMap::new();
            if let Some(etag) = query_header_string(request.0, WINHTTP_QUERY_ETAG) {
                resp_headers.insert("etag".to_string(), etag);
            }
            if let Some(loc) = query_header_string(request.0, WINHTTP_QUERY_LOCATION) {
                resp_headers.insert("location".to_string(), loc);
            }
            if let Some(cl) = query_header_string(request.0, WINHTTP_QUERY_CONTENT_LENGTH) {
                resp_headers.insert("content-length".to_string(), cl);
            }

            if status == 304 || (300..400).contains(&status) {
                return Ok(HttpTextResponse {
                    status,
                    headers: resp_headers,
                    body: String::new(),
                });
            }

            let mut body = Vec::new();
            let mut chunk = vec![0u8; 16 * 1024];
            loop {
                let mut avail: u32 = 0;
                unsafe { WinHttpQueryDataAvailable(request.0, &mut avail) }
                    .map_err(|e| format!("查询响应数据失败: {e}"))?;
                if avail == 0 {
                    break;
                }
                let to_read = (avail as usize).min(chunk.len());
                let mut read_len: u32 = 0;
                unsafe {
                    WinHttpReadData(
                        request.0,
                        chunk.as_mut_ptr().cast(),
                        to_read as u32,
                        &mut read_len,
                    )
                }
                .map_err(|e| format!("读取响应数据失败: {e}"))?;
                if read_len == 0 {
                    break;
                }
                if body.len().saturating_add(read_len as usize) > max_bytes {
                    return Err("服务器响应体积超出安全上限，已中止".to_string());
                }
                body.extend_from_slice(&chunk[..read_len as usize]);
            }

            Ok(HttpTextResponse {
                status,
                headers: resp_headers,
                body: String::from_utf8_lossy(&body).into_owned(),
            })
        }

        fn download_to_file(
            &self,
            url: &str,
            headers: &[(&str, &str)],
            dest_path: &Path,
            max_bytes: u64,
            cancel_flag: &AtomicBool,
            on_progress: &mut dyn FnMut(DownloadProgressSample),
        ) -> Result<HttpDownloadOutcome, String> {
            let (_session, _connect, request, status) =
                open_and_send(url, headers, CHECKSUM_TIMEOUT_MS, DOWNLOAD_READ_TIMEOUT_MS)?;
            let location = query_header_string(request.0, WINHTTP_QUERY_LOCATION);
            let total_bytes = query_header_string(request.0, WINHTTP_QUERY_CONTENT_LENGTH)
                .and_then(|s| s.parse::<u64>().ok());

            if (300..400).contains(&status) {
                return Ok(HttpDownloadOutcome {
                    status,
                    location,
                    bytes_written: 0,
                    total_bytes,
                    sha256_hex: String::new(),
                });
            }
            if status != 200 {
                return Ok(HttpDownloadOutcome {
                    status,
                    location,
                    bytes_written: 0,
                    total_bytes,
                    sha256_hex: String::new(),
                });
            }
            if let Some(total) = total_bytes {
                if total > max_bytes {
                    return Err("安装包体积超出安全上限，已中止下载".to_string());
                }
            }

            if let Some(parent) = dest_path.parent() {
                fs::create_dir_all(parent).map_err(|e| format!("创建更新下载目录失败: {e}"))?;
            }
            let mut file =
                File::create(dest_path).map_err(|e| format!("创建临时下载文件失败: {e}"))?;
            let mut hasher = Sha256::new();
            let mut written: u64 = 0;
            let mut buf = vec![0u8; 64 * 1024];
            let started = Instant::now();
            let mut last_emit = Instant::now();

            loop {
                if cancel_flag.load(Ordering::Acquire) {
                    drop(file);
                    let _ = fs::remove_file(dest_path);
                    return Err("__CANCELLED__".to_string());
                }
                let mut avail: u32 = 0;
                unsafe { WinHttpQueryDataAvailable(request.0, &mut avail) }
                    .map_err(|e| format!("下载连接中断: {e}"))?;
                if avail == 0 {
                    break;
                }
                let to_read = (avail as usize).min(buf.len());
                let mut read_len: u32 = 0;
                unsafe {
                    WinHttpReadData(
                        request.0,
                        buf.as_mut_ptr().cast(),
                        to_read as u32,
                        &mut read_len,
                    )
                }
                .map_err(|e| format!("读取下载数据流失败: {e}"))?;
                if read_len == 0 {
                    break;
                }
                let slice = &buf[..read_len as usize];
                written = written.saturating_add(slice.len() as u64);
                if written > max_bytes {
                    drop(file);
                    let _ = fs::remove_file(dest_path);
                    return Err("下载文件体积超出安全上限，已中止".to_string());
                }
                file.write_all(slice)
                    .map_err(|e| format!("写入临时更新包失败: {e}"))?;
                hasher.update(slice);

                if last_emit.elapsed() >= PROGRESS_EMIT_INTERVAL {
                    let secs = started.elapsed().as_secs_f64().max(0.001);
                    let bps = (written as f64 / secs) as u64;
                    on_progress(DownloadProgressSample {
                        downloaded_bytes: written,
                        total_bytes,
                        bytes_per_second: bps,
                    });
                    last_emit = Instant::now();
                }
            }
            file.sync_all()
                .map_err(|e| format!("同步更新包到磁盘失败: {e}"))?;
            let secs = started.elapsed().as_secs_f64().max(0.001);
            on_progress(DownloadProgressSample {
                downloaded_bytes: written,
                total_bytes,
                bytes_per_second: (written as f64 / secs) as u64,
            });

            let digest = hasher.finalize();
            let sha256_hex = digest
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect::<String>();
            Ok(HttpDownloadOutcome {
                status,
                location: None,
                bytes_written: written,
                total_bytes,
                sha256_hex,
            })
        }
    }

    /// Unused helper kept strictly private to silence unused import lints when PWSTR is referenced.
    #[allow(dead_code)]
    fn _pwstr_marker(_: PWSTR) {}
}

/// Offline fallback HTTP client used when no network transport is wired (non-Windows / tests).
pub struct OfflineUpdateHttpClient;

impl UpdateHttpClient for OfflineUpdateHttpClient {
    fn get_text(
        &self,
        _url: &str,
        _headers: &[(&str, &str)],
        _timeout_ms: u32,
        _max_bytes: usize,
    ) -> Result<HttpTextResponse, String> {
        Err("当前测试/离线环境未启用网络访问".to_string())
    }

    fn download_to_file(
        &self,
        _url: &str,
        _headers: &[(&str, &str)],
        _dest_path: &Path,
        _max_bytes: u64,
        _cancel_flag: &AtomicBool,
        _on_progress: &mut dyn FnMut(DownloadProgressSample),
    ) -> Result<HttpDownloadOutcome, String> {
        Err("当前测试/离线环境未启用网络访问".to_string())
    }
}

#[derive(Debug, Deserialize)]
struct GitHubReleaseAssetPayload {
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    size: Option<u64>,
    #[serde(default)]
    browser_download_url: Option<String>,
}

#[derive(Debug, Deserialize)]
struct GitHubReleasePayload {
    #[serde(default)]
    tag_name: Option<String>,
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    html_url: Option<String>,
    #[serde(default)]
    published_at: Option<String>,
    #[serde(default)]
    prerelease: bool,
    #[serde(default)]
    draft: bool,
    #[serde(default)]
    body: Option<String>,
    #[serde(default)]
    assets: Vec<GitHubReleaseAssetPayload>,
}

#[derive(Debug, Clone)]
struct CachedReleaseSnapshot {
    include_prerelease: bool,
    etag: Option<String>,
    latest_version: String,
    release_tag: String,
    release_name: Option<String>,
    release_url: String,
    published_at: Option<String>,
    prerelease: bool,
    release_notes: Option<String>,
    assets: Vec<AppUpdateAssetSummaryDto>,
    checked_at: i64,
}

fn sanitize_release_notes(raw: Option<&str>) -> Option<String> {
    let text = raw?.replace("\r\n", "\n").trim().to_string();
    if text.is_empty() {
        return None;
    }
    if text.chars().count() > MAX_RELEASE_NOTES_CHARS {
        let clipped: String = text.chars().take(MAX_RELEASE_NOTES_CHARS).collect();
        Some(format!(
            "{}\n\n…（完整更新日志请前往 GitHub Release 页面查看）",
            clipped.trim_end()
        ))
    } else {
        Some(text)
    }
}

fn extract_release_snapshot(
    payload: &GitHubReleasePayload,
    include_prerelease: bool,
    etag: Option<String>,
    checked_at: i64,
    repo_owner: &str,
    repo_name: &str,
) -> Option<CachedReleaseSnapshot> {
    if payload.draft {
        return None;
    }
    let release_tag = payload.tag_name.as_deref()?.trim().to_string();
    let parsed = SemVer::parse(&release_tag)?;
    let fallback_url =
        format!("https://github.com/{repo_owner}/{repo_name}/releases/tag/{release_tag}");
    let release_url = payload
        .html_url
        .as_deref()
        .and_then(|u| sanitize_github_release_url(u, repo_owner, repo_name))
        .unwrap_or(fallback_url);
    let release_name = payload
        .name
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| s.chars().take(160).collect());
    let published_at = payload
        .published_at
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| s.chars().take(64).collect());

    let mut assets = Vec::new();
    for item in &payload.assets {
        let Some(name) = item
            .name
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        else {
            continue;
        };
        let Some(url) = item
            .browser_download_url
            .as_deref()
            .and_then(|u| sanitize_github_release_url(u, repo_owner, repo_name))
        else {
            continue;
        };
        assets.push(AppUpdateAssetSummaryDto {
            name: name.chars().take(160).collect(),
            size_bytes: item.size.unwrap_or(0),
            download_url: url,
            kind: classify_asset_kind(name),
        });
        if assets.len() >= MAX_ASSETS {
            break;
        }
    }

    Some(CachedReleaseSnapshot {
        include_prerelease,
        etag,
        latest_version: parsed.normalized,
        release_tag,
        release_name,
        release_url,
        published_at,
        prerelease: payload.prerelease,
        release_notes: sanitize_release_notes(payload.body.as_deref()),
        assets,
        checked_at,
    })
}

fn pick_best_release_from_list(
    list: &[GitHubReleasePayload],
    include_prerelease: bool,
    etag: Option<String>,
    checked_at: i64,
    repo_owner: &str,
    repo_name: &str,
) -> Option<CachedReleaseSnapshot> {
    let mut best: Option<CachedReleaseSnapshot> = None;
    for item in list {
        if item.draft || (!include_prerelease && item.prerelease) {
            continue;
        }
        let Some(snap) = extract_release_snapshot(
            item,
            include_prerelease,
            etag.clone(),
            checked_at,
            repo_owner,
            repo_name,
        ) else {
            continue;
        };
        let is_better = match &best {
            None => true,
            Some(prev) => is_version_newer(&snap.latest_version, &prev.latest_version),
        };
        if is_better {
            best = Some(snap);
        }
    }
    best
}

fn current_epoch_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

/// Configuration JSON written for the detached Windows portable update helper script.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WindowsPortableUpdateHelperConfig {
    pub old_pid: u32,
    pub package_zip_path: String,
    pub target_exe_path: String,
    pub install_dir: String,
    pub rollback_dir: String,
    pub staging_dir: String,
    pub version_dir: String,
    pub target_version: String,
    pub log_path: String,
}

/// Builds the ASCII-only Windows PowerShell portable self-update script.
///
/// Design invariants (aligned with Patchbay's `AppUpdateLauncher`):
/// - Reads all runtime paths from a UTF-8 JSON file (`-ConfigPath`) to avoid shell metacharacter
///   or Unicode path mangling.
/// - Waits cleanly for the old `diskpulse.exe` process tree to exit and unlock.
/// - Extracts the SHA-256 verified portable ZIP into an isolated staging directory.
/// - Replaces only program files (`diskpulse.exe`, `diskpulse-helper.exe`, `diskpulse-cli.exe`,
///   `DiskPulseSvc.exe`, `rules/`, `skills/`, `PORTABLE-README.txt`, `SHA256SUMS.txt`) and
///   **never touches `<install_dir>\data\`**.
/// - Maintains a rollback backup and automatically restores previous binaries if replacement fails.
pub fn build_windows_portable_update_script() -> String {
    let lines = [
        "param(",
        "  [Parameter(Mandatory = $true)][string]$ConfigPath",
        ")",
        "",
        "$ErrorActionPreference = \"Stop\"",
        "Add-Type -AssemblyName System.IO.Compression.FileSystem",
        "",
        "$LogPath = \"\"",
        "function Write-UpdateLog([string]$Message) {",
        "  if (-not $LogPath) { return }",
        "  try {",
        "    $logDir = Split-Path -Parent $LogPath",
        "    if ($logDir -and (-not (Test-Path -LiteralPath $logDir))) {",
        "      [System.IO.Directory]::CreateDirectory($logDir) | Out-Null",
        "    }",
        "    $ts = [DateTime]::UtcNow.ToString(\"yyyy-MM-ddTHH:mm:ss.fffZ\")",
        "    $line = \"$ts $Message\" + [Environment]::NewLine",
        "    [System.IO.File]::AppendAllText($LogPath, $line, [System.Text.UTF8Encoding]::new($false))",
        "  } catch {}",
        "}",
        "",
        "function Get-InstallDirPids([string]$DirPrefix) {",
        "  $pids = @()",
        "  if (-not $DirPrefix) { return $pids }",
        "  try {",
        "    $procs = Get-CimInstance -ClassName Win32_Process -ErrorAction SilentlyContinue | Where-Object {",
        "      $_.ExecutablePath -and $_.ExecutablePath.StartsWith($DirPrefix, [System.StringComparison]::OrdinalIgnoreCase)",
        "    }",
        "    foreach ($p in $procs) {",
        "      if ($p.ProcessId -and ([int]$p.ProcessId -ne $PID)) {",
        "        $pids += [int]$p.ProcessId",
        "      }",
        "    }",
        "  } catch {}",
        "  return $pids",
        "}",
        "",
        "try {",
        "  if (-not (Test-Path -LiteralPath $ConfigPath)) { exit 1 }",
        "  $cfg = Get-Content -LiteralPath $ConfigPath -Raw -Encoding UTF8 | ConvertFrom-Json",
        "  $OldPid = [int]$cfg.oldPid",
        "  $ZipPath = [string]$cfg.packageZipPath",
        "  $TargetExePath = [string]$cfg.targetExePath",
        "  $InstallDir = ([string]$cfg.installDir).TrimEnd('\\')",
        "  $RollbackDir = [string]$cfg.rollbackDir",
        "  $StagingDir = [string]$cfg.stagingDir",
        "  $VersionDir = [string]$cfg.versionDir",
        "  $TargetVersion = [string]$cfg.targetVersion",
        "  $LogPath = [string]$cfg.logPath",
        "",
        "  Write-UpdateLog \"helper.started oldPid=$OldPid targetVersion=$TargetVersion installDir=$InstallDir\"",
        "",
        "  # Wait for primary DiskPulse UI process to exit cleanly",
        "  $deadline = (Get-Date).AddSeconds(30)",
        "  while ((Get-Date) -lt $deadline) {",
        "    $existing = Get-Process -Id $OldPid -ErrorAction SilentlyContinue",
        "    if ($null -eq $existing) { break }",
        "    Start-Sleep -Milliseconds 250",
        "  }",
        "  if ($null -ne (Get-Process -Id $OldPid -ErrorAction SilentlyContinue)) {",
        "    Write-UpdateLog \"helper.abort old_pid_still_running=$OldPid\"",
        "    exit 1",
        "  }",
        "",
        "  # Wait for lingering processes inside InstallDir (e.g. helper or WebView2 children)",
        "  $dirPrefix = \"$InstallDir\\\"",
        "  $childDeadline = (Get-Date).AddSeconds(15)",
        "  while ((Get-Date) -lt $childDeadline) {",
        "    $remaining = @(Get-InstallDirPids $dirPrefix)",
        "    if ($remaining.Count -eq 0) { break }",
        "    Start-Sleep -Milliseconds 250",
        "  }",
        "",
        "  # Wait for target exe file lock release",
        "  for ($i = 0; $i -lt 80; $i++) {",
        "    try {",
        "      $s = [System.IO.File]::Open($TargetExePath, [System.IO.FileMode]::Open, [System.IO.FileAccess]::ReadWrite, [System.IO.FileShare]::None)",
        "      $s.Close()",
        "      break",
        "    } catch {",
        "      Start-Sleep -Milliseconds 250",
        "    }",
        "  }",
        "",
        "  if (Test-Path -LiteralPath $StagingDir) { Remove-Item -LiteralPath $StagingDir -Recurse -Force }",
        "  [System.IO.Directory]::CreateDirectory($StagingDir) | Out-Null",
        "  [System.IO.Compression.ZipFile]::ExtractToDirectory($ZipPath, $StagingDir)",
        "",
        "  # Portable archives contain a single top-level DiskPulse-vX.Y.Z-win64-portable directory",
        "  $sourceRoot = $StagingDir",
        "  $topItems = @(Get-ChildItem -LiteralPath $StagingDir -Force)",
        "  if ($topItems.Count -eq 1 -and $topItems[0].PSIsContainer) {",
        "    $sourceRoot = $topItems[0].FullName",
        "  }",
        "  if (-not (Test-Path -LiteralPath (Join-Path $sourceRoot 'diskpulse.exe'))) {",
        "    throw 'Extracted archive is missing diskpulse.exe'",
        "  }",
        "",
        "  if (Test-Path -LiteralPath $RollbackDir) { Remove-Item -LiteralPath $RollbackDir -Recurse -Force }",
        "  [System.IO.Directory]::CreateDirectory($RollbackDir) | Out-Null",
        "",
        "  # Never touch user data directory; only replace distribution files/folders",
        "  $distItems = @(Get-ChildItem -LiteralPath $sourceRoot -Force | Where-Object { $_.Name -ine 'data' })",
        "  $backedUp = New-Object System.Collections.Generic.List[string]",
        "  $replaced = $false",
        "",
        "  try {",
        "    foreach ($item in $distItems) {",
        "      $destPath = Join-Path $InstallDir $item.Name",
        "      if (Test-Path -LiteralPath $destPath) {",
        "        $bakPath = Join-Path $RollbackDir $item.Name",
        "        Copy-Item -LiteralPath $destPath -Destination $bakPath -Recurse -Force",
        "        $backedUp.Add($item.Name)",
        "      }",
        "    }",
        "    foreach ($item in $distItems) {",
        "      $destPath = Join-Path $InstallDir $item.Name",
        "      if ($item.PSIsContainer) {",
        "        if (Test-Path -LiteralPath $destPath) { Remove-Item -LiteralPath $destPath -Recurse -Force }",
        "        Copy-Item -LiteralPath $item.FullName -Destination $destPath -Recurse -Force",
        "      } else {",
        "        Copy-Item -LiteralPath $item.FullName -Destination $destPath -Force",
        "      }",
        "    }",
        "    $replaced = $true",
        "    Write-UpdateLog \"portable.replace.ok items=$($distItems.Count)\"",
        "  } catch {",
        "    Write-UpdateLog (\"portable.replace.error error=\" + $_.Exception.Message)",
        "    foreach ($name in $backedUp) {",
        "      try {",
        "        $bakPath = Join-Path $RollbackDir $name",
        "        $destPath = Join-Path $InstallDir $name",
        "        if (Test-Path -LiteralPath $bakPath) {",
        "          if ((Get-Item -LiteralPath $bakPath).PSIsContainer -and (Test-Path -LiteralPath $destPath)) {",
        "            Remove-Item -LiteralPath $destPath -Recurse -Force -ErrorAction SilentlyContinue",
        "          }",
        "          Copy-Item -LiteralPath $bakPath -Destination $destPath -Recurse -Force",
        "        }",
        "      } catch {}",
        "    }",
        "    Write-UpdateLog 'portable.rollback.attempted'",
        "  }",
        "",
        "  if ($replaced) {",
        "    try { Start-Process -FilePath $TargetExePath | Out-Null; Write-UpdateLog \"portable.relaunch.ok exe=$TargetExePath\" } catch {",
        "      Write-UpdateLog (\"portable.relaunch.error error=\" + $_.Exception.Message)",
        "    }",
        "    try { if (Test-Path -LiteralPath $VersionDir) { Remove-Item -LiteralPath $VersionDir -Recurse -Force -ErrorAction SilentlyContinue } } catch {}",
        "    try { if (Test-Path -LiteralPath $RollbackDir) { Remove-Item -LiteralPath $RollbackDir -Recurse -Force -ErrorAction SilentlyContinue } } catch {}",
        "  } elseif (Test-Path -LiteralPath $TargetExePath) {",
        "    try { Start-Process -FilePath $TargetExePath | Out-Null } catch {}",
        "  }",
        "} catch {",
        "  Write-UpdateLog (\"helper.fatal error=\" + $_.Exception.Message)",
        "} finally {",
        "  try { if ($StagingDir -and (Test-Path -LiteralPath $StagingDir)) { Remove-Item -LiteralPath $StagingDir -Recurse -Force -ErrorAction SilentlyContinue } } catch {}",
        "  try { if ($ConfigPath -and (Test-Path -LiteralPath $ConfigPath)) { Remove-Item -LiteralPath $ConfigPath -Force -ErrorAction SilentlyContinue } } catch {}",
        "  try { if ($PSCommandPath -and (Test-Path -LiteralPath $PSCommandPath)) { Remove-Item -LiteralPath $PSCommandPath -Force -ErrorAction SilentlyContinue } } catch {}",
        "}",
        "",
    ];
    lines.join("\r\n")
}

/// Spawns the detached `cmd.exe /d /s /c -> powershell.exe` helper to apply a verified portable ZIP.
#[cfg(windows)]
pub fn launch_windows_portable_update_helper(
    updates_dir: &Path,
    package_zip_path: &Path,
    target_version: &str,
    install_dir: &Path,
    target_exe_path: &Path,
) -> Result<u32, String> {
    use std::os::windows::process::CommandExt;
    use std::process::{Command, Stdio};

    const DETACHED_PROCESS: u32 = 0x0000_0008;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;

    fs::create_dir_all(updates_dir).map_err(|e| format!("创建更新脚本目录失败: {e}"))?;
    let pid = std::process::id();
    let stamp = format!("{}-{pid}", current_epoch_ms());
    let script_path = updates_dir.join(format!("apply-update-{stamp}.ps1"));
    let config_path = updates_dir.join(format!("apply-update-{stamp}.json"));
    let rollback_dir = updates_dir.join(format!("rollback-{stamp}"));
    let staging_dir = updates_dir.join(format!("staging-{stamp}"));
    let version_dir = package_zip_path
        .parent()
        .unwrap_or(updates_dir)
        .to_path_buf();
    let log_path = updates_dir.join("updater.log");

    let cfg = WindowsPortableUpdateHelperConfig {
        old_pid: pid,
        package_zip_path: package_zip_path.to_string_lossy().into_owned(),
        target_exe_path: target_exe_path.to_string_lossy().into_owned(),
        install_dir: install_dir.to_string_lossy().into_owned(),
        rollback_dir: rollback_dir.to_string_lossy().into_owned(),
        staging_dir: staging_dir.to_string_lossy().into_owned(),
        version_dir: version_dir.to_string_lossy().into_owned(),
        target_version: target_version.to_string(),
        log_path: log_path.to_string_lossy().into_owned(),
    };

    fs::write(&script_path, build_windows_portable_update_script())
        .map_err(|e| format!("写入自更新辅助脚本失败: {e}"))?;
    let cfg_json =
        serde_json::to_string_pretty(&cfg).map_err(|e| format!("序列化自更新配置失败: {e}"))?;
    fs::write(&config_path, cfg_json).map_err(|e| format!("写入自更新配置文件失败: {e}"))?;

    let system_root = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".to_string());
    let cmd_exe = std::env::var("ComSpec")
        .ok()
        .filter(|p| Path::new(p).exists())
        .unwrap_or_else(|| format!(r"{system_root}\System32\cmd.exe"));
    let ps_exe = format!(r"{system_root}\System32\WindowsPowerShell\v1.0\powershell.exe");

    // Wrap PowerShell inside detached cmd.exe /d /s /c and pass paths via environment variables so
    // DETACHED_PROCESS never causes powershell.exe to silently exit with code 0 and special chars
    // in paths (&, ^, %, spaces, Unicode) are handled safely.
    let cmd_line = "\"\"%DISKPULSE_UPDATE_PS_EXE%\" -NoProfile -NonInteractive -ExecutionPolicy Bypass -WindowStyle Hidden -File \"%DISKPULSE_UPDATE_PS_SCRIPT%\" -ConfigPath \"%DISKPULSE_UPDATE_CONFIG_PATH%\"\"";

    let child = Command::new(&cmd_exe)
        .raw_arg("/d /s /c ")
        .raw_arg(cmd_line)
        .env("DISKPULSE_UPDATE_PS_EXE", &ps_exe)
        .env("DISKPULSE_UPDATE_PS_SCRIPT", &script_path)
        .env("DISKPULSE_UPDATE_CONFIG_PATH", &config_path)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .creation_flags(DETACHED_PROCESS | CREATE_NO_WINDOW)
        .spawn()
        .map_err(|e| {
            let _ = fs::remove_file(&script_path);
            let _ = fs::remove_file(&config_path);
            format!("启动自更新辅助进程失败: {e}")
        })?;

    Ok(child.id())
}

#[cfg(not(windows))]
pub fn launch_windows_portable_update_helper(
    _updates_dir: &Path,
    _package_zip_path: &Path,
    _target_version: &str,
    _install_dir: &Path,
    _target_exe_path: &Path,
) -> Result<u32, String> {
    Err("仅 Windows 平台支持自动更新辅助进程".to_string())
}

/// Opens a strictly allowlisted GitHub repository/release HTTPS URL in the user's default browser.
pub fn open_github_release_url(
    raw_url: &str,
    repo_owner: &str,
    repo_name: &str,
) -> Result<(), CommandError> {
    let safe_url =
        sanitize_github_release_url(raw_url, repo_owner, repo_name).ok_or_else(|| {
            CommandError::new(
                "invalid_request",
                "仅允许打开 DiskPulse 官方 GitHub 仓库与 Releases 页面链接",
            )
        })?;

    #[cfg(windows)]
    {
        use std::ffi::OsStr;
        use std::os::windows::ffi::OsStrExt;
        use windows::core::PCWSTR;
        use windows::Win32::UI::Shell::ShellExecuteW;
        use windows::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;

        let verb: Vec<u16> = OsStr::new("open").encode_wide().chain(Some(0)).collect();
        let target: Vec<u16> = OsStr::new(&safe_url).encode_wide().chain(Some(0)).collect();
        let rc = unsafe {
            ShellExecuteW(
                None,
                PCWSTR(verb.as_ptr()),
                PCWSTR(target.as_ptr()),
                PCWSTR::null(),
                PCWSTR::null(),
                SW_SHOWNORMAL,
            )
        };
        if (rc.0 as isize) <= 32 {
            return Err(CommandError::new(
                "open_failed",
                format!("打开浏览器失败（错误码 {}）", rc.0 as isize),
            ));
        }
        Ok(())
    }

    #[cfg(not(windows))]
    {
        let _ = safe_url;
        Err(CommandError::new(
            "unsupported",
            "仅 Windows 支持打开外部链接",
        ))
    }
}

struct UpdaterInner {
    cached_snapshot: Option<CachedReleaseSnapshot>,
    last_result: Option<AppUpdateCheckResultDto>,
    last_error_attempt: Option<(bool, i64)>,
    download_state: AppUpdateDownloadStateDto,
    active_cancel: Option<Arc<AtomicBool>>,
    downloading: bool,
}

/// Thread-safe coordinator for GitHub Releases checking, SHA-256 verified downloads, and
/// detached portable self-update launching.
pub struct AppUpdateManager {
    app_version: String,
    repo_owner: String,
    repo_name: String,
    updates_dir: PathBuf,
    install_env: AppInstallEnvironment,
    http: Arc<dyn UpdateHttpClient>,
    revision_seq: AtomicU64,
    inner: Mutex<UpdaterInner>,
    cooldown_ms: i64,
    error_retry_cooldown_ms: i64,
}

impl AppUpdateManager {
    /// Creates a production updater manager backed by WinHTTP and runtime install probing.
    pub fn new_production(app_version: String, updates_dir: PathBuf) -> Self {
        let (owner, repo) = default_repo_slug();
        let install_env = detect_install_environment(None, cfg!(debug_assertions));
        #[cfg(windows)]
        let http: Arc<dyn UpdateHttpClient> = Arc::new(WinHttpUpdateClient);
        #[cfg(not(windows))]
        let http: Arc<dyn UpdateHttpClient> = Arc::new(OfflineUpdateHttpClient);
        Self::with_dependencies(app_version, owner, repo, updates_dir, install_env, http)
    }

    /// Creates a deterministic updater manager with explicit repo, install env, and HTTP client.
    pub fn with_dependencies(
        app_version: String,
        repo_owner: String,
        repo_name: String,
        updates_dir: PathBuf,
        install_env: AppInstallEnvironment,
        http: Arc<dyn UpdateHttpClient>,
    ) -> Self {
        let normalized_ver =
            normalize_semver_string(&app_version).unwrap_or_else(|| app_version.trim().to_string());
        let initial_dl = AppUpdateDownloadStateDto {
            revision: 0,
            phase: AppUpdateDownloadPhase::Idle,
            install_kind: install_env.install_kind,
            can_auto_install: install_env.can_auto_install,
            unsupported_reason: install_env.unsupported_reason.clone(),
            target_version: None,
            release_tag: None,
            asset_name: None,
            downloaded_bytes: 0,
            total_bytes: None,
            bytes_per_second: 0,
            sha256_expected: None,
            sha256_actual: None,
            verified: false,
            downloaded_file_path: None,
            error_message: None,
            updated_at: current_epoch_ms(),
        };
        Self {
            app_version: normalized_ver,
            repo_owner,
            repo_name,
            updates_dir,
            install_env,
            http,
            revision_seq: AtomicU64::new(0),
            inner: Mutex::new(UpdaterInner {
                cached_snapshot: None,
                last_result: None,
                last_error_attempt: None,
                download_state: initial_dl,
                active_cancel: None,
                downloading: false,
            }),
            cooldown_ms: DEFAULT_AUTO_CHECK_COOLDOWN_MS,
            error_retry_cooldown_ms: DEFAULT_ERROR_RETRY_COOLDOWN_MS,
        }
    }

    /// Returns the configured `(owner, repo)` tuple.
    pub fn repo_slug(&self) -> (&str, &str) {
        (&self.repo_owner, &self.repo_name)
    }

    /// Returns the canonical GitHub Releases web URL.
    pub fn repo_releases_url(&self) -> String {
        format!(
            "https://github.com/{}/{}/releases",
            self.repo_owner, self.repo_name
        )
    }

    /// Returns the cached update check status (re-evaluated against `skipped_version`), if any.
    pub fn get_cached_status(
        &self,
        skipped_version: Option<&str>,
    ) -> Option<AppUpdateCheckResultDto> {
        let guard = self.inner.lock().ok()?;
        if let Some(ref snap) = guard.cached_snapshot {
            return Some(self.build_result_from_snapshot(snap, true, skipped_version));
        }
        guard.last_result.clone()
    }

    /// Returns the latest download/install state snapshot.
    pub fn get_download_state(&self) -> AppUpdateDownloadStateDto {
        self.inner
            .lock()
            .map(|g| g.download_state.clone())
            .unwrap_or_else(|_| AppUpdateDownloadStateDto {
                revision: 0,
                phase: AppUpdateDownloadPhase::Error,
                install_kind: self.install_env.install_kind,
                can_auto_install: self.install_env.can_auto_install,
                unsupported_reason: self.install_env.unsupported_reason.clone(),
                target_version: None,
                release_tag: None,
                asset_name: None,
                downloaded_bytes: 0,
                total_bytes: None,
                bytes_per_second: 0,
                sha256_expected: None,
                sha256_actual: None,
                verified: false,
                downloaded_file_path: None,
                error_message: Some("更新状态锁异常".to_string()),
                updated_at: current_epoch_ms(),
            })
    }

    fn build_result_from_snapshot(
        &self,
        snap: &CachedReleaseSnapshot,
        from_cache: bool,
        skipped_version: Option<&str>,
    ) -> AppUpdateCheckResultDto {
        let skipped_norm = skipped_version.and_then(normalize_semver_string);
        let newer = is_version_newer(&snap.latest_version, &self.app_version);
        let status = if !newer {
            AppUpdateCheckStatus::UpToDate
        } else if skipped_norm.as_deref() == Some(snap.latest_version.as_str()) {
            AppUpdateCheckStatus::Skipped
        } else {
            AppUpdateCheckStatus::UpdateAvailable
        };
        AppUpdateCheckResultDto {
            status,
            current_version: self.app_version.clone(),
            latest_version: Some(snap.latest_version.clone()),
            release_tag: Some(snap.release_tag.clone()),
            release_name: snap.release_name.clone(),
            release_url: Some(snap.release_url.clone()),
            published_at: snap.published_at.clone(),
            prerelease: snap.prerelease,
            release_notes: snap.release_notes.clone(),
            assets: snap.assets.clone(),
            checked_at: snap.checked_at,
            from_cache,
            skipped_version: skipped_norm,
            error_message: None,
            repo_url: self.repo_releases_url(),
        }
    }

    /// Checks GitHub Releases for updates with cooldown, ETag caching, and prerelease filtering.
    pub fn check_for_updates(
        &self,
        force: bool,
        include_prerelease: bool,
        skipped_version: Option<&str>,
    ) -> AppUpdateCheckResultDto {
        let now = current_epoch_ms();
        let (etag_to_send, cached_fallback) = {
            let guard = match self.inner.lock() {
                Ok(g) => g,
                Err(_) => {
                    return self.error_result("更新器内部锁异常", now, skipped_version);
                }
            };
            if !force {
                if let Some(ref snap) = guard.cached_snapshot {
                    if snap.include_prerelease == include_prerelease
                        && now.saturating_sub(snap.checked_at) < self.cooldown_ms
                    {
                        return self.build_result_from_snapshot(snap, true, skipped_version);
                    }
                }
                if let Some((err_pre, err_at)) = guard.last_error_attempt {
                    if err_pre == include_prerelease
                        && now.saturating_sub(err_at) < self.error_retry_cooldown_ms
                    {
                        if let Some(ref prev) = guard.last_result {
                            return prev.clone();
                        }
                    }
                }
            }
            let matching_snap = guard
                .cached_snapshot
                .as_ref()
                .filter(|s| s.include_prerelease == include_prerelease)
                .cloned();
            let etag = matching_snap.as_ref().and_then(|s| s.etag.clone());
            (etag, matching_snap)
        };

        let api_url = if include_prerelease {
            format!(
                "https://api.github.com/repos/{}/{}/releases?per_page=10",
                self.repo_owner, self.repo_name
            )
        } else {
            format!(
                "https://api.github.com/repos/{}/{}/releases/latest",
                self.repo_owner, self.repo_name
            )
        };
        let Some(safe_api_url) =
            sanitize_github_api_url(&api_url, &self.repo_owner, &self.repo_name)
        else {
            return self.error_result(
                "GitHub Releases API 地址未通过白名单校验",
                now,
                skipped_version,
            );
        };

        let ua = format!("DiskPulse/{}", self.app_version);
        let mut req_headers: Vec<(&str, &str)> = vec![
            ("User-Agent", ua.as_str()),
            ("Accept", "application/vnd.github+json"),
            ("X-GitHub-Api-Version", "2022-11-28"),
        ];
        if let Some(ref etag) = etag_to_send {
            req_headers.push(("If-None-Match", etag.as_str()));
        }

        let resp = match self.http.get_text(
            &safe_api_url,
            &req_headers,
            DEFAULT_API_TIMEOUT_MS,
            MAX_API_RESPONSE_BYTES,
        ) {
            Ok(r) => r,
            Err(err) => {
                let res = self.error_result(&err, now, skipped_version);
                if let Ok(mut guard) = self.inner.lock() {
                    guard.last_error_attempt = Some((include_prerelease, now));
                    guard.last_result = Some(res.clone());
                }
                return res;
            }
        };

        if resp.status == 304 {
            if let Some(mut snap) = cached_fallback {
                snap.checked_at = now;
                let result = self.build_result_from_snapshot(&snap, true, skipped_version);
                if let Ok(mut guard) = self.inner.lock() {
                    guard.cached_snapshot = Some(snap);
                    guard.last_error_attempt = None;
                    guard.last_result = Some(result.clone());
                }
                return result;
            }
        }

        if resp.status == 404 {
            // Repository has no published stable release yet -> treat cleanly as up-to-date.
            let result = AppUpdateCheckResultDto {
                status: AppUpdateCheckStatus::UpToDate,
                current_version: self.app_version.clone(),
                latest_version: Some(self.app_version.clone()),
                release_tag: None,
                release_name: None,
                release_url: Some(self.repo_releases_url()),
                published_at: None,
                prerelease: false,
                release_notes: None,
                assets: Vec::new(),
                checked_at: now,
                from_cache: false,
                skipped_version: skipped_version.and_then(normalize_semver_string),
                error_message: None,
                repo_url: self.repo_releases_url(),
            };
            if let Ok(mut guard) = self.inner.lock() {
                guard.last_error_attempt = None;
                guard.last_result = Some(result.clone());
            }
            return result;
        }

        if resp.status != 200 {
            let msg = if resp.status == 403 || resp.status == 429 {
                format!(
                    "GitHub API 访问频次受限（HTTP {}），请稍后再试或直接打开 Releases 页面",
                    resp.status
                )
            } else {
                format!("检查更新失败（GitHub API 返回 HTTP {}）", resp.status)
            };
            let res = self.error_result(&msg, now, skipped_version);
            if let Ok(mut guard) = self.inner.lock() {
                guard.last_error_attempt = Some((include_prerelease, now));
                guard.last_result = Some(res.clone());
            }
            return res;
        }

        let etag = resp.headers.get("etag").cloned();
        let parsed_snap = if include_prerelease {
            match serde_json::from_str::<Vec<GitHubReleasePayload>>(&resp.body) {
                Ok(list) => pick_best_release_from_list(
                    &list,
                    true,
                    etag,
                    now,
                    &self.repo_owner,
                    &self.repo_name,
                ),
                Err(e) => {
                    let res = self.error_result(
                        &format!("解析 GitHub Releases 列表失败: {e}"),
                        now,
                        skipped_version,
                    );
                    if let Ok(mut guard) = self.inner.lock() {
                        guard.last_error_attempt = Some((include_prerelease, now));
                        guard.last_result = Some(res.clone());
                    }
                    return res;
                }
            }
        } else {
            match serde_json::from_str::<GitHubReleasePayload>(&resp.body) {
                Ok(payload) => extract_release_snapshot(
                    &payload,
                    false,
                    etag,
                    now,
                    &self.repo_owner,
                    &self.repo_name,
                ),
                Err(e) => {
                    let res = self.error_result(
                        &format!("解析 GitHub Release 元数据失败: {e}"),
                        now,
                        skipped_version,
                    );
                    if let Ok(mut guard) = self.inner.lock() {
                        guard.last_error_attempt = Some((include_prerelease, now));
                        guard.last_result = Some(res.clone());
                    }
                    return res;
                }
            }
        };

        let Some(snap) = parsed_snap else {
            let result = AppUpdateCheckResultDto {
                status: AppUpdateCheckStatus::UpToDate,
                current_version: self.app_version.clone(),
                latest_version: Some(self.app_version.clone()),
                release_tag: None,
                release_name: None,
                release_url: Some(self.repo_releases_url()),
                published_at: None,
                prerelease: false,
                release_notes: None,
                assets: Vec::new(),
                checked_at: now,
                from_cache: false,
                skipped_version: skipped_version.and_then(normalize_semver_string),
                error_message: None,
                repo_url: self.repo_releases_url(),
            };
            if let Ok(mut guard) = self.inner.lock() {
                guard.last_error_attempt = None;
                guard.last_result = Some(result.clone());
            }
            return result;
        };

        let result = self.build_result_from_snapshot(&snap, false, skipped_version);
        if let Ok(mut guard) = self.inner.lock() {
            guard.cached_snapshot = Some(snap);
            guard.last_error_attempt = None;
            guard.last_result = Some(result.clone());
        }
        result
    }

    fn error_result(
        &self,
        message: &str,
        checked_at: i64,
        skipped_version: Option<&str>,
    ) -> AppUpdateCheckResultDto {
        AppUpdateCheckResultDto {
            status: AppUpdateCheckStatus::Error,
            current_version: self.app_version.clone(),
            latest_version: None,
            release_tag: None,
            release_name: None,
            release_url: Some(self.repo_releases_url()),
            published_at: None,
            prerelease: false,
            release_notes: None,
            assets: Vec::new(),
            checked_at,
            from_cache: false,
            skipped_version: skipped_version.and_then(normalize_semver_string),
            error_message: Some(message.to_string()),
            repo_url: self.repo_releases_url(),
        }
    }

    fn set_download_state<F>(
        &self,
        mutate: F,
        emit_progress: &mut dyn FnMut(&AppUpdateDownloadStateDto),
    ) -> AppUpdateDownloadStateDto
    where
        F: FnOnce(&mut AppUpdateDownloadStateDto),
    {
        let next = {
            let mut guard = self.inner.lock().expect("updater mutex poisoned");
            mutate(&mut guard.download_state);
            guard.download_state.revision = self.revision_seq.fetch_add(1, Ordering::Relaxed) + 1;
            guard.download_state.updated_at = current_epoch_ms();
            guard.download_state.clone()
        };
        emit_progress(&next);
        next
    }

    fn get_text_with_safe_redirects(&self, initial_url: &str) -> Result<String, String> {
        let mut current =
            sanitize_github_release_url(initial_url, &self.repo_owner, &self.repo_name)
                .ok_or_else(|| "校验文件下载地址未通过 GitHub 安全白名单校验".to_string())?;
        let ua = format!("DiskPulse/{}", self.app_version);
        let headers = [("User-Agent", ua.as_str())];

        for _ in 0..=MAX_REDIRECTS {
            let resp =
                self.http
                    .get_text(&current, &headers, CHECKSUM_TIMEOUT_MS, MAX_CHECKSUM_BYTES)?;
            if matches!(resp.status, 301 | 302 | 303 | 307 | 308) {
                let Some(loc) = resp.headers.get("location") else {
                    return Err(format!(
                        "校验文件下载重定向缺少 Location（HTTP {}）",
                        resp.status
                    ));
                };
                current = sanitize_github_release_url(loc, &self.repo_owner, &self.repo_name)
                    .ok_or_else(|| "校验文件重定向目标不在 GitHub 白名单内，已拦截".to_string())?;
                continue;
            }
            if resp.status != 200 {
                return Err(format!("拉取 SHA-256 校验文件失败（HTTP {}）", resp.status));
            }
            return Ok(resp.body);
        }
        Err("校验文件下载重定向次数过多，已中止".to_string())
    }

    fn download_with_safe_redirects(
        &self,
        initial_url: &str,
        dest_path: &Path,
        cancel_flag: &AtomicBool,
        on_progress: &mut dyn FnMut(DownloadProgressSample),
    ) -> Result<HttpDownloadOutcome, String> {
        let mut current =
            sanitize_github_release_url(initial_url, &self.repo_owner, &self.repo_name)
                .ok_or_else(|| "更新包下载地址未通过 GitHub 安全白名单校验".to_string())?;
        let ua = format!("DiskPulse/{}", self.app_version);
        let headers = [("User-Agent", ua.as_str())];

        for _ in 0..=MAX_REDIRECTS {
            let out = self.http.download_to_file(
                &current,
                &headers,
                dest_path,
                MAX_PACKAGE_BYTES,
                cancel_flag,
                on_progress,
            )?;
            if matches!(out.status, 301 | 302 | 303 | 307 | 308) {
                let Some(loc) = out.location else {
                    return Err(format!(
                        "更新包下载重定向缺少 Location（HTTP {}）",
                        out.status
                    ));
                };
                current = sanitize_github_release_url(&loc, &self.repo_owner, &self.repo_name)
                    .ok_or_else(|| {
                        "更新包重定向目标不在 GitHub 白名单内，已安全拦截".to_string()
                    })?;
                continue;
            }
            if out.status != 200 {
                return Err(format!("下载更新包失败（HTTP {}）", out.status));
            }
            return Ok(out);
        }
        Err("更新包下载重定向次数过多，已中止".to_string())
    }

    /// Downloads the portable ZIP asset for the latest checked release and strictly verifies its
    /// SHA-256 digest against the release's checksum asset.
    pub fn download_latest_update<F>(
        &self,
        include_prerelease: bool,
        skipped_version: Option<&str>,
        mut emit_progress: F,
    ) -> AppUpdateDownloadStateDto
    where
        F: FnMut(&AppUpdateDownloadStateDto),
    {
        if !self.install_env.can_auto_install {
            let reason = self
                .install_env
                .unsupported_reason
                .clone()
                .unwrap_or_else(|| "当前运行环境不支持应用内一键更新".to_string());
            return self.set_download_state(
                |s| {
                    s.phase = AppUpdateDownloadPhase::Error;
                    s.error_message = Some(reason);
                },
                &mut emit_progress,
            );
        }

        // Prevent concurrent overlapping downloads.
        {
            let guard = self.inner.lock().expect("updater mutex poisoned");
            if guard.downloading {
                return guard.download_state.clone();
            }
        }

        let release = self
            .get_cached_status(skipped_version)
            .filter(|r| r.latest_version.is_some())
            .unwrap_or_else(|| self.check_for_updates(false, include_prerelease, skipped_version));

        let Some(target_version) = release.latest_version.clone() else {
            return self.set_download_state(
                |s| {
                    s.phase = AppUpdateDownloadPhase::Error;
                    s.error_message = Some(
                        release
                            .error_message
                            .unwrap_or_else(|| "尚未发现可用的新版本，请先检查更新".to_string()),
                    );
                },
                &mut emit_progress,
            );
        };
        if !is_version_newer(&target_version, &self.app_version) {
            return self.set_download_state(
                |s| {
                    s.phase = AppUpdateDownloadPhase::Error;
                    s.error_message = Some(format!("当前已是最新版本 v{}", self.app_version));
                },
                &mut emit_progress,
            );
        }

        let Some(zip_asset) = release
            .assets
            .iter()
            .find(|a| a.kind == AppUpdateAssetKind::PortableZip)
            .cloned()
        else {
            return self.set_download_state(
                |s| {
                    s.phase = AppUpdateDownloadPhase::Error;
                    s.error_message = Some(
                        "该 GitHub Release 未包含绿色便携版压缩包（*portable.zip），请前往网页手动查看。".to_string(),
                    );
                },
                &mut emit_progress,
            );
        };

        // Prefer `<zip_name>.sha256`, falling back to `SHA256SUMS.txt` or any checksum asset.
        let exact_sha_name = format!("{}.sha256", zip_asset.name);
        let checksum_asset = release
            .assets
            .iter()
            .find(|a| a.name.eq_ignore_ascii_case(&exact_sha_name))
            .or_else(|| {
                release
                    .assets
                    .iter()
                    .find(|a| a.kind == AppUpdateAssetKind::Checksums)
            })
            .cloned();

        let Some(checksum_asset) = checksum_asset else {
            return self.set_download_state(
                |s| {
                    s.phase = AppUpdateDownloadPhase::Error;
                    s.error_message = Some(
                        "该 Release 缺少 SHA-256 校验文件（.sha256 / SHA256SUMS.txt），为保证安全已拒绝自动下载。".to_string(),
                    );
                },
                &mut emit_progress,
            );
        };

        let safe_ver = match sanitize_safe_segment(&target_version, "版本号") {
            Ok(v) => v,
            Err(e) => {
                return self.set_download_state(
                    |s| {
                        s.phase = AppUpdateDownloadPhase::Error;
                        s.error_message = Some(e);
                    },
                    &mut emit_progress,
                );
            }
        };
        let safe_asset_name = match sanitize_safe_segment(&zip_asset.name, "文件名") {
            Ok(v) => v,
            Err(e) => {
                return self.set_download_state(
                    |s| {
                        s.phase = AppUpdateDownloadPhase::Error;
                        s.error_message = Some(e);
                    },
                    &mut emit_progress,
                );
            }
        };

        let cancel_flag = Arc::new(AtomicBool::new(false));
        {
            let mut guard = self.inner.lock().expect("updater mutex poisoned");
            if guard.downloading {
                return guard.download_state.clone();
            }
            guard.downloading = true;
            guard.active_cancel = Some(Arc::clone(&cancel_flag));
        }

        // RAII guard ensures `downloading` resets on every exit path.
        struct DownloadResetGuard<'a>(&'a AppUpdateManager);
        impl Drop for DownloadResetGuard<'_> {
            fn drop(&mut self) {
                if let Ok(mut guard) = self.0.inner.lock() {
                    guard.downloading = false;
                    guard.active_cancel = None;
                }
            }
        }
        let _reset_guard = DownloadResetGuard(self);

        let version_dir = self.updates_dir.join(format!("v{safe_ver}"));
        let final_path = version_dir.join(&safe_asset_name);
        let part_path = version_dir.join(format!("{safe_asset_name}.part"));

        self.set_download_state(
            |s| {
                s.phase = AppUpdateDownloadPhase::Downloading;
                s.target_version = Some(target_version.clone());
                s.release_tag = release.release_tag.clone();
                s.asset_name = Some(zip_asset.name.clone());
                s.downloaded_bytes = 0;
                s.total_bytes = if zip_asset.size_bytes > 0 {
                    Some(zip_asset.size_bytes)
                } else {
                    None
                };
                s.bytes_per_second = 0;
                s.sha256_expected = None;
                s.sha256_actual = None;
                s.verified = false;
                s.downloaded_file_path = None;
                s.error_message = None;
            },
            &mut emit_progress,
        );

        let expected_sha = match self.get_text_with_safe_redirects(&checksum_asset.download_url) {
            Ok(body) => {
                let sums = parse_sha256_sums(&body);
                match lookup_expected_sha256(&sums, &zip_asset.name) {
                    Some(hash) => hash,
                    None => {
                        return self.set_download_state(
                            |s| {
                                s.phase = AppUpdateDownloadPhase::Error;
                                s.error_message = Some(format!(
                                    "校验文件 {} 中未找到 {} 的 SHA-256 摘要，已中止下载。",
                                    checksum_asset.name, zip_asset.name
                                ));
                            },
                            &mut emit_progress,
                        );
                    }
                }
            }
            Err(err) => {
                return self.set_download_state(
                    |s| {
                        s.phase = AppUpdateDownloadPhase::Error;
                        s.error_message = Some(err);
                    },
                    &mut emit_progress,
                );
            }
        };

        if cancel_flag.load(Ordering::Acquire) {
            return self.set_download_state(
                |s| {
                    s.phase = AppUpdateDownloadPhase::Cancelled;
                    s.error_message = None;
                },
                &mut emit_progress,
            );
        }

        // Reuse an already-downloaded verified package on disk if its SHA-256 matches.
        if final_path.is_file() {
            if let Ok(existing_sha) = compute_file_sha256(&final_path) {
                if existing_sha == expected_sha {
                    let existing_len = fs::metadata(&final_path).map(|m| m.len()).unwrap_or(0);
                    return self.set_download_state(
                        |s| {
                            s.phase = AppUpdateDownloadPhase::Ready;
                            s.downloaded_bytes = existing_len;
                            s.total_bytes = Some(existing_len);
                            s.bytes_per_second = 0;
                            s.sha256_expected = Some(expected_sha);
                            s.sha256_actual = Some(existing_sha);
                            s.verified = true;
                            s.downloaded_file_path =
                                Some(final_path.to_string_lossy().into_owned());
                            s.error_message = None;
                        },
                        &mut emit_progress,
                    );
                }
            }
            let _ = fs::remove_file(&final_path);
        }

        let outcome = self.download_with_safe_redirects(
            &zip_asset.download_url,
            &part_path,
            &cancel_flag,
            &mut |sample| {
                self.set_download_state(
                    |s| {
                        s.phase = AppUpdateDownloadPhase::Downloading;
                        s.downloaded_bytes = sample.downloaded_bytes;
                        if sample.total_bytes.is_some() {
                            s.total_bytes = sample.total_bytes;
                        }
                        s.bytes_per_second = sample.bytes_per_second;
                    },
                    &mut emit_progress,
                );
            },
        );

        let outcome = match outcome {
            Ok(o) => o,
            Err(err) if err == "__CANCELLED__" => {
                let _ = fs::remove_file(&part_path);
                return self.set_download_state(
                    |s| {
                        s.phase = AppUpdateDownloadPhase::Cancelled;
                        s.bytes_per_second = 0;
                        s.error_message = None;
                    },
                    &mut emit_progress,
                );
            }
            Err(err) => {
                let _ = fs::remove_file(&part_path);
                return self.set_download_state(
                    |s| {
                        s.phase = AppUpdateDownloadPhase::Error;
                        s.bytes_per_second = 0;
                        s.error_message = Some(err);
                    },
                    &mut emit_progress,
                );
            }
        };

        self.set_download_state(
            |s| {
                s.phase = AppUpdateDownloadPhase::Verifying;
                s.downloaded_bytes = outcome.bytes_written;
                s.total_bytes = outcome.total_bytes.or(Some(outcome.bytes_written));
                s.bytes_per_second = 0;
                s.sha256_expected = Some(expected_sha.clone());
            },
            &mut emit_progress,
        );

        if outcome.sha256_hex != expected_sha {
            let _ = fs::remove_file(&part_path);
            return self.set_download_state(
                |s| {
                    s.phase = AppUpdateDownloadPhase::Error;
                    s.sha256_actual = Some(outcome.sha256_hex);
                    s.verified = false;
                    s.error_message = Some(
                        "下载文件 SHA-256 完整性校验未通过，已自动删除损坏文件，请重试或前往 GitHub Releases 手动下载。".to_string(),
                    );
                },
                &mut emit_progress,
            );
        }

        if let Err(err) = fs::rename(&part_path, &final_path) {
            let _ = fs::remove_file(&part_path);
            return self.set_download_state(
                |s| {
                    s.phase = AppUpdateDownloadPhase::Error;
                    s.error_message = Some(format!("落盘已校验更新包失败: {err}"));
                },
                &mut emit_progress,
            );
        }

        self.set_download_state(
            |s| {
                s.phase = AppUpdateDownloadPhase::Ready;
                s.downloaded_bytes = outcome.bytes_written;
                s.total_bytes = Some(outcome.bytes_written);
                s.bytes_per_second = 0;
                s.sha256_expected = Some(expected_sha);
                s.sha256_actual = Some(outcome.sha256_hex);
                s.verified = true;
                s.downloaded_file_path = Some(final_path.to_string_lossy().into_owned());
                s.error_message = None;
            },
            &mut emit_progress,
        )
    }

    /// Cancels an active download (if any).
    pub fn cancel_download(&self) -> AppUpdateDownloadStateDto {
        let mut guard = self.inner.lock().expect("updater mutex poisoned");
        if let Some(ref flag) = guard.active_cancel {
            flag.store(true, Ordering::Release);
        }
        if !guard.downloading && guard.download_state.phase == AppUpdateDownloadPhase::Downloading {
            guard.download_state.phase = AppUpdateDownloadPhase::Cancelled;
            guard.download_state.bytes_per_second = 0;
            guard.download_state.updated_at = current_epoch_ms();
        }
        guard.download_state.clone()
    }

    /// Validates readiness and launches the detached portable update helper.
    pub fn prepare_and_launch_install(
        &self,
        sentinel_running: bool,
        has_active_tasks: bool,
        confirmed_active_tasks: bool,
    ) -> AppUpdateInstallResultDto {
        if !self.install_env.can_auto_install {
            return AppUpdateInstallResultDto {
                started: false,
                should_exit: false,
                helper_pid: None,
                error: Some(
                    self.install_env
                        .unsupported_reason
                        .clone()
                        .unwrap_or_else(|| "当前运行环境不支持原地自动更新".to_string()),
                ),
            };
        }
        if sentinel_running {
            return AppUpdateInstallResultDto {
                started: false,
                should_exit: false,
                helper_pid: None,
                error: Some(
                    "检测到后台哨兵服务（DiskPulseSvc.exe）正在运行并锁定旧版二进制。请先前往「设置 → 后台监控」卸载或停止哨兵服务，再点击立即更新。".to_string(),
                ),
            };
        }
        if has_active_tasks && !confirmed_active_tasks {
            return AppUpdateInstallResultDto {
                started: false,
                should_exit: false,
                helper_pid: None,
                error: Some(
                    "当前有正在执行的扫描或治理任务，请先等待完成或确认强制退出后更新。"
                        .to_string(),
                ),
            };
        }

        let state = self.get_download_state();
        if state.phase != AppUpdateDownloadPhase::Ready || !state.verified {
            return AppUpdateInstallResultDto {
                started: false,
                should_exit: false,
                helper_pid: None,
                error: Some("尚未准备好已通过 SHA-256 校验的更新包，请先完成下载。".to_string()),
            };
        }
        let Some(zip_path_str) = state.downloaded_file_path.as_deref() else {
            return AppUpdateInstallResultDto {
                started: false,
                should_exit: false,
                helper_pid: None,
                error: Some("更新包路径缺失，请重新下载。".to_string()),
            };
        };
        let zip_path = PathBuf::from(zip_path_str);
        if !zip_path.is_file() {
            return AppUpdateInstallResultDto {
                started: false,
                should_exit: false,
                helper_pid: None,
                error: Some("本地更新包已被移动或删除，请重新下载。".to_string()),
            };
        }
        // Re-verify SHA-256 immediately before launching the installer script to guard against TOCTOU.
        if let Some(ref expected) = state.sha256_expected {
            match compute_file_sha256(&zip_path) {
                Ok(actual) if actual == *expected => {}
                _ => {
                    return AppUpdateInstallResultDto {
                        started: false,
                        should_exit: false,
                        helper_pid: None,
                        error: Some(
                            "安装前复验更新包 SHA-256 失败，已中止更新，请重新下载。".to_string(),
                        ),
                    };
                }
            }
        }

        let (Some(install_dir), Some(target_exe)) = (
            self.install_env.install_dir.as_deref(),
            self.install_env.target_exe_path.as_deref(),
        ) else {
            return AppUpdateInstallResultDto {
                started: false,
                should_exit: false,
                helper_pid: None,
                error: Some("无法解析便携版安装目录，请手动替换更新。".to_string()),
            };
        };

        let target_version = state
            .target_version
            .clone()
            .unwrap_or_else(|| "latest".to_string());

        if let Ok(mut guard) = self.inner.lock() {
            guard.download_state.phase = AppUpdateDownloadPhase::Installing;
            guard.download_state.revision = self.revision_seq.fetch_add(1, Ordering::Relaxed) + 1;
            guard.download_state.updated_at = current_epoch_ms();
        }

        match launch_windows_portable_update_helper(
            &self.updates_dir,
            &zip_path,
            &target_version,
            install_dir,
            target_exe,
        ) {
            Ok(pid) => AppUpdateInstallResultDto {
                started: true,
                should_exit: true,
                helper_pid: Some(pid),
                error: None,
            },
            Err(err) => {
                if let Ok(mut guard) = self.inner.lock() {
                    guard.download_state.phase = AppUpdateDownloadPhase::Error;
                    guard.download_state.error_message = Some(err.clone());
                    guard.download_state.updated_at = current_epoch_ms();
                }
                AppUpdateInstallResultDto {
                    started: false,
                    should_exit: false,
                    helper_pid: None,
                    error: Some(err),
                }
            }
        }
    }
}

fn compute_file_sha256(path: &Path) -> Result<String, String> {
    use std::io::Read;
    let mut file = File::open(path).map_err(|e| format!("打开更新包失败: {e}"))?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = file
            .read(&mut buf)
            .map_err(|e| format!("读取更新包校验失败: {e}"))?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    let digest = hasher.finalize();
    Ok(digest.iter().map(|b| format!("{b:02x}")).collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Clone)]
    struct MockDownloadStub {
        status: u16,
        location: Option<String>,
        bytes: Vec<u8>,
    }

    struct MockHttp {
        text_responses: Mutex<HashMap<String, HttpTextResponse>>,
        download_payload: Mutex<Option<MockDownloadStub>>,
    }

    impl MockHttp {
        fn new() -> Self {
            Self {
                text_responses: Mutex::new(HashMap::new()),
                download_payload: Mutex::new(None),
            }
        }

        fn stub_text(&self, url: &str, status: u16, body: &str, headers: Vec<(&str, &str)>) {
            let map = headers
                .into_iter()
                .map(|(k, v)| (k.to_ascii_lowercase(), v.to_string()))
                .collect();
            self.text_responses.lock().unwrap().insert(
                url.to_string(),
                HttpTextResponse {
                    status,
                    headers: map,
                    body: body.to_string(),
                },
            );
        }

        fn stub_download(&self, status: u16, bytes: Vec<u8>) {
            *self.download_payload.lock().unwrap() = Some(MockDownloadStub {
                status,
                location: None,
                bytes,
            });
        }
    }

    impl UpdateHttpClient for MockHttp {
        fn get_text(
            &self,
            url: &str,
            _headers: &[(&str, &str)],
            _timeout_ms: u32,
            _max_bytes: usize,
        ) -> Result<HttpTextResponse, String> {
            self.text_responses
                .lock()
                .unwrap()
                .get(url)
                .cloned()
                .ok_or_else(|| format!("unexpected GET {url}"))
        }

        fn download_to_file(
            &self,
            _url: &str,
            _headers: &[(&str, &str)],
            dest_path: &Path,
            _max_bytes: u64,
            cancel_flag: &AtomicBool,
            on_progress: &mut dyn FnMut(DownloadProgressSample),
        ) -> Result<HttpDownloadOutcome, String> {
            if cancel_flag.load(Ordering::Acquire) {
                return Err("__CANCELLED__".to_string());
            }
            let stub = self
                .download_payload
                .lock()
                .unwrap()
                .clone()
                .ok_or_else(|| "no download stub".to_string())?;
            if stub.status != 200 {
                return Ok(HttpDownloadOutcome {
                    status: stub.status,
                    location: stub.location,
                    bytes_written: 0,
                    total_bytes: None,
                    sha256_hex: String::new(),
                });
            }
            let bytes = stub.bytes;
            if let Some(parent) = dest_path.parent() {
                fs::create_dir_all(parent).unwrap();
            }
            fs::write(dest_path, &bytes).unwrap();
            let mut hasher = Sha256::new();
            hasher.update(&bytes);
            let digest = hasher.finalize();
            let hex: String = digest.iter().map(|b| format!("{b:02x}")).collect();
            on_progress(DownloadProgressSample {
                downloaded_bytes: bytes.len() as u64,
                total_bytes: Some(bytes.len() as u64),
                bytes_per_second: 1024,
            });
            Ok(HttpDownloadOutcome {
                status: 200,
                location: None,
                bytes_written: bytes.len() as u64,
                total_bytes: Some(bytes.len() as u64),
                sha256_hex: hex,
            })
        }
    }

    #[test]
    fn semver_ordering_respects_prerelease_and_numeric_identifiers() {
        assert!(is_version_newer("2.0.0", "2.0.0-rc.1"));
        assert!(is_version_newer("v2.0.1", "2.0.0"));
        assert!(is_version_newer("2.0.0-rc.10", "2.0.0-rc.2"));
        assert!(!is_version_newer("2.0.0-rc.1", "2.0.0"));
        assert!(!is_version_newer("2.0.0", "2.0.0"));
    }

    #[test]
    fn github_url_allowlist_blocks_foreign_hosts_and_credentials() {
        assert!(sanitize_github_release_url(
            "https://github.com/weiweimhy/diskpulse/releases/tag/v2.0.0",
            "weiweimhy",
            "diskpulse"
        )
        .is_some());
        assert!(sanitize_github_release_url(
            "https://objects.githubusercontent.com/github-production-release-asset/foo.zip",
            "weiweimhy",
            "diskpulse"
        )
        .is_some());
        assert!(sanitize_github_release_url(
            "https://github.com/other/repo/releases/download/v2.0.0/evil.zip",
            "weiweimhy",
            "diskpulse"
        )
        .is_none());
        assert!(sanitize_github_release_url(
            "http://github.com/weiweimhy/diskpulse/releases",
            "weiweimhy",
            "diskpulse"
        )
        .is_none());
        assert!(sanitize_github_release_url(
            "https://user:pass@github.com/weiweimhy/diskpulse/releases",
            "weiweimhy",
            "diskpulse"
        )
        .is_none());
    }

    #[test]
    fn sha256_sums_parser_handles_both_standard_and_single_hash_formats() {
        let content = "\
e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855  DiskPulse-v2.1.0-win64-portable.zip
0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef *diskpulse.exe
";
        let sums = parse_sha256_sums(content);
        assert_eq!(
            lookup_expected_sha256(&sums, "DiskPulse-v2.1.0-win64-portable.zip").as_deref(),
            Some("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855")
        );
        let single = parse_sha256_sums(
            "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\r\n",
        );
        assert_eq!(
            lookup_expected_sha256(&single, "any.zip").as_deref(),
            Some("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")
        );
    }

    #[test]
    fn check_download_verify_and_guardrails_end_to_end() {
        let tmp =
            std::env::temp_dir().join(format!("diskpulse-updater-test-{}", current_epoch_ms()));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(&tmp).unwrap();

        let payload_bytes = b"PK\x03\x04fake-portable-zip-bytes".to_vec();
        let mut h = Sha256::new();
        h.update(&payload_bytes);
        let expected_hex: String = h.finalize().iter().map(|b| format!("{b:02x}")).collect();

        let http = Arc::new(MockHttp::new());
        let api_url = "https://api.github.com/repos/weiweimhy/diskpulse/releases/latest";
        let zip_url = "https://github.com/weiweimhy/diskpulse/releases/download/v2.1.0/DiskPulse-v2.1.0-win64-portable.zip";
        let sha_url = "https://github.com/weiweimhy/diskpulse/releases/download/v2.1.0/DiskPulse-v2.1.0-win64-portable.zip.sha256";
        let release_json = serde_json::json!({
            "tag_name": "v2.1.0",
            "name": "DiskPulse v2.1.0",
            "html_url": "https://github.com/weiweimhy/diskpulse/releases/tag/v2.1.0",
            "published_at": "2026-12-30T10:00:00Z",
            "prerelease": false,
            "draft": false,
            "body": "## What's New\n- Faster MFT scanner",
            "assets": [
                {
                    "name": "DiskPulse-v2.1.0-win64-portable.zip",
                    "size": payload_bytes.len(),
                    "browser_download_url": zip_url
                },
                {
                    "name": "DiskPulse-v2.1.0-win64-portable.zip.sha256",
                    "size": 120,
                    "browser_download_url": sha_url
                }
            ]
        })
        .to_string();

        http.stub_text(api_url, 200, &release_json, vec![("etag", "\"v210\"")]);
        http.stub_text(
            sha_url,
            200,
            &format!("{expected_hex}  DiskPulse-v2.1.0-win64-portable.zip\n"),
            vec![],
        );
        http.stub_download(200, payload_bytes.clone());

        let install_env = AppInstallEnvironment {
            install_kind: AppInstallKind::Portable,
            can_auto_install: true,
            unsupported_reason: None,
            install_dir: Some(tmp.join("install")),
            target_exe_path: Some(tmp.join("install").join("diskpulse.exe")),
        };
        let mgr = AppUpdateManager::with_dependencies(
            "2.0.0".to_string(),
            "weiweimhy".to_string(),
            "diskpulse".to_string(),
            tmp.join("updates"),
            install_env,
            http.clone(),
        );

        let check = mgr.check_for_updates(true, false, None);
        assert_eq!(check.status, AppUpdateCheckStatus::UpdateAvailable);
        assert_eq!(check.latest_version.as_deref(), Some("2.1.0"));

        // Skipping 2.1.0 changes cached status to Skipped.
        let skipped = mgr.get_cached_status(Some("2.1.0")).unwrap();
        assert_eq!(skipped.status, AppUpdateCheckStatus::Skipped);

        let mut progress_events = 0usize;
        let dl = mgr.download_latest_update(false, None, |_| {
            progress_events += 1;
        });
        assert_eq!(dl.phase, AppUpdateDownloadPhase::Ready);
        assert!(dl.verified);
        assert_eq!(dl.sha256_actual.as_deref(), Some(expected_hex.as_str()));
        assert!(progress_events >= 2);

        // Sentinel running blocks installation safely.
        let blocked = mgr.prepare_and_launch_install(true, false, false);
        assert!(!blocked.started);
        assert!(blocked
            .error
            .as_deref()
            .unwrap_or("")
            .contains("DiskPulseSvc"));

        // Active tasks without confirmation block installation.
        let blocked_tasks = mgr.prepare_and_launch_install(false, true, false);
        assert!(!blocked_tasks.started);

        // Corrupted checksum rejects download and cleans up file.
        http.stub_download(200, b"tampered-bytes".to_vec());
        let bad_mgr = AppUpdateManager::with_dependencies(
            "2.0.0".to_string(),
            "weiweimhy".to_string(),
            "diskpulse".to_string(),
            tmp.join("updates-bad"),
            AppInstallEnvironment {
                install_kind: AppInstallKind::Portable,
                can_auto_install: true,
                unsupported_reason: None,
                install_dir: Some(tmp.join("install")),
                target_exe_path: Some(tmp.join("install").join("diskpulse.exe")),
            },
            http,
        );
        let bad_dl = bad_mgr.download_latest_update(false, None, |_| {});
        assert_eq!(bad_dl.phase, AppUpdateDownloadPhase::Error);
        assert!(!bad_dl.verified);

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn portable_update_script_protects_user_data_directory() {
        let script = build_windows_portable_update_script();
        assert!(script.is_ascii(), "helper script must stay pure ASCII");
        assert!(script.contains("$_.Name -ine 'data'"));
        assert!(script.contains("ZipFile]::ExtractToDirectory"));
        assert!(script.contains("portable.rollback.attempted"));
    }
}
