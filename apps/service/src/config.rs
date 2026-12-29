//! Service private configuration and cache storage under `%ProgramData%\DiskPulse\`.
//!
//! Enforces Spec 07 §2.1 hard DACL `D:P(A;OICI;GA;;;SY)(A;OICI;GA;;;BA)` so only `LocalSystem`
//! and `BUILTIN\Administrators` can read or write `service-config.json` and `cache\`.

use std::fs;
use std::path::{Path, PathBuf};

use core_protocol::{
    is_valid_sid_syntax, normalize_volume, IpcError, IpcErrorCode, SurgeDetectionConfig,
};
use serde::{Deserialize, Serialize};

use crate::security::validate_windows_sid;

/// Configuration filename inside `%ProgramData%\DiskPulse\`.
pub const SERVICE_CONFIG_FILE_NAME: &str = "service-config.json";
/// Subdirectory storing `<VOL>_meta.json`, `<VOL>_frn.idx`, and `<VOL>_tree.dpt1`.
pub const SERVICE_CACHE_SUBDIR: &str = "cache";
/// Protected SDDL applied to `%ProgramData%\DiskPulse\` and inherited by all children.
pub const PROGRAM_DATA_ACL_SDDL: &str = "D:P(A;OICI;GA;;;SY)(A;OICI;GA;;;BA)";

/// Resolved paths for the Windows Service's private storage directory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServiceDataPaths {
    pub root_dir: PathBuf,
    pub config_path: PathBuf,
    pub cache_dir: PathBuf,
}

impl ServiceDataPaths {
    /// Constructs standard paths rooted at `root_dir`.
    pub fn from_root(root_dir: PathBuf) -> Self {
        let config_path = root_dir.join(SERVICE_CONFIG_FILE_NAME);
        let cache_dir = root_dir.join(SERVICE_CACHE_SUBDIR);
        Self {
            root_dir,
            config_path,
            cache_dir,
        }
    }
}

/// Resolves `%ProgramData%\DiskPulse` (falling back to `C:\ProgramData\DiskPulse`).
pub fn resolve_service_data_dir() -> ServiceDataPaths {
    let base = std::env::var("ProgramData")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(r"C:\ProgramData"));
    ServiceDataPaths::from_root(base.join("DiskPulse"))
}

/// Persistent service configuration stored in `%ProgramData%\DiskPulse\service-config.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ServiceConfig {
    /// Windows SIDs explicitly authorized to connect over the service Named Pipe.
    pub allowed_sids: Vec<String>,
    /// Canonical path to the trusted `diskpulse.exe` binary bound to the same installation.
    pub ui_exe_path: Option<String>,
    /// Canonical volume identifiers monitored by the service (e.g. `["C:"]`).
    pub watched_volumes: Vec<String>,
    /// Rolling window surge thresholds & noise exemptions.
    pub surge_rules: SurgeDetectionConfig,
    /// Opt-in flag permitting `FSCTL_CREATE_USN_JOURNAL` if a watched NTFS volume is inactive.
    pub enable_usn_journal_if_inactive: bool,
    /// When `true`, registered as `SERVICE_DEMAND_START`; otherwise `SERVICE_AUTO_START`.
    pub demand_start: bool,
}

impl Default for ServiceConfig {
    fn default() -> Self {
        Self {
            allowed_sids: Vec::new(),
            ui_exe_path: None,
            watched_volumes: vec!["C:".to_string()],
            surge_rules: SurgeDetectionConfig::default(),
            enable_usn_journal_if_inactive: false,
            demand_start: false,
        }
    }
}

impl ServiceConfig {
    /// Normalizes SIDs, volume identifiers, and clamping bounds.
    pub fn sanitize(&mut self) -> Result<(), IpcError> {
        let mut deduped_sids: Vec<String> = Vec::with_capacity(self.allowed_sids.len());
        for raw in &self.allowed_sids {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                continue;
            }
            validate_windows_sid(trimmed)?;
            if !deduped_sids
                .iter()
                .any(|existing| existing.eq_ignore_ascii_case(trimmed))
            {
                deduped_sids.push(trimmed.to_string());
            }
        }
        self.allowed_sids = deduped_sids;

        let mut deduped_vols: Vec<String> = Vec::new();
        for raw in &self.watched_volumes {
            if let Ok(norm) = normalize_volume(raw) {
                if !deduped_vols.iter().any(|v| v.eq_ignore_ascii_case(&norm)) {
                    deduped_vols.push(norm);
                }
            }
        }
        if deduped_vols.is_empty() {
            deduped_vols.push("C:".to_string());
        }
        self.watched_volumes = deduped_vols;

        self.surge_rules.surge_10m_threshold_bytes = self
            .surge_rules
            .surge_10m_threshold_bytes
            .clamp(256 * 1024 * 1024, 100 * 1024 * 1024 * 1024);
        self.surge_rules.surge_1h_threshold_bytes = self
            .surge_rules
            .surge_1h_threshold_bytes
            .clamp(512 * 1024 * 1024, 500 * 1024 * 1024 * 1024);
        self.surge_rules.cooldown_secs = self.surge_rules.cooldown_secs.clamp(60, 3600);

        if let Some(ref p) = self.ui_exe_path {
            let trimmed = p.trim();
            if trimmed.is_empty() {
                self.ui_exe_path = None;
            } else {
                self.ui_exe_path = Some(trimmed.to_string());
            }
        }
        Ok(())
    }

    /// Ensures `sid` is present in `allowed_sids`. Returns `true` if added.
    pub fn add_allowed_sid(&mut self, sid: &str) -> Result<bool, IpcError> {
        let trimmed = sid.trim();
        validate_windows_sid(trimmed)?;
        if self
            .allowed_sids
            .iter()
            .any(|s| s.eq_ignore_ascii_case(trimmed))
        {
            return Ok(false);
        }
        self.allowed_sids.push(trimmed.to_string());
        Ok(true)
    }

    /// Removes `sid` from `allowed_sids`. Returns `true` if removed.
    pub fn remove_allowed_sid(&mut self, sid: &str) -> Result<bool, IpcError> {
        let trimmed = sid.trim();
        if !is_valid_sid_syntax(trimmed) {
            return Err(IpcError::new(
                IpcErrorCode::InvalidRequest,
                format!("invalid Windows SID syntax: '{trimmed}'"),
            ));
        }
        let before = self.allowed_sids.len();
        self.allowed_sids
            .retain(|s| !s.eq_ignore_ascii_case(trimmed));
        Ok(self.allowed_sids.len() < before)
    }
}

/// Ensures `%ProgramData%\DiskPulse\` and `cache\` exist, and enforces `PROGRAM_DATA_ACL_SDDL`
/// when `enforce_acl` is `true` (production service installation & startup).
pub fn ensure_service_data_dirs(
    paths: &ServiceDataPaths,
    enforce_acl: bool,
) -> Result<(), IpcError> {
    fs::create_dir_all(&paths.root_dir).map_err(|err| {
        IpcError::with_detail(
            IpcErrorCode::InternalError,
            format!(
                "failed to create service data dir '{}'",
                paths.root_dir.display()
            ),
            err.to_string(),
        )
    })?;
    if enforce_acl {
        apply_protected_dir_acl(&paths.root_dir)?;
    }
    fs::create_dir_all(&paths.cache_dir).map_err(|err| {
        IpcError::with_detail(
            IpcErrorCode::InternalError,
            format!(
                "failed to create service cache dir '{}'",
                paths.cache_dir.display()
            ),
            err.to_string(),
        )
    })?;
    if enforce_acl {
        apply_protected_dir_acl(&paths.cache_dir)?;
    }
    Ok(())
}

/// Loads `service-config.json`, or returns `ServiceConfig::default()` if the file does not exist.
pub fn load_or_default_service_config(paths: &ServiceDataPaths) -> Result<ServiceConfig, IpcError> {
    if !paths.config_path.exists() {
        return Ok(ServiceConfig::default());
    }
    let raw = fs::read_to_string(&paths.config_path).map_err(|err| {
        IpcError::with_detail(
            IpcErrorCode::InternalError,
            format!(
                "failed to read service config '{}'",
                paths.config_path.display()
            ),
            err.to_string(),
        )
    })?;
    let mut cfg: ServiceConfig = serde_json::from_str(&raw).map_err(|err| {
        IpcError::with_detail(
            IpcErrorCode::InvalidRequest,
            format!(
                "failed to parse service config '{}'",
                paths.config_path.display()
            ),
            err.to_string(),
        )
    })?;
    cfg.sanitize()?;
    Ok(cfg)
}

/// Atomically persists `service-config.json` via same-directory `.tmp` + rename.
pub fn save_service_config(
    paths: &ServiceDataPaths,
    cfg: &ServiceConfig,
    enforce_acl: bool,
) -> Result<(), IpcError> {
    let mut clean = cfg.clone();
    clean.sanitize()?;
    ensure_service_data_dirs(paths, enforce_acl)?;

    let serialized = serde_json::to_string_pretty(&clean).map_err(|err| {
        IpcError::with_detail(
            IpcErrorCode::InternalError,
            "failed to serialize ServiceConfig",
            err.to_string(),
        )
    })?;

    let tmp_path = paths.root_dir.join(format!(
        "{SERVICE_CONFIG_FILE_NAME}.{}.tmp",
        std::process::id()
    ));
    fs::write(&tmp_path, serialized.as_bytes()).map_err(|err| {
        IpcError::with_detail(
            IpcErrorCode::InternalError,
            format!(
                "failed to write temp service config '{}'",
                tmp_path.display()
            ),
            err.to_string(),
        )
    })?;

    if let Err(err) = fs::rename(&tmp_path, &paths.config_path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(IpcError::with_detail(
            IpcErrorCode::InternalError,
            format!(
                "failed to atomically replace '{}'",
                paths.config_path.display()
            ),
            err.to_string(),
        ));
    }

    if enforce_acl {
        apply_protected_dir_acl(&paths.config_path)?;
    }
    Ok(())
}

/// Adds `sid` to `allowed_sids` inside `service-config.json`.
pub fn authorize_sid_in_config(
    paths: &ServiceDataPaths,
    sid: &str,
    enforce_acl: bool,
) -> Result<bool, IpcError> {
    let mut cfg = load_or_default_service_config(paths)?;
    let added = cfg.add_allowed_sid(sid)?;
    save_service_config(paths, &cfg, enforce_acl)?;
    Ok(added)
}

/// Removes `sid` from `allowed_sids` inside `service-config.json`.
pub fn revoke_sid_in_config(
    paths: &ServiceDataPaths,
    sid: &str,
    enforce_acl: bool,
) -> Result<bool, IpcError> {
    let mut cfg = load_or_default_service_config(paths)?;
    let removed = cfg.remove_allowed_sid(sid)?;
    save_service_config(paths, &cfg, enforce_acl)?;
    Ok(removed)
}

/// Recursively deletes `%ProgramData%\DiskPulse\` when uninstalling with `--purge-config`.
pub fn purge_service_data_dir(paths: &ServiceDataPaths) -> Result<(), IpcError> {
    if !paths.root_dir.exists() {
        return Ok(());
    }
    fs::remove_dir_all(&paths.root_dir).map_err(|err| {
        IpcError::with_detail(
            IpcErrorCode::InternalError,
            format!(
                "failed to purge service data directory '{}'",
                paths.root_dir.display()
            ),
            err.to_string(),
        )
    })
}

/// Applies the protected DACL `D:P(A;OICI;GA;;;SY)(A;OICI;GA;;;BA)` to a file or directory
/// using `ConvertStringSecurityDescriptorToSecurityDescriptorW` + `SetNamedSecurityInfoW`.
pub fn apply_protected_dir_acl(path: &Path) -> Result<(), IpcError> {
    apply_sddl_dacl_to_path(path, PROGRAM_DATA_ACL_SDDL)
}

/// Applies a custom SDDL DACL (with `PROTECTED_DACL_SECURITY_INFORMATION`) to `path`.
pub fn apply_sddl_dacl_to_path(path: &Path, sddl: &str) -> Result<(), IpcError> {
    #[cfg(windows)]
    {
        win_acl::apply_sddl_dacl_windows(path, sddl)
    }
    #[cfg(not(windows))]
    {
        let _ = (path, sddl);
        Ok(())
    }
}

#[cfg(windows)]
mod win_acl {
    use std::path::Path;

    use core_protocol::{IpcError, IpcErrorCode};
    use windows::core::{PCWSTR, PWSTR};
    use windows::Win32::Foundation::{LocalFree, HLOCAL, WIN32_ERROR};
    use windows::Win32::Security::Authorization::{
        ConvertStringSecurityDescriptorToSecurityDescriptorW, SetNamedSecurityInfoW,
        SDDL_REVISION_1, SE_FILE_OBJECT,
    };
    use windows::Win32::Security::{
        GetSecurityDescriptorDacl, ACL, DACL_SECURITY_INFORMATION,
        PROTECTED_DACL_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR,
    };

    use crate::security::to_wide_null;

    pub fn apply_sddl_dacl_windows(path: &Path, sddl: &str) -> Result<(), IpcError> {
        let wide_sddl = to_wide_null(sddl);
        let mut raw_sd = PSECURITY_DESCRIPTOR::default();

        // SAFETY: `wide_sddl` is NUL-terminated; `raw_sd` is freed via `LocalFree` before return.
        unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                PCWSTR(wide_sddl.as_ptr()),
                SDDL_REVISION_1,
                &mut raw_sd,
                None,
            )
        }
        .map_err(|err| {
            IpcError::with_detail(
                IpcErrorCode::InternalError,
                format!("ConvertStringSecurityDescriptorToSecurityDescriptorW('{sddl}') failed"),
                err.to_string(),
            )
        })?;

        let result = (|| {
            let mut dacl_present = false.into();
            let mut dacl_ptr: *mut ACL = std::ptr::null_mut();
            let mut dacl_defaulted = false.into();

            // SAFETY: `raw_sd` is a valid security descriptor allocated above.
            unsafe {
                GetSecurityDescriptorDacl(
                    raw_sd,
                    &mut dacl_present,
                    &mut dacl_ptr,
                    &mut dacl_defaulted,
                )
            }
            .map_err(|err| {
                IpcError::with_detail(
                    IpcErrorCode::InternalError,
                    "GetSecurityDescriptorDacl failed",
                    err.to_string(),
                )
            })?;

            if !dacl_present.as_bool() || dacl_ptr.is_null() {
                return Err(IpcError::new(
                    IpcErrorCode::InternalError,
                    "SDDL did not yield a valid DACL",
                ));
            }

            let mut wide_path = to_wide_null(path);
            let flags = DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION;

            // SAFETY: `wide_path` is a mutable NUL-terminated UTF-16 path and `dacl_ptr` lives inside
            // `raw_sd` for the duration of this call.
            let win_err: WIN32_ERROR = unsafe {
                SetNamedSecurityInfoW(
                    PWSTR(wide_path.as_mut_ptr()),
                    SE_FILE_OBJECT,
                    flags,
                    None,
                    None,
                    Some(dacl_ptr),
                    None,
                )
            };
            if win_err.0 != 0 {
                return Err(IpcError::with_detail(
                    IpcErrorCode::InternalError,
                    format!("SetNamedSecurityInfoW failed on '{}'", path.display()),
                    format!("win32_error={}", win_err.0),
                ));
            }
            Ok(())
        })();

        if !raw_sd.0.is_null() {
            // SAFETY: `raw_sd.0` was allocated by `ConvertStringSecurityDescriptorToSecurityDescriptorW`.
            let _ = unsafe { LocalFree(Some(HLOCAL(raw_sd.0))) };
        }
        result
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct TempDir(PathBuf);

    impl TempDir {
        fn new(prefix: &str) -> Self {
            let unique = format!(
                "{prefix}_{}_{}",
                std::process::id(),
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap()
                    .as_nanos()
            );
            let path = std::env::temp_dir().join(unique);
            fs::create_dir_all(&path).unwrap();
            Self(path)
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn service_config_roundtrip_sanitizes_and_manages_sids() {
        let dir = TempDir::new("diskpulse_svc_cfg");
        let paths = ServiceDataPaths::from_root(dir.0.clone());

        let sid1 = "S-1-5-21-3623811015-3361044348-30300820-1013";
        let sid2 = "S-1-5-21-3623811015-3361044348-30300820-1014";

        let mut cfg = ServiceConfig {
            allowed_sids: vec![sid1.to_string(), sid1.to_string()],
            ui_exe_path: Some(r"C:\Apps\DiskPulse\diskpulse.exe".to_string()),
            watched_volumes: vec!["c:\\".to_string(), "D:".to_string()],
            ..ServiceConfig::default()
        };
        cfg.surge_rules.cooldown_secs = 5; // below min 60 -> clamped
        save_service_config(&paths, &cfg, false).unwrap();

        let loaded = load_or_default_service_config(&paths).unwrap();
        assert_eq!(loaded.allowed_sids, vec![sid1.to_string()]);
        assert_eq!(loaded.watched_volumes, vec!["C:", "D:"]);
        assert_eq!(loaded.surge_rules.cooldown_secs, 60);

        assert!(authorize_sid_in_config(&paths, sid2, false).unwrap());
        assert!(!authorize_sid_in_config(&paths, sid2, false).unwrap());
        assert!(revoke_sid_in_config(&paths, sid1, false).unwrap());

        let after = load_or_default_service_config(&paths).unwrap();
        assert_eq!(after.allowed_sids, vec![sid2.to_string()]);

        purge_service_data_dir(&paths).unwrap();
        assert!(!paths.root_dir.exists());
    }

    #[cfg(windows)]
    #[test]
    fn acl_sddl_parses_and_applies_to_temp_dir_with_current_user_fallback_cleanup() {
        // Confirm the production SDDL string parses cleanly via Win32 and can be converted to DACL.
        // We verify PROGRAM_DATA_ACL_SDDL has no Everyone/Users/Authenticated Users entries and
        // test `apply_sddl_dacl_to_path` on a temporary directory that retains current user access
        // for non-admin test cleanup.
        assert!(!PROGRAM_DATA_ACL_SDDL.contains("WD"));
        assert!(!PROGRAM_DATA_ACL_SDDL.contains("BU"));
        assert!(!PROGRAM_DATA_ACL_SDDL.contains("AU"));
        assert!(PROGRAM_DATA_ACL_SDDL.contains("(A;OICI;GA;;;SY)"));
        assert!(PROGRAM_DATA_ACL_SDDL.contains("(A;OICI;GA;;;BA)"));

        let my_sid = crate::security::query_current_process_sid().unwrap();
        let test_sddl = format!("D:P(A;OICI;GA;;;SY)(A;OICI;GA;;;BA)(A;OICI;GA;;;{my_sid})");
        let dir = TempDir::new("diskpulse_svc_acl");
        apply_sddl_dacl_to_path(&dir.0, &test_sddl).unwrap();

        // Also validate PROGRAM_DATA_ACL_SDDL syntax itself via Win32 ConvertStringSecurityDescriptorToSecurityDescriptorW.
        let wide = crate::security::to_wide_null(PROGRAM_DATA_ACL_SDDL);
        let mut sd = windows::Win32::Security::PSECURITY_DESCRIPTOR::default();
        unsafe {
            windows::Win32::Security::Authorization::ConvertStringSecurityDescriptorToSecurityDescriptorW(
                windows::core::PCWSTR(wide.as_ptr()),
                windows::Win32::Security::Authorization::SDDL_REVISION_1,
                &mut sd,
                None,
            )
            .unwrap();
            let _ = windows::Win32::Foundation::LocalFree(Some(
                windows::Win32::Foundation::HLOCAL(sd.0),
            ));
        }
    }
}
