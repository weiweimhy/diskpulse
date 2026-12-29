use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use serde::{Deserialize, Serialize};

use crate::error::ProtocolError;

/// Subdirectory beside the executable used for portable mode (`<exe_dir>\data`).
pub const PORTABLE_SUBDIR: &str = "data";

/// Subdirectory inside `%LOCALAPPDATA%` used when portable mode is not writable.
pub const FALLBACK_APP_DIR: &str = "DiskPulse";

/// Primary SQLite database file name inside the resolved data directory.
pub const DB_FILE_NAME: &str = "diskpulse.db";

/// Application configuration file name inside the resolved data directory.
pub const CONFIG_FILE_NAME: &str = "config.json";

/// User-defined custom rules subdirectory inside the resolved data directory.
pub const USER_RULES_SUBDIR: &str = "rules";

/// User-defined custom playbooks subdirectory inside the resolved data directory (`<data_dir>/playbooks`).
pub const PLAYBOOKS_SUBDIR: &str = "playbooks";

/// Cross-process exclusive lock file for desktop scheduler and headless CLI autopilot runs (`<data_dir>/autopilot.lock`).
pub const AUTOPILOT_LOCK_FILE_NAME: &str = "autopilot.lock";

static PROBE_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Indicates which storage location won the startup writability probe.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DataDirMode {
    /// `<exe_dir>\data` is writable and selected for green portable operation.
    Portable,
    /// `<exe_dir>\data` is not writable; silently fell back to `%LOCALAPPDATA%\DiskPulse`.
    LocalAppData,
}

/// Result of the portable data directory probe.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DataDirResolution {
    /// Active writable data root directory.
    pub root: PathBuf,
    pub mode: DataDirMode,
    /// Portable candidate path that was tested first (`<exe_dir>\data`).
    pub portable_candidate: PathBuf,
    /// Diagnostic reason when falling back to `LocalAppData` (silent to user unless inspected).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fallback_reason: Option<String>,
}

impl DataDirResolution {
    /// Full path to `diskpulse.db` inside the active data root.
    pub fn db_path(&self) -> PathBuf {
        self.root.join(DB_FILE_NAME)
    }

    /// Full path to `config.json` inside the active data root.
    pub fn config_path(&self) -> PathBuf {
        self.root.join(CONFIG_FILE_NAME)
    }

    /// Full path to user custom `rules/` directory inside the active data root.
    pub fn user_rules_dir(&self) -> PathBuf {
        self.root.join(USER_RULES_SUBDIR)
    }

    /// Full path to user custom `playbooks/` directory inside the active data root (`<data_dir>/playbooks`).
    pub fn playbooks_dir(&self) -> PathBuf {
        self.root.join(PLAYBOOKS_SUBDIR)
    }

    /// Full path to the cross-process exclusive autopilot lock file (`<data_dir>/autopilot.lock`).
    pub fn autopilot_lock_path(&self) -> PathBuf {
        self.root.join(AUTOPILOT_LOCK_FILE_NAME)
    }
}

/// Verifies that `dir` exists (creating it if needed) and accepts creating, writing,
/// and removing a temporary probe file.
pub fn probe_dir_writable(dir: &Path) -> io::Result<()> {
    let mut created_dir = false;
    match fs::metadata(dir) {
        Ok(meta) => {
            if !meta.is_dir() {
                return Err(io::Error::new(
                    io::ErrorKind::AlreadyExists,
                    format!("path '{}' exists and is not a directory", dir.display()),
                ));
            }
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => {
            fs::create_dir_all(dir)?;
            created_dir = true;
        }
        Err(err) => return Err(err),
    }

    let pid = std::process::id();
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);

    let mut probe_path = PathBuf::new();
    let mut created_file = None;
    let mut last_err = None;
    for _ in 0..8 {
        let seq = PROBE_COUNTER.fetch_add(1, Ordering::Relaxed);
        let candidate = dir.join(format!(".diskpulse_write_probe_{pid}_{nanos}_{seq}.tmp"));
        match OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&candidate)
        {
            Ok(file) => {
                probe_path = candidate;
                created_file = Some(file);
                break;
            }
            Err(err) if err.kind() == io::ErrorKind::AlreadyExists => {
                last_err = Some(err);
                continue;
            }
            Err(err) => {
                last_err = Some(err);
                break;
            }
        }
    }

    let write_result = match created_file {
        Some(mut file) => (|| -> io::Result<()> {
            file.write_all(b"diskpulse-probe")?;
            file.flush()?;
            Ok(())
        })(),
        None => Err(last_err.unwrap_or_else(|| {
            io::Error::new(
                io::ErrorKind::AlreadyExists,
                "failed to create unique write probe file",
            )
        })),
    };

    if let Err(err) = write_result {
        if !probe_path.as_os_str().is_empty() {
            let _ = fs::remove_file(&probe_path);
        }
        if created_dir {
            let _ = fs::remove_dir(dir);
        }
        return Err(err);
    }

    fs::remove_file(&probe_path)?;
    Ok(())
}

/// Resolves the active DiskPulse data directory using explicit `exe_dir` and `local_app_data`
/// paths (also usable by an elevated helper receiving the UI user's real `%LOCALAPPDATA%`).
///
/// Strategy (V1 Spec 5.2):
/// 1. Probe `<exe_dir>\data` with a temporary write-and-delete test file.
/// 2. If writable, use `<exe_dir>\data` (`DataDirMode::Portable`).
/// 3. Otherwise, silently fall back to `<local_app_data>\DiskPulse` (`DataDirMode::LocalAppData`).
pub fn resolve_data_dir_with(
    exe_dir: &Path,
    local_app_data: Option<&Path>,
) -> Result<DataDirResolution, ProtocolError> {
    let portable_candidate = exe_dir.join(PORTABLE_SUBDIR);

    match probe_dir_writable(&portable_candidate) {
        Ok(()) => Ok(DataDirResolution {
            root: portable_candidate.clone(),
            mode: DataDirMode::Portable,
            portable_candidate,
            fallback_reason: None,
        }),
        Err(portable_err) => {
            let portable_error = portable_err.to_string();
            let Some(local_base) = local_app_data.filter(|p| !p.as_os_str().is_empty()) else {
                return Err(ProtocolError::DataDirUnavailable {
                    portable_candidate,
                    portable_error,
                    fallback_candidate: None,
                    fallback_error: "LOCALAPPDATA path is not provided".to_string(),
                });
            };

            let fallback_candidate = local_base.join(FALLBACK_APP_DIR);
            match probe_dir_writable(&fallback_candidate) {
                Ok(()) => Ok(DataDirResolution {
                    root: fallback_candidate,
                    mode: DataDirMode::LocalAppData,
                    portable_candidate,
                    fallback_reason: Some(portable_error),
                }),
                Err(fallback_err) => Err(ProtocolError::DataDirUnavailable {
                    portable_candidate,
                    portable_error,
                    fallback_candidate: Some(fallback_candidate),
                    fallback_error: fallback_err.to_string(),
                }),
            }
        }
    }
}

/// Resolves the active data directory for the current process using `std::env::current_exe()`
/// and the `LOCALAPPDATA` environment variable.
pub fn resolve_data_dir() -> Result<DataDirResolution, ProtocolError> {
    let exe_path = std::env::current_exe().map_err(|err| ProtocolError::DataDirUnavailable {
        portable_candidate: PathBuf::from(PORTABLE_SUBDIR),
        portable_error: format!("failed to locate current executable: {err}"),
        fallback_candidate: None,
        fallback_error: "skipped fallback because executable directory lookup failed".to_string(),
    })?;

    let exe_dir = exe_path.parent().unwrap_or_else(|| Path::new("."));
    let local_app_data = std::env::var_os("LOCALAPPDATA").map(PathBuf::from);
    resolve_data_dir_with(exe_dir, local_app_data.as_deref())
}

#[cfg(test)]
mod tests {
    use super::*;

    struct TestTempDir {
        path: PathBuf,
    }

    impl TestTempDir {
        fn new(label: &str) -> Self {
            let seq = PROBE_COUNTER.fetch_add(1, Ordering::Relaxed);
            let path = std::env::temp_dir().join(format!(
                "diskpulse_core_protocol_{label}_{}_{}",
                std::process::id(),
                seq
            ));
            fs::create_dir_all(&path).expect("failed to create test temp dir");
            Self { path }
        }

        fn path(&self) -> &Path {
            &self.path
        }
    }

    impl Drop for TestTempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.path);
        }
    }

    #[test]
    fn portable_mode_selected_when_exe_data_is_writable_and_probe_cleaned_up() {
        let sandbox = TestTempDir::new("portable");
        let exe_dir = sandbox.path().join("app");
        let local_app_data = sandbox.path().join("localappdata");
        fs::create_dir_all(&exe_dir).unwrap();
        fs::create_dir_all(&local_app_data).unwrap();

        let res = resolve_data_dir_with(&exe_dir, Some(&local_app_data)).unwrap();
        assert_eq!(res.mode, DataDirMode::Portable);
        assert_eq!(res.root, exe_dir.join(PORTABLE_SUBDIR));
        assert_eq!(res.db_path(), exe_dir.join("data").join("diskpulse.db"));
        assert_eq!(res.config_path(), exe_dir.join("data").join("config.json"));
        assert_eq!(res.user_rules_dir(), exe_dir.join("data").join("rules"));
        assert_eq!(res.playbooks_dir(), exe_dir.join("data").join("playbooks"));
        assert_eq!(
            res.autopilot_lock_path(),
            exe_dir.join("data").join("autopilot.lock")
        );
        assert!(res.fallback_reason.is_none());

        // Ensure temporary probe file was removed
        let remaining: Vec<_> = fs::read_dir(&res.root).unwrap().collect();
        assert!(remaining.is_empty(), "probe file should be cleaned up");
    }

    #[test]
    fn falls_back_silently_to_local_app_data_when_portable_target_blocked() {
        let sandbox = TestTempDir::new("fallback");
        let exe_dir = sandbox.path().join("readonly_app");
        let local_app_data = sandbox.path().join("localappdata");
        fs::create_dir_all(&exe_dir).unwrap();
        fs::create_dir_all(&local_app_data).unwrap();

        // Deterministically block `<exe_dir>\data` on all platforms by placing a regular file there.
        let blocked_portable = exe_dir.join(PORTABLE_SUBDIR);
        fs::write(&blocked_portable, b"not-a-directory").unwrap();

        let res = resolve_data_dir_with(&exe_dir, Some(&local_app_data)).unwrap();
        assert_eq!(res.mode, DataDirMode::LocalAppData);
        assert_eq!(res.root, local_app_data.join(FALLBACK_APP_DIR));
        assert_eq!(res.portable_candidate, blocked_portable);
        assert!(res.fallback_reason.is_some());
        assert_eq!(
            res.db_path(),
            local_app_data.join("DiskPulse").join("diskpulse.db")
        );
        assert_eq!(
            res.playbooks_dir(),
            local_app_data.join("DiskPulse").join("playbooks")
        );
        assert_eq!(
            res.autopilot_lock_path(),
            local_app_data.join("DiskPulse").join("autopilot.lock")
        );

        let remaining: Vec<_> = fs::read_dir(&res.root).unwrap().collect();
        assert!(
            remaining.is_empty(),
            "fallback probe file should be cleaned up"
        );

        let json = serde_json::to_string(&res).unwrap();
        let decoded: DataDirResolution = serde_json::from_str(&json).unwrap();
        assert_eq!(decoded, res);
    }

    #[test]
    fn returns_error_when_both_portable_and_fallback_are_unavailable() {
        let sandbox = TestTempDir::new("both_blocked");
        let exe_dir = sandbox.path().join("app");
        let local_app_data = sandbox.path().join("localappdata");
        fs::create_dir_all(&exe_dir).unwrap();
        fs::create_dir_all(&local_app_data).unwrap();

        fs::write(exe_dir.join(PORTABLE_SUBDIR), b"blocked").unwrap();
        fs::write(local_app_data.join(FALLBACK_APP_DIR), b"blocked").unwrap();

        let err = resolve_data_dir_with(&exe_dir, Some(&local_app_data)).unwrap_err();
        assert!(matches!(err, ProtocolError::DataDirUnavailable { .. }));

        let err_missing_fallback = resolve_data_dir_with(&exe_dir, None).unwrap_err();
        assert!(matches!(
            err_missing_fallback,
            ProtocolError::DataDirUnavailable {
                fallback_candidate: None,
                ..
            }
        ));
    }
}
