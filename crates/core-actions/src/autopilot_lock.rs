//! Cross-process exclusive file lock for controlled autopilot runs (`<data_dir>/autopilot.lock`,
//! `E6.1a`, Spec 10 §3.2).
//!
//! Shared by `diskpulse.exe` (desktop scheduler & startup recovery) and `diskpulse-cli.exe`
//! (headless scheduled / manual runs) so two processes never run overlapping autopilot mutations
//! or race startup `running -> interrupted` recovery against a live run.
//!
//! Safety invariants:
//! - Uses Win32 `LockFileEx(LOCKFILE_EXCLUSIVE_LOCK | LOCKFILE_FAIL_IMMEDIATELY)` on Windows so
//!   the OS kernel automatically releases the lock if the holding process terminates unexpectedly.
//! - Refuses to open a symlink / reparse point at the lock path.
//! - RAII `Drop` explicitly unlocks via `UnlockFileEx` before closing the file handle.

use std::fs::{self, File, OpenOptions};
use std::path::{Path, PathBuf};

use core_protocol::DataDirResolution;

use crate::error::ActionError;
use crate::guardrails::is_reparse_point;

/// RAII guard holding an exclusive OS-level lock on `<data_dir>/autopilot.lock`.
///
/// The lock is released deterministically on [`Drop`] (and automatically by the OS kernel if the
/// process crashes).
#[derive(Debug)]
pub struct AutopilotFileLock {
    path: PathBuf,
    file: File,
    #[cfg(not(windows))]
    key: PathBuf,
}

impl AutopilotFileLock {
    /// Non-blocking acquisition of `<data_dir>/autopilot.lock`.
    ///
    /// Returns [`ActionError::AutopilotLockBusy`] immediately when another process (or another
    /// handle in the same process on Windows) already holds the exclusive lock.
    pub fn try_acquire_in_data_dir(data_dir: &DataDirResolution) -> Result<Self, ActionError> {
        Self::try_acquire(data_dir.autopilot_lock_path())
    }

    /// Non-blocking acquisition of an explicit exclusive lock file path.
    pub fn try_acquire(lock_path: impl AsRef<Path>) -> Result<Self, ActionError> {
        let path = lock_path.as_ref().to_path_buf();
        if path.as_os_str().is_empty() {
            return Err(ActionError::InvalidPath {
                path: String::new(),
                reason: "autopilot lock path must not be empty".to_string(),
            });
        }
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)?;
            }
        }

        if let Ok(meta) = fs::symlink_metadata(&path) {
            if meta.is_dir() {
                return Err(ActionError::InvalidPath {
                    path: path.display().to_string(),
                    reason: "autopilot lock path points to a directory".to_string(),
                });
            }
            if is_reparse_point(&path)? {
                return Err(ActionError::InvalidPath {
                    path: path.display().to_string(),
                    reason: "autopilot lock path must not be a symlink or reparse point"
                        .to_string(),
                });
            }
        }

        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(&path)?;

        // Re-check after open to narrow any TOCTOU window if the path became a reparse point.
        if is_reparse_point(&path)? {
            return Err(ActionError::InvalidPath {
                path: path.display().to_string(),
                reason: "autopilot lock path must not be a symlink or reparse point".to_string(),
            });
        }

        #[cfg(windows)]
        {
            win32_try_lock_exclusive(&file, &path)?;
            Ok(Self { path, file })
        }

        #[cfg(not(windows))]
        {
            let key = fs::canonicalize(&path).unwrap_or_else(|_| path.clone());
            fallback_try_lock(&key, &path)?;
            Ok(Self { path, file, key })
        }
    }

    /// Returns the filesystem path of the held lock file.
    pub fn lock_path(&self) -> &Path {
        &self.path
    }
}

impl Drop for AutopilotFileLock {
    fn drop(&mut self) {
        #[cfg(windows)]
        {
            win32_unlock_exclusive(&self.file);
        }
        #[cfg(not(windows))]
        {
            fallback_unlock(&self.key);
        }
    }
}

#[cfg(windows)]
fn win32_try_lock_exclusive(file: &File, lock_path: &Path) -> Result<(), ActionError> {
    use std::os::windows::io::AsRawHandle;

    use windows::Win32::Foundation::{ERROR_LOCK_VIOLATION, HANDLE};
    use windows::Win32::Storage::FileSystem::{
        LockFileEx, LOCKFILE_EXCLUSIVE_LOCK, LOCKFILE_FAIL_IMMEDIATELY,
    };
    use windows::Win32::System::IO::OVERLAPPED;

    let handle = HANDLE(file.as_raw_handle());
    let mut overlapped = OVERLAPPED::default();
    let flags = LOCKFILE_EXCLUSIVE_LOCK | LOCKFILE_FAIL_IMMEDIATELY;

    // SAFETY: `handle` is borrowed from a live `std::fs::File`, `overlapped` is a valid zeroed
    // synchronous `OVERLAPPED` struct (offset 0), and we lock byte range [0, 1) exclusively.
    let res = unsafe { LockFileEx(handle, flags, Some(0), 1, 0, &mut overlapped) };
    match res {
        Ok(()) => Ok(()),
        Err(err) => {
            let win32_code = (err.code().0 as u32) & 0xFFFF;
            if win32_code == ERROR_LOCK_VIOLATION.0 {
                Err(ActionError::AutopilotLockBusy {
                    lock_path: lock_path.to_path_buf(),
                })
            } else {
                Err(ActionError::Io(std::io::Error::from_raw_os_error(
                    win32_code as i32,
                )))
            }
        }
    }
}

#[cfg(windows)]
fn win32_unlock_exclusive(file: &File) {
    use std::os::windows::io::AsRawHandle;

    use windows::Win32::Foundation::HANDLE;
    use windows::Win32::Storage::FileSystem::UnlockFileEx;
    use windows::Win32::System::IO::OVERLAPPED;

    let handle = HANDLE(file.as_raw_handle());
    let mut overlapped = OVERLAPPED::default();
    // SAFETY: `handle` is still open while `Drop` runs; best-effort unlock before handle close.
    let _ = unsafe { UnlockFileEx(handle, Some(0), 1, 0, &mut overlapped) };
}

#[cfg(not(windows))]
fn fallback_lock_set() -> &'static std::sync::Mutex<std::collections::HashSet<PathBuf>> {
    use std::collections::HashSet;
    use std::sync::{Mutex, OnceLock};

    static LOCKS: OnceLock<Mutex<HashSet<PathBuf>>> = OnceLock::new();
    LOCKS.get_or_init(|| Mutex::new(HashSet::new()))
}

#[cfg(not(windows))]
fn fallback_try_lock(key: &Path, lock_path: &Path) -> Result<(), ActionError> {
    let mut guard = fallback_lock_set()
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    if !guard.insert(key.to_path_buf()) {
        return Err(ActionError::AutopilotLockBusy {
            lock_path: lock_path.to_path_buf(),
        });
    }
    Ok(())
}

#[cfg(not(windows))]
fn fallback_unlock(key: &Path) {
    let mut guard = fallback_lock_set()
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    guard.remove(key);
}
