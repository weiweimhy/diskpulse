use std::path::{Path, PathBuf};

use core_protocol::UserContext;
use serde::{Deserialize, Serialize};

use crate::error::ActionError;

/// Category of destructive or structural disk action evaluated by [`PathGuard`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ActionKind {
    /// Quarantine, move-to-staging, or permanent deletion of a file or directory.
    Delete,
    /// Creation of an NTFS Junction (`IO_REPARSE_TAG_MOUNT_POINT`) or migration across volumes.
    Junction,
    /// In-place WOF transparent file compression (`WofCompactUser` / `WofCompactPrivileged`).
    Compress,
    /// Official Windows Cloud Filters API (`cldapi.dll`) OneDrive file dehydration
    /// (reverse-allowlisted strictly to files inside verified OneDrive sync roots; never relaxes
    /// `Delete` / `Junction` / `Compress` protection over `OneDriveRoot`).
    Dehydrate,
}

/// Security domain of a privileged Junction migration source directory (`CAP_JUNCTION_PRIVILEGED_V1`).
///
/// Strictly separates machine-wide read-only system program roots from user-owned per-user
/// application directories so privileged migrations NEVER weaken system ACLs or grant a
/// non-admin `client_sid` inheritable write access to `Program Files` / `ProgramData` binaries.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PrivilegedJunctionSourceDomain {
    /// `%PROGRAMFILES%`, `%PROGRAMFILES(X86)%`, or `%PROGRAMDATA%`.
    /// Target MUST NOT reside under any user profile (`<Drive>:\Users\...`) and MUST retain a
    /// protected system-only writable DACL (`SYSTEM`/`Administrators` Full + `Users` Read/Execute).
    SystemProtected,
    /// `<verified_profile>\AppData\Local\Programs` (or custom user-owned test root).
    UserOwnedPrograms,
}

/// Engine-hardcoded protected Windows path classification.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProtectedCategory {
    /// Drive volume root itself (e.g. `C:`, `D:\`).
    VolumeRoot,
    /// `%SYSTEMROOT%` / `C:\Windows` root (and entire subtree for Junction actions).
    WindowsRoot,
    /// Critical OS subdirectories under `%SYSTEMROOT%` (`System32`, `SysWOW64`, `Boot`, `Servicing`, `SystemApps`).
    WindowsCoreSubtree,
    /// `%SYSTEMROOT%\WinSxS` component store (must only be maintained via DISM).
    WinSxS,
    /// `%PROGRAMFILES%\WindowsApps` Store/UWP protected package store.
    WindowsApps,
    /// `%LOCALAPPDATA%\Packages` UWP/MSIX app container store.
    LocalAppDataPackages,
    /// `<ANY_DRIVE>:\System Volume Information` (VSS / volume metadata).
    SystemVolumeInformation,
    /// `<ANY_DRIVE>:\$Recycle.Bin` system recycle bin container.
    RecycleBin,
    /// OneDrive cloud sync roots (personal and commercial `OneDrive - <Org>`).
    OneDriveRoot,
    /// WSL / Docker Desktop WSL storage directories (`lxss`, `wsl`, `Docker\wsl`).
    WslDirectory,
    /// System kernel/boot root files (`hiberfil.sys`, `pagefile.sys`, `swapfile.sys`, `bootmgr`, `BOOTNXT`).
    SystemCoreFile,
    /// High-level structural container roots (`C:\Users`, `%USERPROFILE%`, `%LOCALAPPDATA%`, `%APPDATA%`,
    /// `%PROGRAMDATA%`, `%PROGRAMFILES%`, `%PROGRAMFILES(X86)%`, `%PUBLIC%`) — exact root only.
    StructuralRoot,
    /// Kernel-mode / tamper-sensitive anti-cheat directories (`EasyAntiCheat`, `BattlEye`,
    /// `Riot Vanguard`, `nProtect`, `ACE`, `mhyprot`) blocked for in-place WOF compression.
    AntiCheat,
}

/// Detailed guardrail block record returned when a path hits a hardcoded blacklist rule.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GuardViolation {
    pub action: ActionKind,
    pub input_path: String,
    pub canonical_path: String,
    pub category: ProtectedCategory,
    pub reason: String,
}

impl GuardViolation {
    /// Converts this violation into an [`ActionError::BlacklistBlocked`].
    pub fn into_error(self) -> ActionError {
        ActionError::BlacklistBlocked {
            action: self.action,
            path: self.input_path,
            canonical_path: self.canonical_path,
            category: self.category,
            reason: self.reason,
        }
    }
}

/// Hardcoded engine-level path guardrail enforcing DiskPulse system protection and Junction blacklists.
///
/// Mirrors the non-negotiable invariants in `AGENTS.md §3.5–3.6` and
/// `docs/specs/02-V1核心规格与规则契约.md §3.2`:
/// - Never allows direct deletion/quarantine of OS core paths (`C:\Windows` root, `System32`,
///   `SysWOW64`, `WinSxS`, `Boot`, `Servicing`, `SystemApps`), `WindowsApps`,
///   `%LOCALAPPDATA%\Packages`, `<ANY_DRIVE>:\System Volume Information`, `<ANY_DRIVE>:\$Recycle.Bin`,
///   OneDrive sync roots, WSL directories, system root kernel/boot files, volume roots, or
///   top-level structural containers (`C:\Users`, `%USERPROFILE%`, `%LOCALAPPDATA%`, etc.).
/// - Never allows creating an NTFS Junction anywhere under the **entire** `C:\Windows` subtree,
///   `WindowsApps`, `%LOCALAPPDATA%\Packages`, `System Volume Information`, `$Recycle.Bin`,
///   OneDrive sync roots, WSL directories, volume roots, or top-level structural containers.
/// - Supports explicit [`UserContext`] injection so an elevated Helper serving a standard user
///   always protects the real interactive user's profile and OneDrive/Packages/WSL paths instead
///   of the elevated `Administrator` account.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PathGuard {
    system_drive: String,
    windows_root: String,
    windows_old: String,
    windows_core_subtrees: Vec<String>,
    winsxs: String,
    windows_apps: Vec<String>,
    program_files_roots: Vec<String>,
    program_data_roots: Vec<String>,
    /// OS-verified user profile resolved from `HKLM\...\ProfileList\<verified_sid>\ProfileImagePath`
    /// (never populated from untrusted client IPC `UserContext` fields).
    verified_privileged_user_profile: Option<String>,
    local_app_data: Option<String>,
    local_packages: Option<String>,
    user_profile: Option<String>,
    onedrive_roots: Vec<String>,
    cloud_sync_roots: Vec<String>,
    wsl_dirs: Vec<String>,
    structural_roots: Vec<String>,
    system_core_files: Vec<String>,
}

impl PathGuard {
    /// Builds a deterministic [`PathGuard`] anchored to an explicit Windows user profile
    /// (e.g. `C:\Users\Alice`), using standard `C:` system paths by default.
    ///
    /// Does **not** read any environment variables from the current process, making it ideal for
    /// unit tests and offline preflight validation.
    pub fn from_user_profile(user_profile: impl AsRef<str>) -> Self {
        let mut guard = Self::with_system_drive("C:");
        guard.apply_user_profile(user_profile.as_ref(), None);
        guard
    }

    /// Builds a [`PathGuard`] from an explicit IPC [`UserContext`] forwarded by the normal-privilege UI.
    ///
    /// Inherits only machine-wide system roots (`SYSTEMDRIVE`, `SYSTEMROOT`/`WINDIR`,
    /// `PROGRAMFILES`, `PROGRAMFILES(X86)`, `PROGRAMDATA`, `PUBLIC`) from the current process and
    /// applies the user's `user_profile`, `local_app_data`, and `user_env_overrides` strictly to
    /// **blacklists** (`OneDrive`, `Packages`, `WSL`, structural roots).
    ///
    /// Security invariant (P1-2): client-supplied `user_profile` / `local_app_data` are NEVER added
    /// to [`Self::privileged_wof_app_roots`]. Privileged servers (`DiskPulseSvc` / `diskpulse-helper`)
    /// MUST construct via [`Self::from_privileged_ipc_context`] so any user-scoped privileged WOF
    /// allowlist root comes exclusively from the OS-verified `ProfileList\<verified_sid>` registry.
    pub fn from_user_context(user_ctx: &UserContext) -> Self {
        let system_drive = read_process_drive("SYSTEMDRIVE")
            .or_else(|| read_process_drive("SYSTEMROOT"))
            .unwrap_or_else(|| "c:".to_string());
        let mut guard = Self::with_system_drive(&system_drive);

        if let Some(root) =
            read_process_canonical("SYSTEMROOT").or_else(|| read_process_canonical("WINDIR"))
        {
            guard.set_windows_root(&root);
        }
        if let Some(pf) = read_process_canonical("PROGRAMFILES") {
            guard.add_program_files(&pf);
        }
        if let Some(pf86) = read_process_canonical("PROGRAMFILES(X86)") {
            guard.add_program_files(&pf86);
        }
        if let Some(pd) = read_process_canonical("PROGRAMDATA") {
            guard.add_program_data(&pd);
        }
        if let Some(public) = read_process_canonical("PUBLIC") {
            guard.add_structural_root(&public);
        }

        let local_override =
            Some(user_ctx.local_app_data.as_str()).filter(|s| !s.trim().is_empty());
        guard.apply_user_profile(&user_ctx.user_profile, local_override);

        for (key, value) in &user_ctx.user_env_overrides {
            let upper = key.trim().to_ascii_uppercase();
            match upper.as_str() {
                "ONEDRIVE" | "ONEDRIVECONSUMER" | "ONEDRIVECOMMERCIAL" => {
                    guard.add_onedrive_root(value);
                }
                "APPDATA" => {
                    guard.add_structural_root(value);
                }
                "LOCALAPPDATA" if local_override.is_none() => {
                    guard.apply_local_app_data(value);
                }
                _ => {}
            }
        }

        guard
    }

    /// Builds a [`PathGuard`] for a privileged IPC server (`DiskPulseSvc` / `diskpulse-helper`)
    /// anchored to the kernel-authenticated `verified_client_sid` (P1-2).
    ///
    /// - Client-supplied `user_ctx` paths are applied ONLY to blacklists (can only restrict, never
    ///   expand allowlists).
    /// - The privileged WOF application root allowlist includes ONLY machine-wide `%PROGRAMFILES%`
    ///   / `%PROGRAMFILES(X86)%` plus `<ProfileImagePath>\AppData\Local\Programs` when
    ///   `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList\<verified_client_sid>\ProfileImagePath`
    ///   resolves to a valid local directory (fail-closed if absent).
    /// - The OS-verified user profile is also added to blacklists so a malicious client cannot
    ///   weaken its own `OneDrive`/`Packages`/`WSL` protections by forging `user_ctx`.
    pub fn from_privileged_ipc_context(user_ctx: &UserContext, verified_client_sid: &str) -> Self {
        let mut guard = Self::from_user_context(user_ctx);
        if let Some(verified_profile) = resolve_trusted_user_profile_for_sid(verified_client_sid) {
            guard = guard.with_verified_privileged_user_profile(verified_profile);
        }
        guard
    }

    /// Attaches an OS-verified user profile path for [`Self::privileged_wof_app_roots`] (and
    /// enforces blacklist protections for that profile).
    ///
    /// Callers MUST only pass paths obtained from OS-trusted sources (such as
    /// [`resolve_trusted_user_profile_for_sid`]) or deterministic unit tests.
    pub fn with_verified_privileged_user_profile(mut self, profile: impl AsRef<str>) -> Self {
        if let Ok(norm) = canonicalize_action_path(profile.as_ref()) {
            if !norm.starts_with(r"\\")
                && !is_volume_root(&norm)
                && !is_exact_or_under(&norm, &self.windows_root)
                && !is_exact_or_under(&norm, &self.windows_old)
            {
                self.apply_user_profile(&norm, None);
                self.verified_privileged_user_profile = Some(norm);
            }
        }
        self
    }

    /// Builds a [`PathGuard`] from the current process environment (intended for normal-privilege UI).
    pub fn from_current_process() -> Self {
        let system_drive = read_process_drive("SYSTEMDRIVE")
            .or_else(|| read_process_drive("SYSTEMROOT"))
            .unwrap_or_else(|| "c:".to_string());
        let mut guard = Self::with_system_drive(&system_drive);

        if let Some(root) =
            read_process_canonical("SYSTEMROOT").or_else(|| read_process_canonical("WINDIR"))
        {
            guard.set_windows_root(&root);
        }
        if let Some(pf) = read_process_canonical("PROGRAMFILES") {
            guard.add_program_files(&pf);
        }
        if let Some(pf86) = read_process_canonical("PROGRAMFILES(X86)") {
            guard.add_program_files(&pf86);
        }
        if let Some(pd) = read_process_canonical("PROGRAMDATA") {
            guard.add_program_data(&pd);
        }
        if let Some(public) = read_process_canonical("PUBLIC") {
            guard.add_structural_root(&public);
        }

        let user_profile = std::env::var("USERPROFILE").ok();
        let local_app_data = std::env::var("LOCALAPPDATA").ok();
        if let Some(profile) = user_profile.as_deref() {
            guard.apply_user_profile(profile, local_app_data.as_deref());
        } else if let Some(local) = local_app_data.as_deref() {
            guard.apply_local_app_data(local);
        }

        if let Ok(appdata) = std::env::var("APPDATA") {
            guard.add_structural_root(&appdata);
        }
        for key in ["ONEDRIVE", "ONEDRIVECONSUMER", "ONEDRIVECOMMERCIAL"] {
            if let Ok(val) = std::env::var(key) {
                guard.add_onedrive_root(&val);
            }
        }
        for (folder, _, _) in crate::onedrive::read_hkcu_onedrive_account_folders() {
            guard.add_onedrive_root(&folder);
        }

        guard
    }

    /// Overrides the `%SYSTEMROOT%` / `Windows` root path (e.g. `D:\Windows` on non-C OS installs).
    pub fn with_windows_root(mut self, windows_root: impl AsRef<str>) -> Self {
        self.set_windows_root(windows_root.as_ref());
        self
    }

    /// Adds an additional OneDrive sync root directory to protect.
    pub fn with_onedrive_root(mut self, path: impl AsRef<str>) -> Self {
        self.add_onedrive_root(path.as_ref());
        self
    }

    /// Adds an additional WSL directory root to protect.
    pub fn with_wsl_dir(mut self, path: impl AsRef<str>) -> Self {
        self.add_wsl_dir(path.as_ref());
        self
    }

    fn with_system_drive(drive_raw: &str) -> Self {
        let drive = extract_drive_lower(drive_raw).unwrap_or_else(|| "c:".to_string());
        let windows_root = format!(r"{drive}\windows");
        let windows_old = format!(r"{drive}\windows.old");
        let winsxs = format!(r"{windows_root}\winsxs");
        let windows_core_subtrees = build_windows_core_subtrees(&windows_root);
        let program_files = format!(r"{drive}\program files");
        let program_files_x86 = format!(r"{drive}\program files (x86)");
        let program_data = format!(r"{drive}\programdata");
        let windows_apps = vec![
            format!(r"{program_files}\windowsapps"),
            format!(r"{program_files_x86}\windowsapps"),
        ];
        let program_files_roots = vec![program_files.clone(), program_files_x86.clone()];
        let program_data_roots = vec![program_data.clone()];
        let structural_roots = vec![
            format!(r"{drive}\users"),
            format!(r"{drive}\users\public"),
            program_data,
            program_files,
            program_files_x86,
        ];
        let system_core_files = build_system_core_files(&drive);

        Self {
            system_drive: drive,
            windows_root,
            windows_old,
            windows_core_subtrees,
            winsxs,
            windows_apps,
            program_files_roots,
            program_data_roots,
            verified_privileged_user_profile: None,
            local_app_data: None,
            local_packages: None,
            user_profile: None,
            onedrive_roots: Vec::new(),
            cloud_sync_roots: Vec::new(),
            wsl_dirs: Vec::new(),
            structural_roots,
            system_core_files,
        }
    }

    fn set_windows_root(&mut self, raw: &str) {
        if let Ok(norm) = canonicalize_action_path(raw) {
            if let Some(drive) = extract_drive_lower(&norm) {
                self.system_drive = drive.clone();
                self.windows_old = format!(r"{drive}\windows.old");
                for f in build_system_core_files(&drive) {
                    push_unique(&mut self.system_core_files, f);
                }
            }
            self.windows_root = norm;
            self.winsxs = format!(r"{}\winsxs", self.windows_root);
            self.windows_core_subtrees = build_windows_core_subtrees(&self.windows_root);
        }
    }

    fn add_program_files(&mut self, raw: &str) {
        if let Ok(norm) = canonicalize_action_path(raw) {
            push_unique(&mut self.structural_roots, norm.clone());
            push_unique(&mut self.program_files_roots, norm.clone());
            push_unique(&mut self.windows_apps, format!(r"{norm}\windowsapps"));
        }
    }

    fn add_program_data(&mut self, raw: &str) {
        if let Ok(norm) = canonicalize_action_path(raw) {
            if !is_volume_root(&norm) {
                push_unique(&mut self.structural_roots, norm.clone());
                push_unique(&mut self.program_data_roots, norm);
            }
        }
    }

    fn add_structural_root(&mut self, raw: &str) {
        if let Ok(norm) = canonicalize_action_path(raw) {
            if !is_volume_root(&norm) {
                push_unique(&mut self.structural_roots, norm);
            }
        }
    }

    fn add_onedrive_root(&mut self, raw: &str) {
        if let Ok(norm) = canonicalize_action_path(raw) {
            if !is_volume_root(&norm) {
                push_unique(&mut self.onedrive_roots, norm);
            }
        }
    }

    fn add_wsl_dir(&mut self, raw: &str) {
        if let Ok(norm) = canonicalize_action_path(raw) {
            if !is_volume_root(&norm) {
                push_unique(&mut self.wsl_dirs, norm);
            }
        }
    }

    fn apply_user_profile(&mut self, profile_raw: &str, local_app_data_override: Option<&str>) {
        if let Ok(profile) = canonicalize_action_path(profile_raw) {
            if !is_volume_root(&profile) {
                self.user_profile = Some(profile.clone());
                push_unique(&mut self.structural_roots, profile.clone());
                if let Some((parent, _)) = profile.rsplit_once('\\') {
                    if !is_volume_root(parent) {
                        push_unique(&mut self.structural_roots, parent.to_string());
                    }
                }
                for sub in [
                    "appdata",
                    r"appdata\local",
                    r"appdata\locallow",
                    r"appdata\roaming",
                    "desktop",
                    "documents",
                    "downloads",
                    "pictures",
                    "videos",
                    "music",
                ] {
                    push_unique(&mut self.structural_roots, format!(r"{profile}\{sub}"));
                }
                push_unique(&mut self.onedrive_roots, format!(r"{profile}\onedrive"));
                push_unique(&mut self.cloud_sync_roots, format!(r"{profile}\dropbox"));
                push_unique(
                    &mut self.cloud_sync_roots,
                    format!(r"{profile}\iclouddrive"),
                );

                let default_local = format!(r"{profile}\appdata\local");
                self.apply_local_app_data(local_app_data_override.unwrap_or(&default_local));
            }
        } else if let Some(local) = local_app_data_override {
            self.apply_local_app_data(local);
        }
    }

    fn apply_local_app_data(&mut self, local_raw: &str) {
        if let Ok(local) = canonicalize_action_path(local_raw) {
            if !is_volume_root(&local) {
                push_unique(&mut self.structural_roots, local.clone());
                self.local_app_data = Some(local.clone());
                self.local_packages = Some(format!(r"{local}\packages"));
                push_unique(
                    &mut self.cloud_sync_roots,
                    format!(r"{local}\google\drivefs"),
                );
                push_unique(&mut self.wsl_dirs, format!(r"{local}\lxss"));
                push_unique(&mut self.wsl_dirs, format!(r"{local}\wsl"));
                push_unique(&mut self.wsl_dirs, format!(r"{local}\docker\wsl"));
            }
        }
    }

    /// Evaluates whether a destructive action (`Quarantine` / delete) is blocked on `path`.
    ///
    /// Returns:
    /// - `Err(ActionError::InvalidPath)` if `path` is malformed, relative, contains wildcards/ADS,
    ///   or escapes root via `..`.
    /// - `Ok(Some(GuardViolation))` if `path` matches a hardcoded protected rule.
    /// - `Ok(None)` if `path` passes the static path blacklist.
    pub fn check_delete_violation(
        &self,
        path: &str,
    ) -> Result<Option<GuardViolation>, ActionError> {
        let canonical = canonicalize_action_path(path)?;
        Ok(self
            .classify_delete_block(&canonical)
            .map(|(category, reason)| GuardViolation {
                action: ActionKind::Delete,
                input_path: path.to_string(),
                canonical_path: canonical,
                category,
                reason: reason.to_string(),
            }))
    }

    /// Evaluates whether creating an NTFS Junction / migration is blocked on `path`.
    ///
    /// Strictly enforces the Junction forbidden list: the **entire** `C:\Windows` subtree,
    /// `Program Files\WindowsApps`, `%LOCALAPPDATA%\Packages`, `System Volume Information`,
    /// `$Recycle.Bin`, OneDrive sync roots, WSL directories, volume roots, and structural roots.
    pub fn check_junction_violation(
        &self,
        path: &str,
    ) -> Result<Option<GuardViolation>, ActionError> {
        let canonical = canonicalize_action_path(path)?;
        Ok(self
            .classify_junction_block(&canonical)
            .map(|(category, reason)| GuardViolation {
                action: ActionKind::Junction,
                input_path: path.to_string(),
                canonical_path: canonical,
                category,
                reason: reason.to_string(),
            }))
    }

    /// Enforces the delete/quarantine blacklist on `path`, returning the canonical path if allowed.
    ///
    /// Fails closed on UNC shares (after checking administrative shares against protected system
    /// categories) because destructive V1 disk actions only operate on local Windows drives.
    pub fn ensure_delete_allowed(&self, path: &str) -> Result<String, ActionError> {
        let canonical = canonicalize_action_path(path)?;
        if let Some((category, reason)) = self.classify_delete_block(&canonical) {
            return Err(GuardViolation {
                action: ActionKind::Delete,
                input_path: path.to_string(),
                canonical_path: canonical,
                category,
                reason: reason.to_string(),
            }
            .into_error());
        }
        if canonical.starts_with(r"\\") {
            return Err(ActionError::InvalidPath {
                path: path.to_string(),
                reason: "destructive delete/quarantine requires a local Windows drive path, not a UNC share".to_string(),
            });
        }
        Ok(canonical)
    }

    /// Enforces the Junction forbidden list on `path`, returning the canonical path if allowed.
    pub fn ensure_junction_allowed(&self, path: &str) -> Result<String, ActionError> {
        let canonical = canonicalize_action_path(path)?;
        if let Some((category, reason)) = self.classify_junction_block(&canonical) {
            return Err(GuardViolation {
                action: ActionKind::Junction,
                input_path: path.to_string(),
                canonical_path: canonical,
                category,
                reason: reason.to_string(),
            }
            .into_error());
        }
        Ok(canonical)
    }

    /// Evaluates whether in-place WOF transparent compression is blocked on `path`.
    ///
    /// Strictly enforces the full system blacklist (including the entire `C:\Windows` subtree,
    /// `Windows.old`, `WinSxS`, `Program Files\WindowsApps`, `%LOCALAPPDATA%\Packages`,
    /// `System Volume Information`, `$Recycle.Bin`, cloud sync roots, WSL directories, system
    /// core files, volume roots, structural roots, other-user protected paths, and enclosing
    /// ancestors), completely independent from [`ActionKind::Delete`] and [`ActionKind::Junction`].
    pub fn check_compress_violation(
        &self,
        path: &str,
    ) -> Result<Option<GuardViolation>, ActionError> {
        let canonical = canonicalize_action_path(path)?;
        Ok(self
            .classify_compress_block(&canonical)
            .map(|(category, reason)| GuardViolation {
                action: ActionKind::Compress,
                input_path: path.to_string(),
                canonical_path: canonical,
                category,
                reason: reason.to_string(),
            }))
    }

    /// Enforces the WOF compression blacklist on `path`, returning the canonical path if allowed.
    ///
    /// Fails closed on UNC shares (after checking administrative shares against protected system
    /// categories) because WOF transparent compression only operates on local NTFS volumes.
    pub fn ensure_compress_allowed(&self, path: &str) -> Result<String, ActionError> {
        let canonical = canonicalize_action_path(path)?;
        if let Some((category, reason)) = self.classify_compress_block(&canonical) {
            return Err(GuardViolation {
                action: ActionKind::Compress,
                input_path: path.to_string(),
                canonical_path: canonical,
                category,
                reason: reason.to_string(),
            }
            .into_error());
        }
        if canonical.starts_with(r"\\") {
            return Err(ActionError::InvalidPath {
                path: path.to_string(),
                reason:
                    "in-place WOF compression requires a local Windows drive path, not a UNC share"
                        .to_string(),
            });
        }
        Ok(canonical)
    }

    /// Returns the canonical lowercase OneDrive sync roots currently tracked by this guard.
    pub fn onedrive_roots(&self) -> &[String] {
        &self.onedrive_roots
    }

    /// Returns the canonical lowercase `%SYSTEMROOT%` / `Windows` directory tracked by this guard.
    pub fn windows_root(&self) -> &str {
        &self.windows_root
    }

    /// Returns the canonical lowercase `%PROGRAMFILES%` / `%PROGRAMFILES(X86)%` roots tracked by this guard.
    pub fn program_files_roots(&self) -> &[String] {
        &self.program_files_roots
    }

    /// Returns the canonical lowercase `%LOCALAPPDATA%` directory tracked by this guard, if known.
    pub fn local_app_data(&self) -> Option<&str> {
        self.local_app_data.as_deref()
    }

    /// Returns the canonical lowercase `%USERPROFILE%` directory tracked by this guard, if known.
    pub fn user_profile(&self) -> Option<&str> {
        self.user_profile.as_deref()
    }

    /// Returns `true` when `path` (canonicalized) falls inside any protected cloud sync root
    /// (OneDrive, Dropbox, Google DriveFS, or iCloud Drive).
    pub fn is_cloud_sync_path_str(&self, path: &str) -> bool {
        canonicalize_action_path(path)
            .map(|norm| self.is_cloud_sync_path(&norm))
            .unwrap_or(false)
    }

    /// Returns `true` when canonical lowercase `norm` falls inside a tracked OneDrive sync root
    /// (exact root or descendant), excluding non-OneDrive cloud sync roots.
    pub fn is_onedrive_path_canonical(&self, norm: &str) -> bool {
        if self.is_non_onedrive_cloud_sync_path(norm) {
            return false;
        }
        if self
            .onedrive_roots
            .iter()
            .any(|root| is_exact_or_under(norm, root))
        {
            return true;
        }
        if let Some(profile) = &self.user_profile {
            if let Some(rest) = norm
                .strip_prefix(profile)
                .and_then(|r| r.strip_prefix('\\'))
            {
                let first_seg = rest.split('\\').next().unwrap_or("");
                if first_seg == "onedrive" || first_seg.starts_with("onedrive - ") {
                    return true;
                }
            }
        }
        false
    }

    /// Returns `true` when canonical lowercase `norm` is **strictly inside** (descendant of, not
    /// equal to) a tracked OneDrive sync root, excluding non-OneDrive cloud sync roots.
    pub fn is_strictly_inside_onedrive_root(&self, norm: &str) -> bool {
        if self.is_non_onedrive_cloud_sync_path(norm) {
            return false;
        }
        if self
            .onedrive_roots
            .iter()
            .any(|root| is_strictly_under(norm, root))
        {
            return true;
        }
        if let Some(profile) = &self.user_profile {
            if let Some(rest) = norm
                .strip_prefix(profile)
                .and_then(|r| r.strip_prefix('\\'))
            {
                if let Some((first_seg, tail)) = rest.split_once('\\') {
                    if !tail.is_empty()
                        && (first_seg == "onedrive" || first_seg.starts_with("onedrive - "))
                    {
                        return true;
                    }
                }
            }
        }
        false
    }

    /// Evaluates whether OneDrive official dehydration (`ActionKind::Dehydrate`, Spec 09 §4.1)
    /// is blocked on `path`.
    ///
    /// Reverse-allowlist semantics:
    /// - NEVER relaxes `Delete` / `Junction` / `Compress` protection over `OneDriveRoot`.
    /// - Blocks non-OneDrive cloud sync roots (Dropbox / Google DriveFS / iCloud), `C:\Windows`,
    ///   volume roots, structural roots, other users' profiles, and any path outside verified
    ///   OneDrive sync roots (including the OneDrive root directory itself).
    pub fn check_dehydrate_violation(
        &self,
        path: &str,
    ) -> Result<Option<GuardViolation>, ActionError> {
        let canonical = canonicalize_action_path(path)?;
        Ok(self
            .classify_dehydrate_block(&canonical)
            .map(|(category, reason)| GuardViolation {
                action: ActionKind::Dehydrate,
                input_path: path.to_string(),
                canonical_path: canonical,
                category,
                reason: reason.to_string(),
            }))
    }

    /// Enforces lexical OneDrive dehydration guardrails on `path`, returning the canonical path
    /// when allowed. Fails closed on UNC shares.
    pub fn ensure_dehydrate_allowed(&self, path: &str) -> Result<String, ActionError> {
        let canonical = canonicalize_action_path(path)?;
        if let Some((category, reason)) = self.classify_dehydrate_block(&canonical) {
            return Err(GuardViolation {
                action: ActionKind::Dehydrate,
                input_path: path.to_string(),
                canonical_path: canonical,
                category,
                reason: reason.to_string(),
            }
            .into_error());
        }
        if canonical.starts_with(r"\\") {
            return Err(ActionError::InvalidPath {
                path: path.to_string(),
                reason: "OneDrive dehydration requires a local Windows drive path, not a UNC share"
                    .to_string(),
            });
        }
        Ok(canonical)
    }

    /// Filesystem- and Cloud-Filter-aware OneDrive dehydration guardrail check (Spec 09 §4.1):
    /// 1. Enforces lexical [`Self::ensure_dehydrate_allowed`].
    /// 2. Rejects name-surrogate reparse points (symlinks / junctions / mount points) while
    ///    permitting non-surrogate Cloud Filter placeholders (`IO_REPARSE_TAG_CLOUD*`).
    /// 3. Resolves real ancestor directory paths to prevent symlink/8.3 traversal outside
    ///    OneDrive sync roots without triggering hydration of the leaf placeholder file.
    /// 4. Verifies via Win32 `CfGetSyncRootInfoByPath` that `path` is currently managed by an
    ///    active Windows Cloud Filter sync root.
    pub fn ensure_dehydrate_allowed_on_disk(&self, path: &Path) -> Result<String, ActionError> {
        self.ensure_dehydrate_allowed_on_disk_with(
            path,
            crate::onedrive::is_path_in_active_cloud_sync_root,
        )
    }

    /// Testable variant of [`Self::ensure_dehydrate_allowed_on_disk`] accepting an injected
    /// Cloud Filter sync-root verifier (mocking `CfGetSyncRootInfoByPath`).
    pub fn ensure_dehydrate_allowed_on_disk_with<F>(
        &self,
        path: &Path,
        verify_sync_root: F,
    ) -> Result<String, ActionError>
    where
        F: Fn(&Path) -> bool,
    {
        let raw = path_to_utf8(path)?;
        let lexical = self.ensure_dehydrate_allowed(&raw)?;

        let meta = std::fs::symlink_metadata(path).map_err(|err| {
            if err.kind() == std::io::ErrorKind::NotFound {
                ActionError::PathNotFound {
                    path: path.to_path_buf(),
                }
            } else {
                ActionError::Io(err)
            }
        })?;

        if is_metadata_reparse_point(&meta) {
            let kind = classify_metadata_reparse_point(path, &meta);
            match kind {
                ReparsePointKind::CloudPlaceholder | ReparsePointKind::WofFileCompressed => {}
                ReparsePointKind::None => {}
                ReparsePointKind::NameSurrogate
                | ReparsePointKind::WofWimBacked
                | ReparsePointKind::Other => {
                    return Err(GuardViolation {
                        action: ActionKind::Dehydrate,
                        input_path: raw,
                        canonical_path: lexical,
                        category: ProtectedCategory::OneDriveRoot,
                        reason: "OneDrive dehydration refuses symlinks, junctions, and non-cloud reparse points to prevent sync-root escape".to_string(),
                    }
                    .into_error());
                }
            }
        }

        // Resolve parent directory real path (without opening/hydrating the leaf file) and re-check
        // that the real on-disk path remains strictly inside a verified OneDrive sync root.
        let resolved_str = if let (Some(parent), Some(leaf)) = (path.parent(), path.file_name()) {
            if let Some(real_parent) = resolve_real_path_if_exists(parent)? {
                path_to_utf8(&real_parent.join(leaf))?
            } else {
                raw.clone()
            }
        } else {
            raw.clone()
        };
        self.ensure_dehydrate_allowed(&resolved_str)?;

        if !verify_sync_root(path) {
            return Err(GuardViolation {
                action: ActionKind::Dehydrate,
                input_path: raw,
                canonical_path: lexical,
                category: ProtectedCategory::OneDriveRoot,
                reason: "path is not under an active Windows Cloud Filter sync root (CfGetSyncRootInfoByPath verification failed)".to_string(),
            }
            .into_error());
        }

        Ok(lexical)
    }

    /// Filesystem-aware WOF compression guardrail check.
    ///
    /// Resolves the real on-disk path (or nearest existing ancestor) via `fs::canonicalize` to
    /// prevent symlink / Junction aliasing and 8.3 short-name bypasses.
    pub fn ensure_compress_allowed_on_disk(&self, path: &Path) -> Result<String, ActionError> {
        let raw = path_to_utf8(path)?;
        let lexical = self.ensure_compress_allowed(&raw)?;

        if let Some(resolved) = resolve_real_path_if_exists(path)? {
            let resolved_str = path_to_utf8(&resolved)?;
            self.ensure_compress_allowed(&resolved_str)?;
        }

        Ok(lexical)
    }

    /// Returns the canonical lowercase application root whitelist independently authorized for
    /// [`crate::CommandTemplate::WofCompactPrivileged`] (Spec 08 §6.3, hardened by P1-2).
    ///
    /// Always includes machine-wide `%PROGRAMFILES%` and `%PROGRAMFILES(X86)%`, plus
    /// `<verified_profile>\AppData\Local\Programs` ONLY when `verified_privileged_user_profile`
    /// was explicitly populated from an OS-trusted source (`HKLM\...\ProfileList\<SID>`).
    /// NEVER trusts client-supplied `user_context.local_app_data` or `user_context.user_profile`.
    ///
    /// Completely independent from frontend elevation-hint heuristics such as
    /// `path_requires_elevation_for_mutation`.
    pub fn privileged_wof_app_roots(&self) -> Vec<String> {
        let mut roots = Vec::new();
        for pf in &self.program_files_roots {
            push_unique(&mut roots, pf.clone());
        }
        if let Some(verified_profile) = &self.verified_privileged_user_profile {
            push_unique(
                &mut roots,
                format!(r"{verified_profile}\appdata\local\programs"),
            );
        }
        roots
    }

    /// Independently validates that `target_root` is both allowed by [`ActionKind::Compress`]
    /// (`check_compress_violation`) AND strictly inside one of [`Self::privileged_wof_app_roots`].
    pub fn ensure_privileged_wof_root_allowed(&self, path: &str) -> Result<String, ActionError> {
        let roots = self.privileged_wof_app_roots();
        self.ensure_privileged_wof_root_allowed_with_roots(path, &roots)
    }

    /// Variant of [`Self::ensure_privileged_wof_root_allowed`] accepting explicit canonical roots
    /// (for deterministic unit tests without mutating process environment variables).
    pub fn ensure_privileged_wof_root_allowed_with_roots(
        &self,
        path: &str,
        allowed_roots: &[String],
    ) -> Result<String, ActionError> {
        let canonical = self.ensure_compress_allowed(path)?;
        if !allowed_roots
            .iter()
            .any(|root| is_strictly_under(&canonical, root))
        {
            return Err(ActionError::InvalidCommandParameter {
                template_id: "wof_compact_privileged",
                parameter: "target_root",
                reason: format!(
                    "privileged_root_not_allowed: '{}' must be strictly inside an authorized application root ({})",
                    canonical,
                    allowed_roots.join(", ")
                ),
            });
        }
        Ok(canonical)
    }

    /// Filesystem-aware privileged WOF root authorization: enforces lexical + resolved real-path
    /// whitelist & [`ActionKind::Compress`] checks, requires an existing directory, and rejects
    /// any directory reparse point/symlink.
    pub fn ensure_privileged_wof_root_allowed_on_disk(
        &self,
        path: &Path,
    ) -> Result<String, ActionError> {
        let roots = self.privileged_wof_app_roots();
        self.ensure_privileged_wof_root_allowed_on_disk_with_roots(path, &roots)
    }

    /// Testable variant of [`Self::ensure_privileged_wof_root_allowed_on_disk`].
    pub fn ensure_privileged_wof_root_allowed_on_disk_with_roots(
        &self,
        path: &Path,
        allowed_roots: &[String],
    ) -> Result<String, ActionError> {
        let raw = path_to_utf8(path)?;
        let lexical = self.ensure_privileged_wof_root_allowed_with_roots(&raw, allowed_roots)?;

        let meta = std::fs::symlink_metadata(path).map_err(|err| {
            if err.kind() == std::io::ErrorKind::NotFound {
                ActionError::PathNotFound {
                    path: path.to_path_buf(),
                }
            } else {
                ActionError::Io(err)
            }
        })?;
        if is_metadata_reparse_point(&meta) {
            return Err(ActionError::InvalidCommandParameter {
                template_id: "wof_compact_privileged",
                parameter: "target_root",
                reason: "target_root must not be a reparse point or symlink".to_string(),
            });
        }
        if !meta.is_dir() {
            return Err(ActionError::InvalidCommandParameter {
                template_id: "wof_compact_privileged",
                parameter: "target_root",
                reason: "target_root must be an existing directory".to_string(),
            });
        }

        if let Some(resolved) = resolve_real_path_if_exists(path)? {
            let resolved_str = path_to_utf8(&resolved)?;
            self.ensure_privileged_wof_root_allowed_with_roots(&resolved_str, allowed_roots)?;
        }

        Ok(lexical)
    }

    /// Returns the canonical lowercase source-root whitelist independently authorized for
    /// privileged Junction RPC (`IpcCommand::ExecuteJunctionAction`; Spec 09 §3.3, E5.1b).
    ///
    /// Always includes machine-wide `%PROGRAMFILES%`, `%PROGRAMFILES(X86)%`, and `%PROGRAMDATA%`,
    /// plus `<verified_profile>\AppData\Local\Programs` ONLY when `verified_privileged_user_profile`
    /// was populated from an OS-trusted source (`HKLM\...\ProfileList\<verified_sid>`).
    /// NEVER trusts client-supplied `user_context.user_profile` or `user_context.local_app_data`.
    pub fn privileged_junction_source_roots(&self) -> Vec<String> {
        let mut roots = Vec::new();
        for pf in &self.program_files_roots {
            push_unique(&mut roots, pf.clone());
        }
        for pd in &self.program_data_roots {
            push_unique(&mut roots, pd.clone());
        }
        if let Some(verified_profile) = &self.verified_privileged_user_profile {
            push_unique(
                &mut roots,
                format!(r"{verified_profile}\appdata\local\programs"),
            );
        }
        roots
    }

    /// Classifies `path` into [`PrivilegedJunctionSourceDomain::SystemProtected`]
    /// (`%PROGRAMFILES%`, `%PROGRAMFILES(X86)%`, `%PROGRAMDATA%`) vs
    /// [`PrivilegedJunctionSourceDomain::UserOwnedPrograms`] (`<verified_profile>\AppData\Local\Programs`).
    pub fn classify_privileged_junction_source_domain(
        &self,
        path: &str,
    ) -> Result<PrivilegedJunctionSourceDomain, ActionError> {
        let canonical = canonicalize_action_path(path)?;
        if self
            .program_files_roots
            .iter()
            .chain(self.program_data_roots.iter())
            .any(|root| is_exact_or_under(&canonical, root))
        {
            Ok(PrivilegedJunctionSourceDomain::SystemProtected)
        } else {
            Ok(PrivilegedJunctionSourceDomain::UserOwnedPrograms)
        }
    }

    /// Returns `true` when `norm` lies inside `<Drive>:\Users` (any user profile, including the
    /// caller's own `%USERPROFILE%`).
    fn is_any_user_profile_path(norm: &str) -> bool {
        let bytes = norm.as_bytes();
        if bytes.len() < 8 || !bytes[0].is_ascii_alphabetic() || bytes[1] != b':' {
            return false;
        }
        let rest = &norm[2..];
        rest == r"\users" || rest.starts_with(r"\users\")
    }

    /// Returns `true` when `norm` lies inside `<Drive>:\Users\<AnyUser>` for a user profile
    /// other than the OS-verified `verified_privileged_user_profile` (fail-closed when absent).
    fn is_other_user_profile_path(&self, norm: &str) -> bool {
        let bytes = norm.as_bytes();
        let is_under_users_dir = bytes.len() >= 10
            && bytes[0].is_ascii_alphabetic()
            && bytes[1] == b':'
            && &bytes[2..9] == b"\\users\\";
        if !is_under_users_dir {
            return false;
        }
        match &self.verified_privileged_user_profile {
            Some(verified) => !is_exact_or_under(norm, verified),
            None => true,
        }
    }

    /// Checks OS-critical subdirectory exclusions inside `%PROGRAMFILES%`, `%PROGRAMFILES(X86)%`,
    /// and `%PROGRAMDATA%` for privileged Junction RPC (Spec 09 §3.3 item 3.2) and official
    /// Win32 uninstaller validation (Spec 10 §4.1).
    pub(crate) fn matching_privileged_junction_os_exclusion(
        &self,
        norm: &str,
    ) -> Option<&'static str> {
        for pf in &self.program_files_roots {
            if let Some(rel) = norm.strip_prefix(pf).and_then(|r| r.strip_prefix('\\')) {
                let first_seg = rel.split('\\').next().unwrap_or("");
                if first_seg == "windowsapps" {
                    return Some("Program Files\\WindowsApps");
                }
                if first_seg == "modifiablewindowsapps" {
                    return Some("Program Files\\ModifiableWindowsApps");
                }
                if first_seg.starts_with("windows defender") {
                    return Some("Program Files\\Windows Defender*");
                }
                if first_seg == "windows nt" {
                    return Some("Program Files\\Windows NT");
                }
                if first_seg == "windowspowershell" {
                    return Some("Program Files\\WindowsPowerShell");
                }
                if first_seg == "windows mail" {
                    return Some("Program Files\\Windows Mail");
                }
                if first_seg == "windows media player" {
                    return Some("Program Files\\Windows Media Player");
                }
                if first_seg == "internet explorer" {
                    return Some("Program Files\\Internet Explorer");
                }
                if rel == "common files" || is_exact_or_under(rel, r"common files\microsoft shared")
                {
                    return Some("Program Files\\Common Files\\Microsoft Shared");
                }
            }
        }
        for pd in &self.program_data_roots {
            if let Some(rel) = norm.strip_prefix(pd).and_then(|r| r.strip_prefix('\\')) {
                let first_seg = rel.split('\\').next().unwrap_or("");
                if first_seg == "package cache" {
                    return Some("ProgramData\\Package Cache");
                }
                if first_seg == "packages" {
                    return Some("ProgramData\\Packages");
                }
                if first_seg == "ssh" {
                    return Some("ProgramData\\ssh");
                }
                if rel == "microsoft" {
                    return Some("ProgramData\\Microsoft");
                }
                if first_seg == "microsoft" {
                    let second_seg = rel.split('\\').nth(1).unwrap_or("");
                    if second_seg.starts_with("windows") {
                        return Some("ProgramData\\Microsoft\\Windows*");
                    }
                    if second_seg == "crypto" {
                        return Some("ProgramData\\Microsoft\\Crypto");
                    }
                    if second_seg == "diagnosis" {
                        return Some("ProgramData\\Microsoft\\Diagnosis");
                    }
                }
            }
        }
        None
    }

    /// Purely lexical privileged Junction source authorization check.
    pub fn ensure_privileged_junction_source_allowed(
        &self,
        path: &str,
    ) -> Result<String, ActionError> {
        let roots = self.privileged_junction_source_roots();
        self.ensure_privileged_junction_source_allowed_with_roots(path, &roots)
    }

    /// Testable variant of [`Self::ensure_privileged_junction_source_allowed`] with explicit roots.
    pub fn ensure_privileged_junction_source_allowed_with_roots(
        &self,
        path: &str,
        allowed_roots: &[String],
    ) -> Result<String, ActionError> {
        let canonical = self.ensure_junction_allowed(path)?;
        if canonical.starts_with(r"\\") {
            return Err(ActionError::InvalidJunctionPair {
                source: path.to_string(),
                target: String::new(),
                reason: "NTFS Junction source must be a local drive path, not a UNC share"
                    .to_string(),
            });
        }
        if let Some(ac) = matching_anti_cheat_segment(&canonical) {
            return Err(GuardViolation {
                action: ActionKind::Junction,
                input_path: path.to_string(),
                canonical_path: canonical,
                category: ProtectedCategory::AntiCheat,
                reason: format!(
                    "privileged Junction is forbidden inside anti-cheat directory '{ac}'"
                ),
            }
            .into_error());
        }
        if self.is_other_user_profile_path(&canonical) {
            return Err(ActionError::InvalidJunctionPair {
                source: path.to_string(),
                target: String::new(),
                reason: format!(
                    "privileged_junction_cross_user_denied: source '{}' belongs to another user profile",
                    canonical
                ),
            });
        }
        if let Some(excluded) = self.matching_privileged_junction_os_exclusion(&canonical) {
            return Err(ActionError::InvalidJunctionPair {
                source: path.to_string(),
                target: String::new(),
                reason: format!(
                    "privileged_junction_excluded_os_subdir: '{}' is inside OS-excluded directory '{excluded}'",
                    canonical
                ),
            });
        }
        if !allowed_roots
            .iter()
            .any(|root| is_strictly_under(&canonical, root))
        {
            return Err(ActionError::InvalidJunctionPair {
                source: path.to_string(),
                target: String::new(),
                reason: format!(
                    "privileged_junction_source_not_allowed: '{}' must be strictly inside an authorized privileged Junction root ({})",
                    canonical,
                    allowed_roots.join(", ")
                ),
            });
        }
        Ok(canonical)
    }

    /// Purely lexical privileged Junction target authorization check (blocks blacklists, UNC,
    /// anti-cheat directories, and other users' `C:\Users\<other>\...` profiles).
    pub fn ensure_privileged_junction_target_allowed(
        &self,
        target: &str,
    ) -> Result<String, ActionError> {
        self.ensure_privileged_junction_target_allowed_for_domain(
            target,
            PrivilegedJunctionSourceDomain::UserOwnedPrograms,
        )
    }

    /// Domain-aware privileged Junction target authorization check:
    /// - Always enforces [`Self::ensure_junction_allowed`], local drive, anti-cheat, and cross-user
    ///   profile guards.
    /// - When `domain == PrivilegedJunctionSourceDomain::SystemProtected`, additionally forbids
    ///   ANY `<Drive>:\Users\...` target (including the caller's own `%USERPROFILE%`) so system
    ///   binaries under `Program Files` / `ProgramData` can never be redirected into a
    ///   user-controlled profile directory.
    pub fn ensure_privileged_junction_target_allowed_for_domain(
        &self,
        target: &str,
        domain: PrivilegedJunctionSourceDomain,
    ) -> Result<String, ActionError> {
        let canonical = self.ensure_junction_allowed(target)?;
        if canonical.starts_with(r"\\") {
            return Err(ActionError::InvalidJunctionPair {
                source: String::new(),
                target: target.to_string(),
                reason: "NTFS Junction target must be a local drive path, not a UNC share"
                    .to_string(),
            });
        }
        if let Some(ac) = matching_anti_cheat_segment(&canonical) {
            return Err(GuardViolation {
                action: ActionKind::Junction,
                input_path: target.to_string(),
                canonical_path: canonical,
                category: ProtectedCategory::AntiCheat,
                reason: format!(
                    "privileged Junction target is forbidden inside anti-cheat directory '{ac}'"
                ),
            }
            .into_error());
        }
        if domain == PrivilegedJunctionSourceDomain::SystemProtected
            && Self::is_any_user_profile_path(&canonical)
        {
            return Err(ActionError::InvalidJunctionPair {
                source: String::new(),
                target: target.to_string(),
                reason: format!(
                    "privileged_junction_system_target_under_user_profile: system-protected source cannot be migrated into user profile path '{canonical}'"
                ),
            });
        }
        if self.is_other_user_profile_path(&canonical) {
            return Err(ActionError::InvalidJunctionPair {
                source: String::new(),
                target: target.to_string(),
                reason: format!(
                    "privileged_junction_cross_user_denied: target '{}' belongs to another user profile",
                    canonical
                ),
            });
        }
        Ok(canonical)
    }

    /// Purely lexical privileged Junction pair authorization (pair invariants + source whitelist
    /// + OS subdir exclusions + anti-cheat + cross-user guard on both ends).
    pub fn ensure_privileged_junction_pair_allowed(
        &self,
        source: &str,
        target: &str,
    ) -> Result<(String, String), ActionError> {
        let roots = self.privileged_junction_source_roots();
        self.ensure_privileged_junction_pair_allowed_with_roots(source, target, &roots)
    }

    /// Testable variant of [`Self::ensure_privileged_junction_pair_allowed`].
    pub fn ensure_privileged_junction_pair_allowed_with_roots(
        &self,
        source: &str,
        target: &str,
        allowed_roots: &[String],
    ) -> Result<(String, String), ActionError> {
        let (canon_src, canon_dst) = self.validate_junction_pair(source, target)?;
        self.ensure_privileged_junction_source_allowed_with_roots(source, allowed_roots)?;
        let domain = self.classify_privileged_junction_source_domain(&canon_src)?;
        self.ensure_privileged_junction_target_allowed_for_domain(target, domain)?;
        Ok((canon_src, canon_dst))
    }

    /// Filesystem-aware privileged Junction authorization gate (Spec 09 §3.3 item 3):
    /// 1. Enforces lexical pair + source-root whitelist + OS exclusions + anti-cheat + cross-user.
    /// 2. Enforces full on-disk `ensure_junction_pair_allowed_on_disk` (or
    ///    `validate_junction_pair_on_disk_paths` when `allow_existing_source_junction == true` for
    ///    recovery/restore).
    /// 3. Resolves real on-disk paths of `source` and `target` (blocking symlink / 8.3 aliasing)
    ///    and re-checks both against the privileged whitelist, OS exclusions, anti-cheat, and
    ///    cross-user guards.
    /// 4. Verifies `target` resides on a local fixed NTFS volume (`DRIVE_FIXED` + `"NTFS"`).
    pub fn ensure_privileged_junction_source_allowed_on_disk(
        &self,
        source: &Path,
        target: &Path,
        allow_existing_source_junction: bool,
    ) -> Result<(String, String), ActionError> {
        let roots = self.privileged_junction_source_roots();
        self.ensure_privileged_junction_source_allowed_on_disk_with_roots(
            source,
            target,
            allow_existing_source_junction,
            &roots,
        )
    }

    /// Testable variant of [`Self::ensure_privileged_junction_source_allowed_on_disk`].
    pub fn ensure_privileged_junction_source_allowed_on_disk_with_roots(
        &self,
        source: &Path,
        target: &Path,
        allow_existing_source_junction: bool,
        allowed_roots: &[String],
    ) -> Result<(String, String), ActionError> {
        let src_raw = path_to_utf8(source)?;
        let dst_raw = path_to_utf8(target)?;

        // 1. Fail closed lexically BEFORE touching disk so unauthorized paths never leak existence
        //    or bypass the whitelist when absent.
        self.ensure_privileged_junction_pair_allowed_with_roots(&src_raw, &dst_raw, allowed_roots)?;

        // 2. Enforce target volume is a local fixed NTFS drive (rejects removable/network/FAT/exFAT).
        verify_local_fixed_ntfs_volume(target)?;

        // 3. Enforce full on-disk Junction pair invariants (reparse check, existing dir, etc.).
        let (canon_src, canon_dst) = if allow_existing_source_junction {
            self.validate_junction_pair_on_disk_paths(source, target)?
        } else {
            self.ensure_junction_pair_allowed_on_disk(source, target)?
        };

        // 4. Re-validate resolved real paths against privileged whitelist, OS exclusions,
        //    anti-cheat, and cross-user guards (preventing symlink/8.3 bypasses).
        let resolved_src_str = if allow_existing_source_junction {
            match std::fs::symlink_metadata(source) {
                Ok(meta) if !is_metadata_reparse_point(&meta) => {
                    let real = std::fs::canonicalize(source)?;
                    path_to_utf8(&real)?
                }
                _ => {
                    if let (Some(parent), Some(leaf)) = (source.parent(), source.file_name()) {
                        if let Some(real_parent) = resolve_real_path_if_exists(parent)? {
                            path_to_utf8(&real_parent.join(leaf))?
                        } else {
                            src_raw
                        }
                    } else {
                        src_raw
                    }
                }
            }
        } else {
            let real = std::fs::canonicalize(source)?;
            path_to_utf8(&real)?
        };
        self.ensure_privileged_junction_source_allowed_with_roots(
            &resolved_src_str,
            allowed_roots,
        )?;
        let resolved_domain = self.classify_privileged_junction_source_domain(&resolved_src_str)?;

        if let Some(resolved_dst) = resolve_real_path_if_exists(target)? {
            let resolved_dst_str = path_to_utf8(&resolved_dst)?;
            self.ensure_privileged_junction_target_allowed_for_domain(
                &resolved_dst_str,
                resolved_domain,
            )?;
            verify_local_fixed_ntfs_volume(&resolved_dst)?;
        }

        Ok((canon_src, canon_dst))
    }

    /// Validates both sides of a Junction migration (`source` -> `target`) purely lexically.
    ///
    /// Enforces:
    /// 1. Neither `source` nor `target` may be UNC paths (NTFS Junctions require local drive paths).
    /// 2. Both `source` and `target` pass [`Self::ensure_junction_allowed`].
    /// 3. `source` and `target` are distinct and neither is an ancestor/descendant of the other
    ///    (preventing recursive Junction loops).
    pub fn validate_junction_pair(
        &self,
        source: &str,
        target: &str,
    ) -> Result<(String, String), ActionError> {
        let canon_src = self.ensure_junction_allowed(source)?;
        let canon_dst = self.ensure_junction_allowed(target)?;

        if canon_src.starts_with(r"\\") {
            return Err(ActionError::InvalidJunctionPair {
                source: source.to_string(),
                target: target.to_string(),
                reason: "NTFS Junction source must be a local drive path, not a UNC share"
                    .to_string(),
            });
        }
        if canon_dst.starts_with(r"\\") {
            return Err(ActionError::InvalidJunctionPair {
                source: source.to_string(),
                target: target.to_string(),
                reason: "NTFS Junction target must be a local drive path, not a UNC share"
                    .to_string(),
            });
        }
        if canon_src == canon_dst {
            return Err(ActionError::InvalidJunctionPair {
                source: source.to_string(),
                target: target.to_string(),
                reason: "source and target paths must not be identical".to_string(),
            });
        }
        if is_exact_or_under(&canon_dst, &canon_src) {
            return Err(ActionError::InvalidJunctionPair {
                source: source.to_string(),
                target: target.to_string(),
                reason: "target path cannot be inside source directory (would create a recursive Junction loop)".to_string(),
            });
        }
        if is_exact_or_under(&canon_src, &canon_dst) {
            return Err(ActionError::InvalidJunctionPair {
                source: source.to_string(),
                target: target.to_string(),
                reason: "source path cannot be inside target directory".to_string(),
            });
        }

        Ok((canon_src, canon_dst))
    }

    /// Filesystem-aware delete guardrail check.
    ///
    /// In addition to lexical validation via [`Self::ensure_delete_allowed`], resolves the real
    /// on-disk path (or nearest existing ancestor) via `fs::canonicalize` to prevent symlink /
    /// Junction aliasing bypasses (e.g. `C:\Temp\link_to_sys32\foo` pointing into `C:\Windows\System32`).
    pub fn ensure_delete_allowed_on_disk(&self, path: &Path) -> Result<String, ActionError> {
        let raw = path_to_utf8(path)?;
        let lexical = self.ensure_delete_allowed(&raw)?;

        if let Some(resolved) = resolve_real_path_if_exists(path)? {
            let resolved_str = path_to_utf8(&resolved)?;
            self.ensure_delete_allowed(&resolved_str)?;
        }

        Ok(lexical)
    }

    /// Returns `true` when `norm` (a canonical lowercase path) is an exact Windows system cache
    /// directory root (e.g. `C:\Windows\Temp`, `Minidump`, `Logs\CBS`, `Logs\DISM`,
    /// `SoftwareDistribution\Download`, `DeliveryOptimization\Cache`) whose root directory MUST
    /// NEVER be renamed or deleted wholesale (`children_only: true` is mandatory; R2-006).
    pub fn requires_children_only_for_delete(&self, norm: &str) -> bool {
        if let Some(rest) = norm.strip_prefix(&self.windows_root) {
            if let Some(rel) = rest.strip_prefix('\\') {
                const SYSTEM_ROOT_DIRS: &[&str] = &[
                    "temp",
                    "minidump",
                    r"logs\cbs",
                    r"logs\dism",
                    r"softwaredistribution\download",
                    r"serviceprofiles\networkservice\appdata\local\microsoft\windows\deliveryoptimization\cache",
                ];
                if SYSTEM_ROOT_DIRS.contains(&rel) {
                    return true;
                }
            }
        }
        let pd_do_cache = format!(
            r"{}\programdata\microsoft\windows\deliveryoptimization\cache",
            self.system_drive
        );
        if norm == pd_do_cache {
            return true;
        }
        if let Some(profile) = &self.user_profile {
            let user_temp = format!(r"{profile}\appdata\local\temp");
            if norm == user_temp {
                return true;
            }
        }
        false
    }

    /// Lexical delete guardrail check that ALSO enforces `children_only: true` for exact Windows
    /// system/temp cache directory roots (R2-006).
    pub fn ensure_delete_scope_allowed(
        &self,
        path: &str,
        children_only: bool,
    ) -> Result<String, ActionError> {
        let canonical = self.ensure_delete_allowed(path)?;
        if !children_only && self.requires_children_only_for_delete(&canonical) {
            return Err(GuardViolation {
                action: ActionKind::Delete,
                input_path: path.to_string(),
                canonical_path: canonical,
                category: ProtectedCategory::WindowsRoot,
                reason: "Windows 系统/临时缓存目录本体受保护，禁止整目录移走或删除；仅允许启用 children_only=true 清空内部未占用子项".to_string(),
            }
            .into_error());
        }
        Ok(canonical)
    }

    /// Filesystem-aware delete guardrail check that ALSO enforces `children_only: true` for
    /// exact Windows system/temp cache directory roots (R2-006).
    pub fn ensure_delete_scope_allowed_on_disk(
        &self,
        path: &Path,
        children_only: bool,
    ) -> Result<String, ActionError> {
        let raw = path_to_utf8(path)?;
        let lexical = self.ensure_delete_scope_allowed(&raw, children_only)?;

        if let Some(resolved) = resolve_real_path_if_exists(path)? {
            let resolved_str = path_to_utf8(&resolved)?;
            self.ensure_delete_scope_allowed(&resolved_str, children_only)?;
        }

        Ok(lexical)
    }

    /// Filesystem-aware Junction migration preflight guardrail check.
    ///
    /// Enforces:
    /// 1. Lexical pair validation via [`Self::validate_junction_pair`].
    /// 2. `source` exists on disk, is a real directory, and is **not** already a reparse point
    ///    (symlink / Junction / OneDrive placeholder).
    /// 3. Resolved real paths of `source` and `target` (or `target`'s nearest existing ancestor)
    ///    also pass [`Self::validate_junction_pair`] / [`Self::ensure_junction_allowed`].
    pub fn ensure_junction_pair_allowed_on_disk(
        &self,
        source: &Path,
        target: &Path,
    ) -> Result<(String, String), ActionError> {
        let src_raw = path_to_utf8(source)?;
        let dst_raw = path_to_utf8(target)?;
        let (canon_src, canon_dst) = self.validate_junction_pair(&src_raw, &dst_raw)?;

        let meta = std::fs::symlink_metadata(source).map_err(|err| {
            if err.kind() == std::io::ErrorKind::NotFound {
                ActionError::PathNotFound {
                    path: source.to_path_buf(),
                }
            } else {
                ActionError::Io(err)
            }
        })?;

        if is_metadata_reparse_point(&meta) {
            return Err(ActionError::InvalidJunctionPair {
                source: src_raw,
                target: dst_raw,
                reason: "source path is already a reparse point (Junction or symbolic link)"
                    .to_string(),
            });
        }

        if !meta.is_dir() {
            return Err(ActionError::InvalidJunctionPair {
                source: src_raw,
                target: dst_raw,
                reason: "NTFS Junction source must be an existing directory".to_string(),
            });
        }

        let resolved_src = std::fs::canonicalize(source)?;
        let resolved_src_str = path_to_utf8(&resolved_src)?;
        let resolved_dst_str = if let Some(resolved_dst) = resolve_real_path_if_exists(target)? {
            path_to_utf8(&resolved_dst)?
        } else {
            dst_raw
        };

        self.validate_junction_pair(&resolved_src_str, &resolved_dst_str)?;

        Ok((canon_src, canon_dst))
    }

    /// Filesystem-aware Junction path validation for recovery, restore, and rollback operations
    /// where `source` may legitimately already be a Junction (or temporarily absent) while still
    /// resolving 8.3 short names and symlinked ancestor directories on both `source` and `target`.
    pub fn validate_junction_pair_on_disk_paths(
        &self,
        source: &Path,
        target: &Path,
    ) -> Result<(String, String), ActionError> {
        let src_raw = path_to_utf8(source)?;
        let dst_raw = path_to_utf8(target)?;
        let (canon_src, canon_dst) = self.validate_junction_pair(&src_raw, &dst_raw)?;

        // Resolve `source` without dereferencing a legitimate Junction at `source` itself:
        // canonicalize its parent (or nearest existing ancestor) and reattach the leaf name.
        let resolved_src_str = match std::fs::symlink_metadata(source) {
            Ok(meta) if !is_metadata_reparse_point(&meta) => {
                let real = std::fs::canonicalize(source)?;
                path_to_utf8(&real)?
            }
            _ => {
                if let (Some(parent), Some(leaf)) = (source.parent(), source.file_name()) {
                    if let Some(real_parent) = resolve_real_path_if_exists(parent)? {
                        path_to_utf8(&real_parent.join(leaf))?
                    } else {
                        src_raw
                    }
                } else {
                    src_raw
                }
            }
        };

        let resolved_dst_str = if let Some(resolved_dst) = resolve_real_path_if_exists(target)? {
            path_to_utf8(&resolved_dst)?
        } else {
            dst_raw
        };

        self.validate_junction_pair(&resolved_src_str, &resolved_dst_str)?;
        Ok((canon_src, canon_dst))
    }

    fn classify_delete_block(&self, norm: &str) -> Option<(ProtectedCategory, &'static str)> {
        if let Some(mapped_local) = resolve_admin_share_unc_to_local(norm, &self.windows_root) {
            if let Some(hit) = self.classify_delete_block(&mapped_local) {
                return Some(hit);
            }
        }
        if norm.is_empty() || is_volume_root(norm) {
            return Some((
                ProtectedCategory::VolumeRoot,
                "cannot delete or quarantine a volume root",
            ));
        }
        if let Some(hit) = check_any_drive_system_special(norm) {
            return Some(hit);
        }
        if is_exact_or_under(norm, &self.winsxs) {
            return Some((
                ProtectedCategory::WinSxS,
                "WinSxS component store is strictly protected; use DISM command template instead",
            ));
        }
        if self
            .windows_core_subtrees
            .iter()
            .any(|root| is_exact_or_under(norm, root))
        {
            return Some((
                ProtectedCategory::WindowsCoreSubtree,
                "Windows core system directory (System32/SysWOW64/Boot/Servicing/SystemApps) is strictly protected",
            ));
        }
        // REV-R1-025: Default-deny the entire `C:\Windows` subtree except for the explicit narrow
        // cache whitelist aligned with `rules/windows.yaml` and `core-rules::ProtectedBlacklist`.
        if is_exact_or_under(norm, &self.windows_root)
            && !self.is_allowed_windows_delete_subpath(norm)
        {
            return Some((
                ProtectedCategory::WindowsRoot,
                "Windows OS directory subtree is strictly protected except explicit narrow cache/log paths",
            ));
        }
        // V1.2 Spec 04 §3: `C:\Windows.old` requires Windows Storage Sense / cleanmgr official
        // removal (TrustedInstaller ACLs & OS rollback integrity).
        if is_exact_or_under(norm, &self.windows_old) {
            return Some((
                ProtectedCategory::WindowsRoot,
                "Windows.old previous OS backup is strictly protected; use Windows Storage Sense or Disk Cleanup",
            ));
        }
        if self
            .windows_apps
            .iter()
            .any(|root| is_exact_or_under(norm, root))
        {
            return Some((
                ProtectedCategory::WindowsApps,
                "Program Files\\WindowsApps is strictly protected",
            ));
        }
        if let Some(pkgs) = &self.local_packages {
            if is_exact_or_under(norm, pkgs) {
                return Some((
                    ProtectedCategory::LocalAppDataPackages,
                    "%LOCALAPPDATA%\\Packages is strictly protected",
                ));
            }
        }
        if self.is_cloud_sync_path(norm) {
            return Some((
                ProtectedCategory::OneDriveRoot,
                "cloud sync directory (OneDrive / Google Drive / Dropbox / iCloud) is strictly protected to prevent cloud deletion or sync corruption",
            ));
        }
        if self
            .wsl_dirs
            .iter()
            .any(|root| is_exact_or_under(norm, root))
        {
            return Some((
                ProtectedCategory::WslDirectory,
                "WSL / Docker WSL storage directory is strictly protected; use native WSL tools or virtdisk compaction",
            ));
        }
        if self.system_core_files.iter().any(|f| f == norm) {
            return Some((
                ProtectedCategory::SystemCoreFile,
                "Windows kernel/boot system file cannot be directly deleted; use official command templates",
            ));
        }
        if self.structural_roots.iter().any(|root| root == norm) || is_any_drive_users_root(norm) {
            return Some((
                ProtectedCategory::StructuralRoot,
                "top-level Windows structural container root cannot be deleted or quarantined",
            ));
        }
        if let Some(hit) = check_any_user_profile_protected_path(norm) {
            return Some(hit);
        }
        self.check_enclosing_protected_ancestor(norm)
    }

    fn classify_junction_block(&self, norm: &str) -> Option<(ProtectedCategory, &'static str)> {
        if let Some(mapped_local) = resolve_admin_share_unc_to_local(norm, &self.windows_root) {
            if let Some(hit) = self.classify_junction_block(&mapped_local) {
                return Some(hit);
            }
        }
        if norm.is_empty() || is_volume_root(norm) {
            return Some((
                ProtectedCategory::VolumeRoot,
                "cannot create an NTFS Junction on a volume root",
            ));
        }
        if let Some(hit) = check_any_drive_system_special(norm) {
            return Some(hit);
        }
        if is_exact_or_under(norm, &self.winsxs) {
            return Some((
                ProtectedCategory::WinSxS,
                "NTFS Junction is strictly forbidden inside WinSxS",
            ));
        }
        if self
            .windows_core_subtrees
            .iter()
            .any(|root| is_exact_or_under(norm, root))
        {
            return Some((
                ProtectedCategory::WindowsCoreSubtree,
                "NTFS Junction is strictly forbidden inside Windows core system directories",
            ));
        }
        // Unlike Delete (which allows specific cache subdirectories like C:\Windows\Temp),
        // Junction creation is strictly forbidden ANYWHERE inside the C:\Windows subtree.
        if is_exact_or_under(norm, &self.windows_root) {
            return Some((
                ProtectedCategory::WindowsRoot,
                "NTFS Junction is strictly forbidden anywhere inside the Windows directory subtree",
            ));
        }
        if is_exact_or_under(norm, &self.windows_old) {
            return Some((
                ProtectedCategory::WindowsRoot,
                "NTFS Junction is strictly forbidden inside Windows.old",
            ));
        }
        if self
            .windows_apps
            .iter()
            .any(|root| is_exact_or_under(norm, root))
        {
            return Some((
                ProtectedCategory::WindowsApps,
                "NTFS Junction is strictly forbidden inside Program Files\\WindowsApps",
            ));
        }
        if let Some(pkgs) = &self.local_packages {
            if is_exact_or_under(norm, pkgs) {
                return Some((
                    ProtectedCategory::LocalAppDataPackages,
                    "NTFS Junction is strictly forbidden inside %LOCALAPPDATA%\\Packages",
                ));
            }
        }
        if self.is_cloud_sync_path(norm) {
            return Some((
                ProtectedCategory::OneDriveRoot,
                "NTFS Junction is strictly forbidden inside cloud sync directories (OneDrive / Google Drive / Dropbox / iCloud)",
            ));
        }
        if self
            .wsl_dirs
            .iter()
            .any(|root| is_exact_or_under(norm, root))
        {
            return Some((
                ProtectedCategory::WslDirectory,
                "NTFS Junction is strictly forbidden inside WSL directories; use `wsl --manage --move` instead",
            ));
        }
        if self.system_core_files.iter().any(|f| f == norm) {
            return Some((
                ProtectedCategory::SystemCoreFile,
                "cannot target a Windows kernel/boot system file with Junction migration",
            ));
        }
        if self.structural_roots.iter().any(|root| root == norm) || is_any_drive_users_root(norm) {
            return Some((
                ProtectedCategory::StructuralRoot,
                "NTFS Junction is forbidden on top-level Windows structural container roots",
            ));
        }
        if let Some(hit) = check_any_user_profile_protected_path(norm) {
            return Some(hit);
        }
        self.check_enclosing_protected_ancestor(norm)
    }

    fn classify_compress_block(&self, norm: &str) -> Option<(ProtectedCategory, &'static str)> {
        if let Some((category, _)) = self.classify_junction_block(norm) {
            let reason = match category {
                ProtectedCategory::VolumeRoot => {
                    "in-place WOF compression is forbidden on a volume root"
                }
                ProtectedCategory::WindowsRoot => {
                    "in-place WOF compression is forbidden inside the Windows OS or Windows.old directory subtree (CompactOS is out of scope)"
                }
                ProtectedCategory::WindowsCoreSubtree => {
                    "in-place WOF compression is forbidden inside Windows core system directories"
                }
                ProtectedCategory::WinSxS => {
                    "in-place WOF compression is forbidden inside the WinSxS component store"
                }
                ProtectedCategory::WindowsApps => {
                    "in-place WOF compression is forbidden inside Program Files\\WindowsApps"
                }
                ProtectedCategory::LocalAppDataPackages => {
                    "in-place WOF compression is forbidden inside %LOCALAPPDATA%\\Packages"
                }
                ProtectedCategory::SystemVolumeInformation => {
                    "in-place WOF compression is forbidden inside System Volume Information"
                }
                ProtectedCategory::RecycleBin => {
                    "in-place WOF compression is forbidden inside $Recycle.Bin"
                }
                ProtectedCategory::OneDriveRoot => {
                    "in-place WOF compression is forbidden inside cloud sync directories (OneDrive / Google Drive / Dropbox / iCloud)"
                }
                ProtectedCategory::WslDirectory => {
                    "in-place WOF compression is forbidden inside WSL / Docker WSL directories"
                }
                ProtectedCategory::SystemCoreFile => {
                    "in-place WOF compression is forbidden on Windows kernel/boot system files"
                }
                ProtectedCategory::StructuralRoot => {
                    "in-place WOF compression is forbidden on top-level Windows structural container roots"
                }
                ProtectedCategory::AntiCheat => {
                    "in-place WOF compression is forbidden inside anti-cheat directories"
                }
            };
            return Some((category, reason));
        }
        if matching_anti_cheat_segment(norm).is_some() {
            return Some((
                ProtectedCategory::AntiCheat,
                "in-place WOF compression is forbidden inside kernel/tamper-sensitive anti-cheat directories (EasyAntiCheat, BattlEye, Riot Vanguard, nProtect, ACE, mhyprot)",
            ));
        }
        None
    }

    /// Blocks deleting or creating a Junction on an ancestor directory that encloses a protected
    /// subtree (e.g. `C:\Users\Alice\AppData\Local\Docker` enclosing `Docker\wsl`, or `E:\Cloud`
    /// enclosing `E:\Cloud\OneDrive - Acme`).
    fn check_enclosing_protected_ancestor(
        &self,
        norm: &str,
    ) -> Option<(ProtectedCategory, &'static str)> {
        if is_exact_or_under(&self.windows_root, norm) || is_exact_or_under(&self.windows_old, norm)
        {
            return Some((
                ProtectedCategory::WindowsRoot,
                "target directory encloses the Windows OS directory",
            ));
        }
        if self
            .windows_apps
            .iter()
            .any(|root| is_exact_or_under(root, norm))
        {
            return Some((
                ProtectedCategory::WindowsApps,
                "target directory encloses Program Files\\WindowsApps",
            ));
        }
        if let Some(pkgs) = &self.local_packages {
            if is_exact_or_under(pkgs, norm) {
                return Some((
                    ProtectedCategory::LocalAppDataPackages,
                    "target directory encloses %LOCALAPPDATA%\\Packages",
                ));
            }
        }
        if self
            .onedrive_roots
            .iter()
            .chain(self.cloud_sync_roots.iter())
            .any(|root| is_exact_or_under(root, norm))
        {
            return Some((
                ProtectedCategory::OneDriveRoot,
                "target directory encloses a protected cloud sync root",
            ));
        }
        if self
            .wsl_dirs
            .iter()
            .any(|root| is_exact_or_under(root, norm))
        {
            return Some((
                ProtectedCategory::WslDirectory,
                "target directory encloses a protected WSL / Docker WSL directory",
            ));
        }
        None
    }

    fn is_allowed_windows_delete_subpath(&self, norm: &str) -> bool {
        let Some(rest) = norm.strip_prefix(&self.windows_root) else {
            return false;
        };
        let Some(rel) = rest.strip_prefix('\\') else {
            return false;
        };
        if rel == "memory.dmp" {
            return true;
        }
        const ALLOWED_WINDOWS_CACHE_DIRS: &[&str] = &[
            "temp",
            "minidump",
            r"logs\cbs",
            r"logs\dism",
            r"softwaredistribution\download",
            r"serviceprofiles\networkservice\appdata\local\microsoft\windows\deliveryoptimization\cache",
        ];
        ALLOWED_WINDOWS_CACHE_DIRS
            .iter()
            .any(|allowed| is_exact_or_under(rel, allowed))
    }

    fn classify_dehydrate_block(&self, norm: &str) -> Option<(ProtectedCategory, &'static str)> {
        if let Some(mapped_local) = resolve_admin_share_unc_to_local(norm, &self.windows_root) {
            if let Some(hit) = self.classify_dehydrate_block(&mapped_local) {
                return Some(hit);
            }
            return Some((
                ProtectedCategory::OneDriveRoot,
                "OneDrive dehydration is forbidden on administrative UNC shares",
            ));
        }
        if norm.is_empty() || is_volume_root(norm) {
            return Some((
                ProtectedCategory::VolumeRoot,
                "OneDrive dehydration is forbidden on a volume root",
            ));
        }
        if let Some(hit) = check_any_drive_system_special(norm) {
            return Some(hit);
        }
        if is_exact_or_under(norm, &self.winsxs) {
            return Some((
                ProtectedCategory::WinSxS,
                "OneDrive dehydration is forbidden inside WinSxS",
            ));
        }
        if self
            .windows_core_subtrees
            .iter()
            .any(|root| is_exact_or_under(norm, root))
        {
            return Some((
                ProtectedCategory::WindowsCoreSubtree,
                "OneDrive dehydration is forbidden inside Windows core system directories",
            ));
        }
        if is_exact_or_under(norm, &self.windows_root) {
            return Some((
                ProtectedCategory::WindowsRoot,
                "OneDrive dehydration is forbidden inside the Windows directory subtree",
            ));
        }
        if is_exact_or_under(norm, &self.windows_old) {
            return Some((
                ProtectedCategory::WindowsRoot,
                "OneDrive dehydration is forbidden inside Windows.old",
            ));
        }
        if self
            .windows_apps
            .iter()
            .any(|root| is_exact_or_under(norm, root))
        {
            return Some((
                ProtectedCategory::WindowsApps,
                "OneDrive dehydration is forbidden inside Program Files\\WindowsApps",
            ));
        }
        if let Some(pkgs) = &self.local_packages {
            if is_exact_or_under(norm, pkgs) {
                return Some((
                    ProtectedCategory::LocalAppDataPackages,
                    "OneDrive dehydration is forbidden inside %LOCALAPPDATA%\\Packages",
                ));
            }
        }
        if self
            .wsl_dirs
            .iter()
            .any(|root| is_exact_or_under(norm, root))
        {
            return Some((
                ProtectedCategory::WslDirectory,
                "OneDrive dehydration is forbidden inside WSL directories",
            ));
        }
        if self.system_core_files.iter().any(|f| f == norm) {
            return Some((
                ProtectedCategory::SystemCoreFile,
                "OneDrive dehydration is forbidden on Windows kernel/boot system files",
            ));
        }
        if self.structural_roots.iter().any(|root| root == norm) || is_any_drive_users_root(norm) {
            return Some((
                ProtectedCategory::StructuralRoot,
                "OneDrive dehydration is forbidden on top-level Windows structural container roots",
            ));
        }
        if self.is_non_onedrive_cloud_sync_path(norm) {
            return Some((
                ProtectedCategory::OneDriveRoot,
                "OneDrive dehydration is forbidden on non-OneDrive cloud sync directories (Google Drive / Dropbox / iCloud)",
            ));
        }
        // Reject paths under another user's profile (`C:\Users\<other>\...`).
        let bytes = norm.as_bytes();
        let is_under_users_dir = bytes.len() >= 10
            && bytes[0].is_ascii_alphabetic()
            && bytes[1] == b':'
            && &bytes[2..9] == b"\\users\\";
        if is_under_users_dir {
            if let Some(profile) = &self.user_profile {
                if !is_exact_or_under(norm, profile) {
                    return Some((
                        ProtectedCategory::OneDriveRoot,
                        "OneDrive dehydration is restricted to the current interactive user's OneDrive sync roots",
                    ));
                }
            }
        }
        // Reverse allowlist: path MUST be strictly inside a verified OneDrive sync root.
        if !self.is_strictly_inside_onedrive_root(norm) {
            return Some((
                ProtectedCategory::OneDriveRoot,
                "OneDrive dehydration is strictly limited to files inside verified OneDrive sync roots",
            ));
        }
        None
    }

    fn is_non_onedrive_cloud_sync_path(&self, norm: &str) -> bool {
        if self
            .cloud_sync_roots
            .iter()
            .any(|root| is_exact_or_under(norm, root))
        {
            return true;
        }
        if let Some(profile) = &self.user_profile {
            if let Some(rest) = norm
                .strip_prefix(profile)
                .and_then(|r| r.strip_prefix('\\'))
            {
                let first_seg = rest.split('\\').next().unwrap_or("");
                if first_seg == "dropbox"
                    || first_seg == "iclouddrive"
                    || is_exact_or_under(rest, r"appdata\local\google\drivefs")
                {
                    return true;
                }
            }
        }
        // Also catch any-user Dropbox / iCloud / Google DriveFS under <Drive>:\Users\<User>\...
        let bytes = norm.as_bytes();
        if bytes.len() >= 10
            && bytes[0].is_ascii_alphabetic()
            && bytes[1] == b':'
            && &bytes[2..9] == b"\\users\\"
        {
            if let Some((_, after_user)) = norm[9..].split_once('\\') {
                let first_seg = after_user.split('\\').next().unwrap_or("");
                if first_seg == "dropbox"
                    || first_seg == "iclouddrive"
                    || is_exact_or_under(after_user, r"appdata\local\google\drivefs")
                {
                    return true;
                }
            }
        }
        false
    }

    fn is_cloud_sync_path(&self, norm: &str) -> bool {
        if self
            .onedrive_roots
            .iter()
            .chain(self.cloud_sync_roots.iter())
            .any(|root| is_exact_or_under(norm, root))
        {
            return true;
        }
        if let Some(profile) = &self.user_profile {
            if let Some(rest) = norm
                .strip_prefix(profile)
                .and_then(|r| r.strip_prefix('\\'))
            {
                let first_seg = rest.split('\\').next().unwrap_or("");
                if first_seg == "onedrive"
                    || first_seg.starts_with("onedrive - ")
                    || first_seg == "dropbox"
                    || first_seg == "iclouddrive"
                    || is_exact_or_under(rest, r"appdata\local\google\drivefs")
                {
                    return true;
                }
            }
        }
        false
    }
}

/// Hard-excluded anti-cheat directory names for in-place WOF compression (Spec 08 §6.2).
///
/// Matched strictly as whole path segments (case-insensitive) so ordinary directories like
/// `Workspace` or `Space` are never falsely blocked.
pub const WOF_ANTI_CHEAT_DIR_NAMES: &[&str] = &[
    "EasyAntiCheat",
    "BattlEye",
    "Riot Vanguard",
    "nProtect",
    "ACE",
    "mhyprot",
];

/// Returns the canonical [`WOF_ANTI_CHEAT_DIR_NAMES`] entry if `segment` matches (case-insensitive,
/// whole-segment comparison).
pub fn is_anti_cheat_dir_name(segment: &str) -> bool {
    let trimmed = segment.trim().trim_end_matches(['.', ' ']);
    WOF_ANTI_CHEAT_DIR_NAMES
        .iter()
        .any(|name| trimmed.eq_ignore_ascii_case(name))
}

/// Returns the matched anti-cheat directory name if any non-drive path segment of `norm`
/// (case-insensitive, `\` or `/` separated) is an anti-cheat directory.
pub fn matching_anti_cheat_segment(norm: &str) -> Option<&'static str> {
    let mut segments = norm.split(['\\', '/']).filter(|s| !s.is_empty());
    // Skip drive letter prefix (`C:`). For UNC paths (`\\server\share\...`), also skip server/share.
    if norm.starts_with(r"\\") || norm.starts_with("//") {
        let _ = segments.next();
        let _ = segments.next();
    } else if let Some(first) = segments.next() {
        let bytes = first.as_bytes();
        if !(bytes.len() == 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':') {
            if let Some(&hit) = WOF_ANTI_CHEAT_DIR_NAMES.iter().find(|name| {
                first
                    .trim_end_matches(['.', ' '])
                    .eq_ignore_ascii_case(name)
            }) {
                return Some(hit);
            }
        }
    }
    for seg in segments {
        let cleaned = seg.trim_end_matches(['.', ' ']);
        if let Some(&hit) = WOF_ANTI_CHEAT_DIR_NAMES
            .iter()
            .find(|name| cleaned.eq_ignore_ascii_case(name))
        {
            return Some(hit);
        }
    }
    None
}

/// Checks whether an existing path on disk is a Windows reparse point (Junction, symbolic link,
/// or cloud placeholder) without following the link.
pub fn is_reparse_point(path: &Path) -> Result<bool, ActionError> {
    let meta = std::fs::symlink_metadata(path).map_err(|err| {
        if err.kind() == std::io::ErrorKind::NotFound {
            ActionError::PathNotFound {
                path: path.to_path_buf(),
            }
        } else {
            ActionError::Io(err)
        }
    })?;
    Ok(is_metadata_reparse_point(&meta))
}

#[cfg(windows)]
pub(crate) fn is_metadata_reparse_point(meta: &std::fs::Metadata) -> bool {
    use std::os::windows::fs::MetadataExt;
    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
    (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0
}

#[cfg(not(windows))]
pub(crate) fn is_metadata_reparse_point(meta: &std::fs::Metadata) -> bool {
    meta.file_type().is_symlink()
}

/// NTFS reparse tag for Windows Overlay Filter (`IO_REPARSE_TAG_WOF`).
pub const IO_REPARSE_TAG_WOF: u32 = 0x8000_0017;
/// Base NTFS reparse tag for Windows Cloud Filter (`IO_REPARSE_TAG_CLOUD`).
pub const IO_REPARSE_TAG_CLOUD: u32 = 0x9000_001A;
/// Mask matching all `IO_REPARSE_TAG_CLOUD*` filter tags (`0x9000_x01A`).
pub const IO_REPARSE_TAG_CLOUD_MASK: u32 = 0xFFFF_0FFF;
/// Reparse tag bit 29 (`IsReparseTagNameSurrogate`): Junctions, mount points, symlinks, WSL links.
pub const REPARSE_TAG_NAME_SURROGATE_BIT: u32 = 0x2000_0000;

/// Expected `WOF_EXTERNAL_INFO.Version` (`WOF_CURRENT_VERSION`).
pub const WOF_CURRENT_VERSION: u32 = 1;
/// WOF provider ID for WIM-backed files (`WOF_PROVIDER_WIM`) — strictly blocked.
pub const WOF_PROVIDER_WIM: u32 = 1;
/// WOF provider ID for individual file-backed transparent compression (`WOF_PROVIDER_FILE`).
pub const WOF_PROVIDER_FILE: u32 = 2;

/// Classification of an NTFS reparse point used by the operation-level allow matrix (E4.4a).
///
/// Only [`ReparsePointKind::WofFileCompressed`] (a non-directory leaf file backed by
/// `WOF_PROVIDER_FILE` with `WOF_CURRENT_VERSION`) is allowed through eligible operations.
/// Directories, `WOF_PROVIDER_WIM`, name surrogates, cloud placeholders, unknown tags, and query
/// failures all fail closed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReparsePointKind {
    /// Not a reparse point (`FILE_ATTRIBUTE_REPARSE_POINT` is not set).
    None,
    /// Non-directory leaf file with `IO_REPARSE_TAG_WOF` and `WOF_PROVIDER_FILE (2)`.
    WofFileCompressed,
    /// Non-directory file with `IO_REPARSE_TAG_WOF` and `WOF_PROVIDER_WIM (1)` (never allowed).
    WofWimBacked,
    /// Junction, volume mount point, symbolic link, or WSL symlink (`tag & 0x2000_0000 != 0`).
    NameSurrogate,
    /// Windows Cloud Filter placeholder (`IO_REPARSE_TAG_CLOUD*`).
    CloudPlaceholder,
    /// AppExecLink, directory WOF, unknown tag/version/provider, or query failure (fail-closed).
    Other,
}

/// Operation category evaluated against the [`ReparsePointKind`] allow matrix (E4.4a).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReparseOperation {
    /// Registering a leaf file with Windows Restart Manager for lock inspection.
    RestartManagerRegister,
    /// Quarantine move, direct delete, restore staging inspection, or size accounting.
    Quarantine,
    /// Junction or environment-redirect copy, preflight measurement, and SHA-256 verification.
    MigrationCopyAndHash,
    /// Command-template leaf-file physical size measurement.
    CommandLeaf,
}

impl ReparsePointKind {
    /// Returns `true` when this leaf-file reparse classification is permitted for `op`.
    ///
    /// Callers handling arbitrary directory entries must also enforce `!is_dir` via
    /// [`is_reparse_kind_allowed`] or [`is_reparse_entry_allowed`].
    #[inline]
    pub const fn is_allowed_for(self, _op: ReparseOperation) -> bool {
        matches!(self, Self::None | Self::WofFileCompressed)
    }
}

/// Evaluates the operation-level allow matrix for `(kind, is_dir, op)`.
///
/// Any directory reparse point (`is_dir && kind != ReparsePointKind::None`) is strictly blocked,
/// even if a caller passes [`ReparsePointKind::WofFileCompressed`].
#[inline]
pub const fn is_reparse_kind_allowed(
    kind: ReparsePointKind,
    is_dir: bool,
    op: ReparseOperation,
) -> bool {
    if is_dir {
        matches!(kind, ReparsePointKind::None)
    } else {
        kind.is_allowed_for(op)
    }
}

/// Pure classifier mapping `(is_dir, tag, wof_version_provider)` to [`ReparsePointKind`].
///
/// - Directories tagged `IO_REPARSE_TAG_WOF` return [`ReparsePointKind::Other`] (fail-closed).
/// - `IO_REPARSE_TAG_WOF` on a non-directory leaf requires `version == WOF_CURRENT_VERSION (1)`
///   and explicitly differentiates `WOF_PROVIDER_FILE (2)` from `WOF_PROVIDER_WIM (1)`; any other
///   version, provider, or missing query result (`None`) returns [`ReparsePointKind::Other`].
#[inline]
pub const fn classify_reparse_tag(
    is_dir: bool,
    tag: u32,
    wof_version_provider: Option<(u32, u32)>,
) -> ReparsePointKind {
    if (tag & REPARSE_TAG_NAME_SURROGATE_BIT) != 0 {
        return ReparsePointKind::NameSurrogate;
    }
    if (tag & IO_REPARSE_TAG_CLOUD_MASK) == IO_REPARSE_TAG_CLOUD {
        return ReparsePointKind::CloudPlaceholder;
    }
    if tag == IO_REPARSE_TAG_WOF {
        if is_dir {
            return ReparsePointKind::Other;
        }
        return match wof_version_provider {
            Some((WOF_CURRENT_VERSION, WOF_PROVIDER_FILE)) => ReparsePointKind::WofFileCompressed,
            Some((WOF_CURRENT_VERSION, WOF_PROVIDER_WIM)) => ReparsePointKind::WofWimBacked,
            _ => ReparsePointKind::Other,
        };
    }
    ReparsePointKind::Other
}

/// Parses `(Version, Provider)` from a raw `REPARSE_DATA_BUFFER` returned by
/// `FSCTL_GET_REPARSE_POINT` for `IO_REPARSE_TAG_WOF`.
///
/// Returns `None` if the buffer is truncated, has a mismatched tag, or declares a
/// `ReparseDataLength` smaller than `8` bytes (`WOF_EXTERNAL_INFO`).
pub fn parse_wof_reparse_buffer(buf: &[u8]) -> Option<(u32, u32)> {
    // Microsoft `REPARSE_DATA_BUFFER` header: ReparseTag(4) + ReparseDataLength(2) + Reserved(2).
    if buf.len() < 16 {
        return None;
    }
    let tag = u32::from_le_bytes([buf[0], buf[1], buf[2], buf[3]]);
    if tag != IO_REPARSE_TAG_WOF {
        return None;
    }
    let data_len = u16::from_le_bytes([buf[4], buf[5]]) as usize;
    if data_len < 8 || buf.len() < 8 + data_len {
        return None;
    }
    parse_wof_external_info(&buf[8..8 + data_len])
}

/// Parses `(Version, Provider)` from a raw `WOF_EXTERNAL_INFO` buffer returned by
/// `FSCTL_GET_EXTERNAL_BACKING` or embedded inside a WOF reparse data payload.
pub fn parse_wof_external_info(buf: &[u8]) -> Option<(u32, u32)> {
    if buf.len() < 8 {
        return None;
    }
    let version = u32::from_le_bytes([buf[0], buf[1], buf[2], buf[3]]);
    let provider = u32::from_le_bytes([buf[4], buf[5], buf[6], buf[7]]);
    Some((version, provider))
}

/// Classifies an existing path on disk into [`ReparsePointKind`] without following reparse points.
///
/// Returns `Err(ActionError::PathNotFound)` if `path` does not exist. When `path` has
/// `FILE_ATTRIBUTE_REPARSE_POINT` set and querying its tag or WOF provider fails, returns
/// `Ok(ReparsePointKind::Other)` (fail-closed).
///
/// On live Windows volumes where `Wof.sys` masks `FILE_ATTRIBUTE_REPARSE_POINT` on externally
/// backed files, this path-level query also probes `FSCTL_GET_EXTERNAL_BACKING` for non-directory
/// files so callers can reliably observe [`ReparsePointKind::WofFileCompressed`] and
/// [`ReparsePointKind::WofWimBacked`]. For zero-syscall hot directory walks, use
/// [`classify_metadata_reparse_point`] or [`is_reparse_entry_allowed`].
pub fn classify_reparse_point(path: &Path) -> Result<ReparsePointKind, ActionError> {
    let meta = std::fs::symlink_metadata(path).map_err(|err| {
        if err.kind() == std::io::ErrorKind::NotFound {
            ActionError::PathNotFound {
                path: path.to_path_buf(),
            }
        } else {
            ActionError::Io(err)
        }
    })?;
    if !is_metadata_reparse_point(&meta) {
        #[cfg(windows)]
        if !is_metadata_directory(&meta) {
            return Ok(win_reparse::query_hidden_wof_backing(path));
        }
        return Ok(ReparsePointKind::None);
    }
    Ok(classify_metadata_reparse_point(path, &meta))
}

/// Classifies `path` using already-fetched `symlink_metadata`.
///
/// Only issues a kernel query when `FILE_ATTRIBUTE_REPARSE_POINT` is set. Any query failure
/// returns [`ReparsePointKind::Other`] (fail-closed).
pub fn classify_metadata_reparse_point(path: &Path, meta: &std::fs::Metadata) -> ReparsePointKind {
    if !is_metadata_reparse_point(meta) {
        return ReparsePointKind::None;
    }
    let is_dir = is_metadata_directory(meta);
    #[cfg(windows)]
    {
        win_reparse::classify_reparse_point_windows(path, is_dir)
    }
    #[cfg(not(windows))]
    {
        let _ = (path, is_dir);
        ReparsePointKind::NameSurrogate
    }
}

/// Returns `true` when `path` (with already-fetched `symlink_metadata`) is allowed for `op` under
/// the E4.4a operation-level reparse point allow matrix.
///
/// Fast-paths non-reparse entries (returning `true` with zero extra syscalls) and directory
/// reparse points (returning `false` with zero extra syscalls).
#[inline]
pub fn is_reparse_entry_allowed(
    path: &Path,
    meta: &std::fs::Metadata,
    op: ReparseOperation,
) -> bool {
    if !is_metadata_reparse_point(meta) {
        return true;
    }
    if is_metadata_directory(meta) {
        return false;
    }
    classify_metadata_reparse_point(path, meta).is_allowed_for(op)
}

#[cfg(windows)]
pub(crate) fn is_metadata_directory(meta: &std::fs::Metadata) -> bool {
    use std::os::windows::fs::MetadataExt;
    const FILE_ATTRIBUTE_DIRECTORY: u32 = 0x0010;
    (meta.file_attributes() & FILE_ATTRIBUTE_DIRECTORY) != 0
}

#[cfg(not(windows))]
pub(crate) fn is_metadata_directory(meta: &std::fs::Metadata) -> bool {
    meta.is_dir()
}

#[cfg(windows)]
mod win_reparse {
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;
    use std::path::Path;

    use windows::core::PCWSTR;
    use windows::Win32::Foundation::{CloseHandle, HANDLE};
    use windows::Win32::Storage::FileSystem::{
        CreateFileW, FileAttributeTagInfo, GetFileInformationByHandleEx, FILE_ATTRIBUTE_DIRECTORY,
        FILE_ATTRIBUTE_REPARSE_POINT, FILE_ATTRIBUTE_TAG_INFO, FILE_FLAGS_AND_ATTRIBUTES,
        FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT, FILE_READ_ATTRIBUTES,
        FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING,
    };
    use windows::Win32::System::Ioctl::{FSCTL_GET_EXTERNAL_BACKING, FSCTL_GET_REPARSE_POINT};
    use windows::Win32::System::IO::DeviceIoControl;

    use super::{
        classify_reparse_tag, parse_wof_external_info, parse_wof_reparse_buffer, ReparsePointKind,
        IO_REPARSE_TAG_WOF,
    };

    const MAXIMUM_REPARSE_DATA_BUFFER_SIZE: usize = 16 * 1024;

    struct OwnedHandle(HANDLE);

    impl Drop for OwnedHandle {
        fn drop(&mut self) {
            if !self.0.is_invalid() {
                // SAFETY: `self.0` is a valid handle returned by `CreateFileW`.
                let _ = unsafe { CloseHandle(self.0) };
            }
        }
    }

    fn open_no_follow(path: &Path, desired_access: u32) -> Option<OwnedHandle> {
        let wide: Vec<u16> = OsStr::new(path)
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();
        // SAFETY: `wide` is NUL-terminated UTF-16; returned handle is wrapped in `OwnedHandle`.
        let handle = unsafe {
            CreateFileW(
                PCWSTR(wide.as_ptr()),
                desired_access,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                None,
                OPEN_EXISTING,
                FILE_FLAGS_AND_ATTRIBUTES(
                    FILE_FLAG_BACKUP_SEMANTICS.0 | FILE_FLAG_OPEN_REPARSE_POINT.0,
                ),
                None,
            )
            .ok()?
        };
        if handle.is_invalid() {
            return None;
        }
        Some(OwnedHandle(handle))
    }

    fn query_attribute_tag(handle: HANDLE) -> Option<(u32, u32)> {
        let mut info = FILE_ATTRIBUTE_TAG_INFO::default();
        // SAFETY: `handle` is valid and `info` is writable stack storage of exact struct size.
        unsafe {
            GetFileInformationByHandleEx(
                handle,
                FileAttributeTagInfo,
                (&mut info as *mut FILE_ATTRIBUTE_TAG_INFO).cast(),
                std::mem::size_of::<FILE_ATTRIBUTE_TAG_INFO>() as u32,
            )
            .ok()?;
        }
        Some((info.FileAttributes, info.ReparseTag))
    }

    fn query_reparse_buffer(handle: HANDLE, buf: &mut [u8]) -> Option<usize> {
        let mut returned = 0u32;
        // SAFETY: `handle` was opened with `FILE_FLAG_OPEN_REPARSE_POINT`; `buf` is writable.
        unsafe {
            DeviceIoControl(
                handle,
                FSCTL_GET_REPARSE_POINT,
                None,
                0,
                Some(buf.as_mut_ptr().cast()),
                buf.len() as u32,
                Some(&mut returned),
                None,
            )
            .ok()?;
        }
        Some((returned as usize).min(buf.len()))
    }

    fn query_external_backing(handle: HANDLE) -> Option<(u32, u32)> {
        let mut buf = [0u8; 256];
        let mut returned = 0u32;
        // SAFETY: `handle` is valid and `buf` is writable stack storage.
        unsafe {
            DeviceIoControl(
                handle,
                FSCTL_GET_EXTERNAL_BACKING,
                None,
                0,
                Some(buf.as_mut_ptr().cast()),
                buf.len() as u32,
                Some(&mut returned),
                None,
            )
            .ok()?;
        }
        let len = (returned as usize).min(buf.len());
        parse_wof_external_info(&buf[..len])
    }

    pub(super) fn query_hidden_wof_backing(path: &Path) -> ReparsePointKind {
        let Some(handle) = open_no_follow(path, FILE_READ_ATTRIBUTES.0) else {
            return ReparsePointKind::None;
        };
        if let Some((attrs, tag)) = query_attribute_tag(handle.0) {
            if (attrs & FILE_ATTRIBUTE_DIRECTORY.0) != 0 {
                return ReparsePointKind::None;
            }
            if (attrs & FILE_ATTRIBUTE_REPARSE_POINT.0) != 0 {
                // Attribute became visible concurrently (TOCTOU): classify via full path.
                let wof_info = if tag == IO_REPARSE_TAG_WOF {
                    let mut small_buf = [0u8; 256];
                    query_reparse_buffer(handle.0, &mut small_buf)
                        .and_then(|n| parse_wof_reparse_buffer(&small_buf[..n]))
                        .or_else(|| query_external_backing(handle.0))
                } else {
                    None
                };
                return classify_reparse_tag(false, tag, wof_info);
            }
        }
        match query_external_backing(handle.0) {
            Some(wof_info) => classify_reparse_tag(false, IO_REPARSE_TAG_WOF, Some(wof_info)),
            None => ReparsePointKind::None,
        }
    }

    pub(super) fn classify_reparse_point_windows(path: &Path, is_dir: bool) -> ReparsePointKind {
        let (handle, has_read_attrs) = match open_no_follow(path, FILE_READ_ATTRIBUTES.0) {
            Some(h) => (h, true),
            None => match open_no_follow(path, 0) {
                Some(h) => (h, false),
                None => return ReparsePointKind::Other,
            },
        };

        if has_read_attrs {
            if let Some((attrs, tag)) = query_attribute_tag(handle.0) {
                let effective_is_dir = is_dir || (attrs & FILE_ATTRIBUTE_DIRECTORY.0) != 0;
                if (attrs & FILE_ATTRIBUTE_REPARSE_POINT.0) == 0 {
                    // Caller observed `FILE_ATTRIBUTE_REPARSE_POINT` via `symlink_metadata`, yet
                    // the opened handle does not expose it (either `Wof.sys` masked it or a
                    // concurrent replacement happened). Probe external backing for leaf files;
                    // otherwise fail closed as `Other`.
                    if !effective_is_dir {
                        if let Some(wof_info) = query_external_backing(handle.0) {
                            return classify_reparse_tag(false, IO_REPARSE_TAG_WOF, Some(wof_info));
                        }
                    }
                    return ReparsePointKind::Other;
                }
                if effective_is_dir || tag != IO_REPARSE_TAG_WOF {
                    return classify_reparse_tag(effective_is_dir, tag, None);
                }
                // `tag == IO_REPARSE_TAG_WOF && !effective_is_dir`: confirm provider via
                // `FSCTL_GET_REPARSE_POINT` first, then `FSCTL_GET_EXTERNAL_BACKING`.
                let mut small_buf = [0u8; 256];
                let wof_info = query_reparse_buffer(handle.0, &mut small_buf)
                    .and_then(|n| parse_wof_reparse_buffer(&small_buf[..n]))
                    .or_else(|| query_external_backing(handle.0));
                return classify_reparse_tag(false, tag, wof_info);
            }
        }

        // Fallback when `FILE_READ_ATTRIBUTES` / `FileAttributeTagInfo` is unavailable.
        let mut buf = vec![0u8; MAXIMUM_REPARSE_DATA_BUFFER_SIZE];
        let Some(len) = query_reparse_buffer(handle.0, &mut buf) else {
            return ReparsePointKind::Other;
        };
        if len < 4 {
            return ReparsePointKind::Other;
        }
        let tag = u32::from_le_bytes([buf[0], buf[1], buf[2], buf[3]]);
        let wof_info = if !is_dir && tag == IO_REPARSE_TAG_WOF {
            parse_wof_reparse_buffer(&buf[..len]).or_else(|| query_external_backing(handle.0))
        } else {
            None
        };
        classify_reparse_tag(is_dir, tag, wof_info)
    }
}

/// Security-grade path canonicalizer for runtime action guardrails (fail-closed).
///
/// Enforces:
/// - Non-empty, no NUL/control characters, no glob wildcards (`*` / `?`).
/// - Normalizes `/` to `\` and strips Win32/NT device prefixes (`\\?\`, `\\.\`, `\??\`, and UNC forms).
/// - Requires an absolute drive path (`X:` or `X:\...`) or valid UNC path (`\\server\share...`).
/// - Rejects relative paths (`Windows\System32`, `C:Windows`, `\Windows`) and Alternate Data Streams
///   (`:` outside the drive letter prefix).
/// - Strips Win32 trailing `.` and ` ` from ordinary path components (preventing `C:\Windows.\System32`
///   and `C:\Windows \System32` bypasses).
/// - Lexically folds `.` and `..`; fails closed if `..` escapes above the volume or share root.
pub fn canonicalize_action_path(raw: &str) -> Result<String, ActionError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(ActionError::InvalidPath {
            path: raw.to_string(),
            reason: "path must not be empty".to_string(),
        });
    }
    if trimmed.chars().any(|c| c == '\0' || (c as u32) < 0x20) {
        return Err(ActionError::InvalidPath {
            path: raw.to_string(),
            reason: "path contains NUL or ASCII control characters".to_string(),
        });
    }

    let replaced = trimmed.replace('/', "\\");
    let stripped = strip_win32_device_prefix(&replaced);

    if stripped.contains('*') || stripped.contains('?') {
        return Err(ActionError::InvalidPath {
            path: raw.to_string(),
            reason:
                "runtime action paths must be concrete and cannot contain wildcards ('*' or '?')"
                    .to_string(),
        });
    }

    let lower = stripped.to_lowercase();
    let bytes = lower.as_bytes();

    if bytes.len() >= 2
        && bytes[0].is_ascii_alphabetic()
        && bytes[1] == b':'
        && (bytes.len() == 2 || bytes[2] == b'\\')
    {
        let drive = &lower[..2];
        let rest = if bytes.len() > 2 { &lower[3..] } else { "" };
        if rest.contains(':') {
            return Err(ActionError::InvalidPath {
                path: raw.to_string(),
                reason:
                    "path contains unexpected ':' (Alternate Data Stream or malformed drive syntax)"
                        .to_string(),
            });
        }
        let stack = fold_segments(raw, rest.split('\\'))?;
        if stack.is_empty() {
            return Ok(drive.to_string());
        }
        let mut out = String::with_capacity(drive.len() + 1 + rest.len());
        out.push_str(drive);
        for seg in stack {
            out.push('\\');
            out.push_str(&seg);
        }
        return Ok(out);
    }

    if let Some(unc_tail) = lower.strip_prefix(r"\\") {
        if unc_tail.contains(':') {
            return Err(ActionError::InvalidPath {
                path: raw.to_string(),
                reason: "UNC path contains unexpected ':'".to_string(),
            });
        }
        let mut parts = unc_tail.split('\\').filter(|s| !s.is_empty());
        let server = parts.next().ok_or_else(|| ActionError::InvalidPath {
            path: raw.to_string(),
            reason: "UNC path is missing server component".to_string(),
        })?;
        let share = parts.next().ok_or_else(|| ActionError::InvalidPath {
            path: raw.to_string(),
            reason: "UNC path is missing share component".to_string(),
        })?;
        let clean_server = normalize_segment(raw, server)?;
        let clean_share = normalize_segment(raw, share)?;
        let stack = fold_segments(raw, parts)?;
        let mut out = format!(r"\\{clean_server}\{clean_share}");
        for seg in stack {
            out.push('\\');
            out.push_str(&seg);
        }
        return Ok(out);
    }

    Err(ActionError::InvalidPath {
        path: raw.to_string(),
        reason: "path must be an absolute Windows drive path (e.g. C:\\...) or UNC path"
            .to_string(),
    })
}

/// Verifies that `path` resides on an existing local fixed (`DRIVE_FIXED`) NTFS volume.
///
/// Fails closed on non-NTFS (FAT32/exFAT/ReFS), removable, network, CD-ROM, RAM disk, or
/// non-existent drives so privileged NTFS Junction targets are always valid local NTFS volumes.
pub fn verify_local_fixed_ntfs_volume(path: &Path) -> Result<(), ActionError> {
    let raw = path_to_utf8(path)?;
    let canon = canonicalize_action_path(&raw)?;
    let Some(drive) = extract_drive_lower(&canon) else {
        return Err(ActionError::UnsupportedFilesystem {
            path: path.to_path_buf(),
            filesystem: "unknown".to_string(),
            reason:
                "privileged_junction_target_not_fixed_ntfs: target must be on a local drive letter"
                    .to_string(),
        });
    };

    #[cfg(windows)]
    {
        use windows::core::PCWSTR;
        use windows::Win32::Storage::FileSystem::{GetDriveTypeW, GetVolumeInformationW};

        const DRIVE_FIXED: u32 = 3;
        let root_str = format!(r"{}\", drive.to_ascii_uppercase());
        let root_w: Vec<u16> = root_str.encode_utf16().chain(std::iter::once(0)).collect();

        // SAFETY: `root_w` is a NUL-terminated UTF-16 drive root (`X:\`).
        let drive_type = unsafe { GetDriveTypeW(PCWSTR(root_w.as_ptr())) };
        if drive_type != DRIVE_FIXED {
            return Err(ActionError::UnsupportedFilesystem {
                path: path.to_path_buf(),
                filesystem: format!("drive_type_{drive_type}"),
                reason: format!(
                    "privileged_junction_target_not_fixed_ntfs: volume '{}' is not a local fixed disk (drive_type={drive_type})",
                    drive.to_ascii_uppercase()
                ),
            });
        }

        let mut fs_buf = [0u16; 64];
        // SAFETY: `root_w` is NUL-terminated and `fs_buf` is a writable UTF-16 output buffer.
        let ok = unsafe {
            GetVolumeInformationW(
                PCWSTR(root_w.as_ptr()),
                None,
                None,
                None,
                None,
                Some(&mut fs_buf),
            )
        };
        if let Err(err) = ok {
            return Err(ActionError::UnsupportedFilesystem {
                path: path.to_path_buf(),
                filesystem: "unknown".to_string(),
                reason: format!(
                    "privileged_junction_target_not_fixed_ntfs: GetVolumeInformationW failed on '{}': {err}",
                    drive.to_ascii_uppercase()
                ),
            });
        }

        let nul_pos = fs_buf.iter().position(|&c| c == 0).unwrap_or(fs_buf.len());
        let fs_name = String::from_utf16_lossy(&fs_buf[..nul_pos]);
        if !fs_name.eq_ignore_ascii_case("NTFS") {
            return Err(ActionError::UnsupportedFilesystem {
                path: path.to_path_buf(),
                filesystem: fs_name.clone(),
                reason: format!(
                    "privileged_junction_target_not_fixed_ntfs: volume '{}' uses '{}' instead of NTFS",
                    drive.to_ascii_uppercase(),
                    fs_name
                ),
            });
        }
        Ok(())
    }

    #[cfg(not(windows))]
    {
        let _ = drive;
        Ok(())
    }
}

fn is_valid_windows_sid(sid: &str) -> bool {
    let trimmed = sid.trim();
    if trimmed.len() < 5 || trimmed.len() > 184 {
        return false;
    }
    let Some(rest) = trimmed.strip_prefix("S-1-") else {
        return false;
    };
    !rest.is_empty()
        && rest
            .split('-')
            .all(|seg| !seg.is_empty() && seg.bytes().all(|b| b.is_ascii_digit()))
}

/// Resolves the OS-trusted user profile directory for `user_sid` directly from
/// `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList\<user_sid>\ProfileImagePath`.
///
/// Only `SYSTEM` and `Administrators` can write to `HKLM\...\ProfileList`, so normal-privilege IPC
/// clients cannot forge this path (P1-2). Returns `None` (fail-closed) when `user_sid` is invalid,
/// the registry entry is absent, or the resolved value is not a valid local directory path.
pub fn resolve_trusted_user_profile_for_sid(user_sid: &str) -> Option<String> {
    let sid = user_sid.trim();
    if !is_valid_windows_sid(sid) {
        return None;
    }

    #[cfg(windows)]
    {
        use windows::core::PCWSTR;
        use windows::Win32::Foundation::ERROR_SUCCESS;
        use windows::Win32::System::Registry::{RegGetValueW, HKEY_LOCAL_MACHINE, RRF_RT_REG_SZ};

        let subkey = format!(r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList\{sid}");
        let subkey_w: Vec<u16> = subkey.encode_utf16().chain(std::iter::once(0)).collect();
        let value_w: Vec<u16> = "ProfileImagePath"
            .encode_utf16()
            .chain(std::iter::once(0))
            .collect();

        // Note: Passing `RRF_RT_REG_SZ` without `RRF_NOEXPAND` matches both `REG_SZ` and
        // `REG_EXPAND_SZ` and automatically expands environment variables (e.g. `%SystemDrive%`).
        let mut byte_len: u32 = 0;
        // SAFETY: Read-only size query on HKLM ProfileList registry value.
        let size_status = unsafe {
            RegGetValueW(
                HKEY_LOCAL_MACHINE,
                PCWSTR(subkey_w.as_ptr()),
                PCWSTR(value_w.as_ptr()),
                RRF_RT_REG_SZ,
                None,
                None,
                Some(&mut byte_len),
            )
        };
        if size_status != ERROR_SUCCESS || !(2..=65_536).contains(&byte_len) {
            return None;
        }

        let u16_len = (byte_len as usize).div_ceil(2);
        let mut buf: Vec<u16> = vec![0; u16_len];
        let mut actual_bytes = (buf.len() * 2) as u32;
        // SAFETY: `buf` provides `actual_bytes` writable bytes for the UTF-16 registry string.
        let read_status = unsafe {
            RegGetValueW(
                HKEY_LOCAL_MACHINE,
                PCWSTR(subkey_w.as_ptr()),
                PCWSTR(value_w.as_ptr()),
                RRF_RT_REG_SZ,
                None,
                Some(buf.as_mut_ptr().cast()),
                Some(&mut actual_bytes),
            )
        };
        if read_status != ERROR_SUCCESS {
            return None;
        }

        let nul_pos = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
        let raw = String::from_utf16(&buf[..nul_pos]).ok()?;
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return None;
        }
        let norm = canonicalize_action_path(trimmed).ok()?;
        if norm.starts_with(r"\\") || is_volume_root(&norm) {
            return None;
        }
        Some(norm)
    }

    #[cfg(not(windows))]
    {
        None
    }
}

fn fold_segments<'a>(
    raw: &str,
    segments: impl Iterator<Item = &'a str>,
) -> Result<Vec<String>, ActionError> {
    let mut stack: Vec<String> = Vec::new();
    for seg in segments {
        match seg {
            "" | "." => {}
            ".." => {
                if stack.pop().is_none() {
                    return Err(ActionError::InvalidPath {
                        path: raw.to_string(),
                        reason: "path traversal ('..') escapes above volume or share root"
                            .to_string(),
                    });
                }
            }
            other => {
                stack.push(normalize_segment(raw, other)?);
            }
        }
    }
    Ok(stack)
}

fn normalize_segment(raw: &str, seg: &str) -> Result<String, ActionError> {
    if seg == "." || seg == ".." {
        return Err(ActionError::InvalidPath {
            path: raw.to_string(),
            reason: format!("invalid path component '{seg}'"),
        });
    }
    // Win32 silently strips trailing dots and spaces from path components; strip them here so
    // inputs like `C:\Windows.\System32` or `C:\Windows \System32` cannot evade the blacklist.
    let cleaned = seg.trim_end_matches(['.', ' ']);
    if cleaned.is_empty() {
        return Err(ActionError::InvalidPath {
            path: raw.to_string(),
            reason: format!("path contains degenerate dot/space-only component '{seg}'"),
        });
    }
    Ok(cleaned.to_string())
}

fn strip_win32_device_prefix(path: &str) -> String {
    for prefix in [r"\\?\", r"\\.\", r"\??\"] {
        if let Some(rest) = path.strip_prefix(prefix) {
            if let Some(unc) = rest
                .strip_prefix("UNC\\")
                .or_else(|| rest.strip_prefix("unc\\"))
                .or_else(|| rest.strip_prefix("Unc\\"))
            {
                return format!(r"\\{unc}");
            }
            return rest.to_string();
        }
    }
    path.to_string()
}

fn build_windows_core_subtrees(windows_root: &str) -> Vec<String> {
    vec![
        format!(r"{windows_root}\system32"),
        format!(r"{windows_root}\syswow64"),
        format!(r"{windows_root}\boot"),
        format!(r"{windows_root}\servicing"),
        format!(r"{windows_root}\systemapps"),
    ]
}

/// REV-R1-035: Pattern-level multi-account guard under `<Drive>:\Users\<AnyUser>` so other local
/// Windows accounts (`Default`, `Default User`, `All Users`, `<OtherUser>`) and their protected
/// subtrees (`AppData\Local\Packages`, `OneDrive*`, `lxss`/`wsl`/`Docker\wsl`, and enclosing
/// `Docker` / container roots) cannot bypass delete or Junction blacklists.
fn check_any_user_profile_protected_path(norm: &str) -> Option<(ProtectedCategory, &'static str)> {
    let bytes = norm.as_bytes();
    if bytes.len() < 10
        || !bytes[0].is_ascii_alphabetic()
        || bytes[1] != b':'
        || &bytes[2..9] != b"\\users\\"
    {
        return None;
    }
    let after_users = &norm[9..];
    let (user_seg, sub_rest) = match after_users.split_once('\\') {
        Some((u, rest)) => (u, Some(rest)),
        None => (after_users, None),
    };
    if user_seg.is_empty() {
        return None;
    }

    // Protect any `<Drive>:\Users\<AnyUser>` profile root itself.
    let Some(sub) = sub_rest else {
        return Some((
            ProtectedCategory::StructuralRoot,
            "Windows user profile root directory cannot be deleted or migrated",
        ));
    };

    // Protect built-in OS profile templates/links (`Default`, `Default User`, `All Users`).
    if matches!(user_seg, "default" | "default user" | "all users") {
        return Some((
            ProtectedCategory::StructuralRoot,
            "Windows built-in Default / All Users profile is strictly protected",
        ));
    }

    // Protect structural container roots inside any user profile.
    if matches!(
        sub,
        "appdata"
            | r"appdata\local"
            | r"appdata\locallow"
            | r"appdata\roaming"
            | "desktop"
            | "documents"
            | "downloads"
            | "pictures"
            | "videos"
            | "music"
    ) {
        return Some((
            ProtectedCategory::StructuralRoot,
            "Windows user structural container directory cannot be deleted or migrated",
        ));
    }

    // Protect UWP/MSIX Packages for any account.
    if is_exact_or_under(sub, r"appdata\local\packages") {
        return Some((
            ProtectedCategory::LocalAppDataPackages,
            "user AppData\\Local\\Packages is strictly protected",
        ));
    }

    // Protect bidirectional cloud sync roots (OneDrive / Dropbox / iCloudDrive / Google DriveFS)
    // and the enclosing `AppData\Local\Google` folder for any account.
    let first_sub = sub.split('\\').next().unwrap_or("");
    if first_sub == "onedrive"
        || first_sub.starts_with("onedrive - ")
        || first_sub == "dropbox"
        || first_sub == "iclouddrive"
        || is_exact_or_under(sub, r"appdata\local\google\drivefs")
        || sub == r"appdata\local\google"
    {
        return Some((
            ProtectedCategory::OneDriveRoot,
            "cloud sync directory (OneDrive / Google Drive / Dropbox / iCloud) is strictly protected",
        ));
    }

    // Protect WSL / Docker WSL directories and their immediate enclosing `Docker` folder for any account.
    if is_exact_or_under(sub, r"appdata\local\lxss")
        || is_exact_or_under(sub, r"appdata\local\wsl")
        || is_exact_or_under(sub, r"appdata\local\docker\wsl")
        || sub == r"appdata\local\docker"
    {
        return Some((
            ProtectedCategory::WslDirectory,
            "WSL / Docker WSL storage directory (or its enclosing Docker folder) is strictly protected",
        ));
    }

    None
}

fn build_system_core_files(drive: &str) -> Vec<String> {
    vec![
        format!(r"{drive}\hiberfil.sys"),
        format!(r"{drive}\pagefile.sys"),
        format!(r"{drive}\swapfile.sys"),
        format!(r"{drive}\bootmgr"),
        format!(r"{drive}\bootnxt"),
    ]
}

fn resolve_admin_share_unc_to_local(norm: &str, windows_root: &str) -> Option<String> {
    let tail = norm.strip_prefix(r"\\")?;
    let mut parts = tail.split('\\');
    let server = parts.next()?;
    if server.is_empty() {
        return None;
    }
    let share = parts.next()?;
    let rest: Vec<&str> = parts.filter(|s| !s.is_empty()).collect();

    if share == "admin$" {
        if rest.is_empty() {
            return Some(windows_root.to_string());
        }
        return Some(format!(r"{windows_root}\{}", rest.join(r"\")));
    }

    let share_bytes = share.as_bytes();
    if share_bytes.len() == 2 && share_bytes[0].is_ascii_alphabetic() && share_bytes[1] == b'$' {
        let drive = format!("{}:", (share_bytes[0] as char).to_ascii_lowercase());
        if rest.is_empty() {
            return Some(drive);
        }
        return Some(format!(r"{drive}\{}", rest.join(r"\")));
    }

    None
}

fn check_any_drive_system_special(norm: &str) -> Option<(ProtectedCategory, &'static str)> {
    let bytes = norm.as_bytes();
    if bytes.len() < 3 || !bytes[0].is_ascii_alphabetic() || bytes[1] != b':' || bytes[2] != b'\\' {
        return None;
    }
    let rest = &norm[3..];
    if is_exact_or_under(rest, "system volume information") {
        return Some((
            ProtectedCategory::SystemVolumeInformation,
            "System Volume Information is strictly protected; use vssadmin command template instead",
        ));
    }
    if is_exact_or_under(rest, "$recycle.bin") {
        return Some((
            ProtectedCategory::RecycleBin,
            "$Recycle.Bin container is strictly protected; use empty_recycle_bin command template instead",
        ));
    }
    None
}

fn is_volume_root(norm: &str) -> bool {
    let bytes = norm.as_bytes();
    bytes.len() == 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':'
}

fn is_any_drive_users_root(norm: &str) -> bool {
    let bytes = norm.as_bytes();
    bytes.len() == 8 && bytes[0].is_ascii_alphabetic() && &bytes[1..] == b":\\users"
}

#[inline]
pub(crate) fn is_exact_or_under(path: &str, root: &str) -> bool {
    if path == root {
        return true;
    }
    path.strip_prefix(root)
        .is_some_and(|rest| rest.starts_with('\\'))
}

#[inline]
pub(crate) fn is_strictly_under(path: &str, root: &str) -> bool {
    path.strip_prefix(root)
        .is_some_and(|rest| rest.starts_with('\\') && rest.len() > 1)
}

fn extract_drive_lower(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    let stripped = strip_win32_device_prefix(&trimmed.replace('/', "\\"));
    let bytes = stripped.as_bytes();
    if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        Some(format!("{}:", (bytes[0] as char).to_ascii_lowercase()))
    } else {
        None
    }
}

fn read_process_drive(var: &str) -> Option<String> {
    std::env::var(var)
        .ok()
        .and_then(|v| extract_drive_lower(&v))
}

fn read_process_canonical(var: &str) -> Option<String> {
    std::env::var(var)
        .ok()
        .and_then(|v| canonicalize_action_path(&v).ok())
}

fn push_unique(vec: &mut Vec<String>, item: String) {
    if !vec.iter().any(|existing| existing == &item) {
        vec.push(item);
    }
}

fn path_to_utf8(path: &Path) -> Result<String, ActionError> {
    path.to_str()
        .map(ToString::to_string)
        .ok_or_else(|| ActionError::InvalidPath {
            path: path.display().to_string(),
            reason: "path is not valid UTF-8".to_string(),
        })
}

/// Resolves the canonical on-disk path if `path` or any ancestor exists, re-attaching non-existent
/// trailing components so pre-creation targets (e.g. `D:\Moved\uv_cache` where `D:\Moved` exists)
/// still detect symlink redirection on existing parent directories.
pub(crate) fn resolve_real_path_if_exists(path: &Path) -> Result<Option<PathBuf>, ActionError> {
    let mut cursor = path;
    let mut tail: Vec<std::ffi::OsString> = Vec::new();

    loop {
        match std::fs::symlink_metadata(cursor) {
            Ok(_) => {
                let mut resolved = std::fs::canonicalize(cursor)?;
                for component in tail.into_iter().rev() {
                    resolved.push(component);
                }
                return Ok(Some(resolved));
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                let Some(name) = cursor.file_name() else {
                    return Ok(None);
                };
                tail.push(name.to_os_string());
                let Some(parent) = cursor.parent() else {
                    return Ok(None);
                };
                if parent.as_os_str().is_empty() {
                    return Ok(None);
                }
                cursor = parent;
            }
            Err(err) => return Err(ActionError::Io(err)),
        }
    }
}

/// Verifies that neither `path` (when `check_self == true`) nor any existing ancestor directory
/// up to the volume root is a symlink/junction/reparse point.
///
/// Used by privileged Junction authorization and handle-level ACL helpers to block pre-planted
/// reparse points on `<target>.diskpulse_staging`, `<source>.diskpulse_bak`, or user-writable
/// parent chains (P0-1).
pub(crate) fn ensure_path_and_ancestors_no_reparse(
    path: &Path,
    check_self: bool,
) -> Result<(), ActionError> {
    let mut cursor = if check_self {
        Some(path)
    } else {
        path.parent()
    };

    while let Some(cur) = cursor {
        if cur.as_os_str().is_empty() {
            break;
        }
        // Stop before inspecting the volume root (e.g. `C:\` has no meaningful parent reparse).
        if cur.parent().is_none() {
            break;
        }
        match std::fs::symlink_metadata(cur) {
            Ok(meta) => {
                if is_metadata_reparse_point(&meta) {
                    return Err(ActionError::InvalidJunctionPair {
                        source: path.display().to_string(),
                        target: cur.display().to_string(),
                        reason: format!(
                            "privileged_junction_reparse_blocked: '{}' is a reparse point or symlink",
                            cur.display()
                        ),
                    });
                }
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
            Err(err) => return Err(ActionError::Io(err)),
        }
        cursor = cur.parent();
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canonicalize_action_path_hardens_prefixes_traversal_and_trailing_dots() {
        assert_eq!(
            canonicalize_action_path(r"\\?\C:\Windows\System32\").unwrap(),
            r"c:\windows\system32"
        );
        assert_eq!(
            canonicalize_action_path(r"\??\C:/Windows./System32 /").unwrap(),
            r"c:\windows\system32"
        );
        assert_eq!(
            canonicalize_action_path(
                r"C:\Users\Alice\AppData\Local\Temp\..\..\..\..\..\Windows\System32"
            )
            .unwrap(),
            r"c:\windows\system32"
        );
        assert_eq!(
            canonicalize_action_path(r"C:\Users\Alice\.cache\uv").unwrap(),
            r"c:\users\alice\.cache\uv"
        );

        assert!(canonicalize_action_path("").is_err());
        assert!(canonicalize_action_path(r"Windows\System32").is_err());
        assert!(canonicalize_action_path(r"C:Windows\System32").is_err());
        assert!(canonicalize_action_path(r"\Windows").is_err());
        assert!(canonicalize_action_path(r"C:\Temp\..\..\Windows").is_err());
        assert!(canonicalize_action_path(r"C:\Temp\*").is_err());
        assert!(canonicalize_action_path(r"C:\Temp\foo:ads").is_err());
        assert!(canonicalize_action_path("C:\\Temp\\bad\0path").is_err());
        assert!(canonicalize_action_path(r"C:\Temp\...").is_err());
    }

    #[test]
    fn delete_and_junction_blacklists_differentiate_windows_cache_subdirs() {
        let guard = PathGuard::from_user_profile(r"C:\Users\Alice");

        // C:\Windows\Temp is allowed for Delete/Quarantine (matching rules/windows.yaml),
        // but STRICTLY FORBIDDEN for NTFS Junction!
        assert!(guard
            .ensure_delete_allowed(r"C:\Windows\Temp\old.tmp")
            .is_ok());
        assert!(matches!(
            guard.ensure_junction_allowed(r"C:\Windows\Temp"),
            Err(ActionError::BlacklistBlocked {
                action: ActionKind::Junction,
                category: ProtectedCategory::WindowsRoot,
                ..
            })
        ));
        assert!(matches!(
            guard.ensure_junction_allowed(r"C:\Windows\SoftwareDistribution\Download"),
            Err(ActionError::BlacklistBlocked {
                action: ActionKind::Junction,
                category: ProtectedCategory::WindowsRoot,
                ..
            })
        ));
    }

    #[test]
    fn user_context_protects_target_user_not_elevated_admin() {
        let mut overrides = std::collections::BTreeMap::new();
        overrides.insert(
            "ONEDRIVECOMMERCIAL".to_string(),
            r"D:\Sync\OneDrive - Contoso".to_string(),
        );
        let ctx = UserContext {
            user_sid: "S-1-5-21-100-200-300-1001".to_string(),
            user_profile: r"C:\Users\StandardAlice".to_string(),
            local_app_data: r"C:\Users\StandardAlice\AppData\Local".to_string(),
            username: Some("StandardAlice".to_string()),
            user_env_overrides: overrides,
        };
        let guard = PathGuard::from_user_context(&ctx);

        assert!(guard
            .ensure_delete_allowed(r"C:\Users\StandardAlice\AppData\Local\Packages\SomeApp")
            .is_err());
        assert!(guard
            .ensure_delete_allowed(r"D:\Sync\OneDrive - Contoso\Docs")
            .is_err());
        assert!(guard
            .ensure_delete_allowed(
                r"C:\Users\StandardAlice\AppData\Local\Docker\wsl\disk\docker_data.vhdx"
            )
            .is_err());
        assert!(guard
            .ensure_delete_allowed(r"C:\Users\StandardAlice\AppData\Local\uv\cache")
            .is_ok());

        // Non-C OS drive: `with_windows_root("D:\\Windows")` also updates `D:\Windows.old`.
        let non_c_guard =
            PathGuard::from_user_profile(r"D:\Users\Alice").with_windows_root(r"D:\Windows");
        assert!(matches!(
            non_c_guard.ensure_delete_allowed(r"D:\Windows.old\Windows\System32"),
            Err(ActionError::BlacklistBlocked {
                action: ActionKind::Delete,
                category: ProtectedCategory::WindowsRoot,
                ..
            })
        ));
        assert!(matches!(
            non_c_guard.ensure_junction_allowed(r"D:\Windows.old"),
            Err(ActionError::BlacklistBlocked {
                action: ActionKind::Junction,
                category: ProtectedCategory::WindowsRoot,
                ..
            })
        ));
    }

    #[test]
    fn r2_006_windows_system_cache_roots_require_children_only_true() {
        let guard = PathGuard::from_user_profile(r"C:\Users\Alice");
        for root in [
            r"C:\Windows\Temp",
            r"C:\Windows\Minidump",
            r"C:\Windows\Logs\CBS",
            r"C:\Windows\Logs\DISM",
            r"C:\Windows\SoftwareDistribution\Download",
            r"C:\Windows\ServiceProfiles\NetworkService\AppData\Local\Microsoft\Windows\DeliveryOptimization\Cache",
            r"C:\ProgramData\Microsoft\Windows\DeliveryOptimization\Cache",
            r"C:\Users\Alice\AppData\Local\Temp",
        ] {
            let err = guard.ensure_delete_scope_allowed(root, false).unwrap_err();
            assert!(
                matches!(err, ActionError::BlacklistBlocked { .. }),
                "whole-directory delete of '{root}' with children_only=false MUST be blocked, got: {err:?}"
            );
            assert!(
                guard.ensure_delete_scope_allowed(root, true).is_ok(),
                "children_only=true delete of '{root}' must remain allowed"
            );
        }
        // Specific child inside Windows\Temp remains allowed even with children_only=false.
        assert!(guard
            .ensure_delete_scope_allowed(r"C:\Windows\Temp\stale_installer.tmp", false)
            .is_ok());
        // On-disk check also blocks `C:\Windows\Temp` wholesale.
        assert!(matches!(
            guard.ensure_delete_scope_allowed_on_disk(Path::new(r"C:\Windows\Temp"), false),
            Err(ActionError::BlacklistBlocked { .. })
        ));
    }

    #[test]
    fn e51b_privileged_junction_whitelist_exclusions_anti_cheat_and_cross_user() {
        let spoofed_ctx = UserContext {
            user_sid: "S-1-5-21-1000-2000-3000-1001".to_string(),
            user_profile: r"C:\Users\VictimBob".to_string(),
            local_app_data: r"C:\SpoofedLocal".to_string(),
            username: Some("Spoofer".to_string()),
            user_env_overrides: std::collections::BTreeMap::new(),
        };

        // 1. Without OS-verified user profile, client-supplied `user_profile` / `local_app_data`
        //    MUST NEVER expand `privileged_junction_source_roots()`.
        let unverified_guard = PathGuard::from_user_context(&spoofed_ctx);
        let unverified_roots = unverified_guard.privileged_junction_source_roots();
        assert!(unverified_roots
            .iter()
            .any(|r| r.ends_with(r"\program files")));
        assert!(unverified_roots
            .iter()
            .any(|r| r.ends_with(r"\program files (x86)")));
        assert!(unverified_roots
            .iter()
            .any(|r| r.ends_with(r"\programdata")));
        assert!(
            !unverified_roots
                .iter()
                .any(|r| r.contains("victimbob") || r.contains("spoofedlocal")),
            "client-supplied profile must never widen privileged_junction_source_roots: {unverified_roots:?}"
        );
        assert!(unverified_guard
            .ensure_privileged_junction_source_allowed(
                r"C:\Users\VictimBob\AppData\Local\Programs\InjectedApp"
            )
            .is_err());

        // 2. With OS-verified user profile `C:\Users\Alice`, ONLY Alice's `AppData\Local\Programs`
        //    is added; Bob/Public/arbitrary dirs remain blocked.
        let guard = PathGuard::from_user_context(&spoofed_ctx)
            .with_verified_privileged_user_profile(r"C:\Users\Alice");
        let roots = guard.privileged_junction_source_roots();
        assert!(roots
            .iter()
            .any(|r| r == r"c:\users\alice\appdata\local\programs"));

        // Allowed third-party application directories inside whitelisted roots:
        for allowed_src in [
            r"C:\Program Files\MyVendorApp",
            r"C:\Program Files (x86)\LegacyTool\Data",
            r"C:\ProgramData\DockerDesktopCache\Blobs",
            r"C:\Users\Alice\AppData\Local\Programs\MyEditor",
        ] {
            assert!(
                guard
                    .ensure_privileged_junction_pair_allowed(
                        allowed_src,
                        r"D:\DiskPulseMoved\TargetApp"
                    )
                    .is_ok(),
                "expected privileged Junction to allow '{allowed_src}'"
            );
        }

        // OS-excluded subdirs inside Program Files / ProgramData MUST be rejected:
        for excluded_src in [
            r"C:\Program Files\WindowsApps\SomePkg",
            r"C:\Program Files\ModifiableWindowsApps\Game",
            r"C:\Program Files\Windows Defender\Defs",
            r"C:\Program Files\Windows Defender Advanced Threat Protection\Sense",
            r"C:\Program Files\Windows NT\Accessories",
            r"C:\Program Files\WindowsPowerShell\Modules",
            r"C:\Program Files\Windows Mail",
            r"C:\Program Files\Windows Media Player",
            r"C:\Program Files\Common Files",
            r"C:\Program Files\Common Files\Microsoft Shared\Ink",
            r"C:\Program Files (x86)\Internet Explorer",
            r"C:\Program Files (x86)\Windows Defender",
            r"C:\ProgramData\Microsoft",
            r"C:\ProgramData\Microsoft\Windows\Caches",
            r"C:\ProgramData\Microsoft\Windows Defender\Scans",
            r"C:\ProgramData\Microsoft\Crypto\RSA",
            r"C:\ProgramData\Microsoft\Diagnosis\ETLLogs",
            r"C:\ProgramData\Package Cache\vs",
            r"C:\ProgramData\Packages\StoreApp",
            r"C:\ProgramData\ssh",
        ] {
            let err = guard
                .ensure_privileged_junction_pair_allowed(
                    excluded_src,
                    r"D:\DiskPulseMoved\TargetApp",
                )
                .expect_err(&format!("expected OS exclusion for '{excluded_src}'"));
            assert!(
                matches!(
                    err,
                    ActionError::InvalidJunctionPair { .. } | ActionError::BlacklistBlocked { .. }
                ),
                "unexpected error kind for '{excluded_src}': {err:?}"
            );
        }

        // Anti-cheat directories MUST be rejected on both source and target:
        for ac_src in [
            r"C:\Program Files\MyGame\EasyAntiCheat",
            r"C:\Program Files\Riot Vanguard\Logs",
            r"C:\ProgramData\BattlEye\Cache",
            r"C:\Program Files\Game\ACE\bin",
        ] {
            let err = guard
                .ensure_privileged_junction_pair_allowed(ac_src, r"D:\Moved\Game")
                .expect_err(&format!("expected anti-cheat rejection for '{ac_src}'"));
            assert!(matches!(
                err,
                ActionError::BlacklistBlocked {
                    action: ActionKind::Junction,
                    category: ProtectedCategory::AntiCheat,
                    ..
                }
            ));
        }
        let ac_dst_err = guard
            .ensure_privileged_junction_pair_allowed(
                r"C:\Program Files\MyApp",
                r"D:\Moved\EasyAntiCheat",
            )
            .unwrap_err();
        assert!(matches!(
            ac_dst_err,
            ActionError::BlacklistBlocked {
                action: ActionKind::Junction,
                category: ProtectedCategory::AntiCheat,
                ..
            }
        ));

        // Cross-user paths MUST be rejected on both source and target:
        for other_user_path in [
            r"C:\Users\Bob\AppData\Local\Programs\OtherApp",
            r"C:\Users\Administrator\AppData\Local\Programs\AdminApp",
            r"C:\Users\Public\Documents\Shared",
        ] {
            assert!(
                guard
                    .ensure_privileged_junction_pair_allowed(other_user_path, r"D:\Moved\X")
                    .is_err(),
                "expected cross-user source block for '{other_user_path}'"
            );
            assert!(
                guard
                    .ensure_privileged_junction_pair_allowed(
                        r"C:\Program Files\MyApp",
                        other_user_path
                    )
                    .is_err(),
                "expected cross-user target block for '{other_user_path}'"
            );
        }

        // Exact whitelisted roots and arbitrary non-whitelisted dirs MUST be rejected:
        for bad_src in [
            r"C:\Program Files",
            r"C:\Program Files (x86)",
            r"C:\ProgramData",
            r"C:\Users\Alice\AppData\Local\Programs",
            r"C:\Temp\ArbitraryApp",
            r"C:\Windows\Temp",
            r"C:\Windows\System32",
            r"C:\Users\Alice\OneDrive\Docs",
            r"C:\Users\Alice\AppData\Local\Packages\App",
            r"C:\Users\Alice\AppData\Local\Docker\wsl",
        ] {
            assert!(
                guard
                    .ensure_privileged_junction_pair_allowed(bad_src, r"D:\Moved\App")
                    .is_err(),
                "expected rejection for '{bad_src}'"
            );
        }

        // P0-2 regression: SystemProtected roots MUST be distinguished from UserOwnedPrograms and
        // MUST NEVER be allowed to migrate into ANY user profile directory (even caller's own).
        for sys_src in [
            r"C:\Program Files\VendorSvc",
            r"C:\Program Files (x86)\Vendor32",
            r"C:\ProgramData\VendorData",
        ] {
            assert_eq!(
                guard
                    .classify_privileged_junction_source_domain(sys_src)
                    .unwrap(),
                PrivilegedJunctionSourceDomain::SystemProtected
            );
            let err = guard
                .ensure_privileged_junction_pair_allowed(sys_src, r"C:\Users\Alice\Moved\App")
                .expect_err("system-protected source must never migrate under user profile");
            assert!(
                matches!(err, ActionError::InvalidJunctionPair { ref reason, .. } if reason.contains("privileged_junction_system_target_under_user_profile")),
                "unexpected error for system->user_profile migration of '{sys_src}': {err:?}"
            );
        }
        assert_eq!(
            guard
                .classify_privileged_junction_source_domain(
                    r"C:\Users\Alice\AppData\Local\Programs\MyEditor"
                )
                .unwrap(),
            PrivilegedJunctionSourceDomain::UserOwnedPrograms
        );
        assert!(
            guard
                .ensure_privileged_junction_pair_allowed(
                    r"C:\Users\Alice\AppData\Local\Programs\MyEditor",
                    r"C:\Users\Alice\Moved\MyEditor"
                )
                .is_ok(),
            "user-owned AppData\\Local\\Programs may still migrate to caller's own directory"
        );
    }
}
