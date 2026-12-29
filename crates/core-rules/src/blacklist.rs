use core_protocol::normalize_path_for_hash;
use serde::{Deserialize, Serialize};

use crate::env::EnvContext;
use crate::error::RuleError;
use crate::schema::{RuleAction, RuleDefinition};

/// Category of engine-hardcoded protected Windows path.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProtectedPathKind {
    WindowsRoot,
    System32,
    WinSxS,
    WindowsApps,
    LocalAppDataPackages,
    SystemVolumeInformation,
    RecycleBin,
    OneDriveRoot,
    WslDirectory,
    SystemCoreFile,
    StructuralRoot,
}

/// Distinguishes structural container roots whose outer shell cannot be deleted or Junction-moved
/// as a whole, while their child directories contain cleanable caches, movable software data, or
/// user files (e.g. `C:\Users`, `%USERPROFILE%`, `AppData`, `Downloads`, `Program Files`,
/// `ProgramData`, or `AppData\Local\Docker`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StructuralContainerKind {
    UsersRoot,
    UserProfile,
    AppData,
    PersonalLibrary,
    ProgramFiles,
    ProgramData,
    EnclosingContainer,
}

impl StructuralContainerKind {
    /// Human-readable Chinese semantic identity for UI tables and drawers.
    pub const fn identity(self) -> &'static str {
        match self {
            Self::UsersRoot => "用户目录容器（内含软件数据与缓存）",
            Self::UserProfile => "用户主目录（展开治理子项）",
            Self::AppData => "应用数据容器（缓存与软件配置）",
            Self::PersonalLibrary => "个人文件夹（可进入清理或原生迁移）",
            Self::ProgramFiles => "软件安装容器（按应用卸载或清理）",
            Self::ProgramData => "软件共享数据容器（内含缓存与安装包）",
            Self::EnclosingContainer => "应用数据容器（内含受保护子项）",
        }
    }

    /// Clear explanation of why the shell is protected and how to govern its contents.
    pub const fn explain_summary(self) -> &'static str {
        match self {
            Self::UsersRoot => {
                "Windows 用户数据总目录：不可整目录删除或搬家，但内部包含大量软件缓存、模型数据与个人文件，请展开或从下方重点子目录进入治理。"
            }
            Self::UserProfile => {
                "当前账号主目录：外壳受保护以防整目录误删，但内部的 AppData、.cache、下载文件夹及各类开发/AI 工具目录均可按子项清理或无损搬家。"
            }
            Self::AppData => {
                "软件缓存、配置与运行数据集中地：容器外壳不可整体删除，但内部具体软件目录（缓存可直清、大体积数据可无损搬家）是 C 盘瘦身的核心区域。"
            }
            Self::PersonalLibrary => {
                "Windows 个人库目录外壳：外壳防整文件夹误删，但可直接展开清理内部大文件，或在系统属性 →「位置」中原生迁移整个库到其他盘。"
            }
            Self::ProgramFiles => {
                "桌面软件安装目录容器：外壳不可整体删除，可展开定位占用最大的应用，并通过系统「应用和功能」卸载或清理内部缓存。"
            }
            Self::ProgramData => {
                "所有用户共享的程序数据与安装缓存容器：外壳不可整体删除，可展开治理内部具体软件缓存（如 Package Cache、更新/日志缓存等）。"
            }
            Self::EnclosingContainer => {
                "该目录内部包含受系统、WSL 或云盘同步护栏保护的子目录，因此禁止整目录删除或建 Junction，请展开后针对具体子项执行专用瘦身或搬家。"
            }
        }
    }

    /// Actionable impact note replacing generic OS-boot failure warnings.
    pub const fn explain_impact(self) -> &'static str {
        match self {
            Self::UsersRoot | Self::UserProfile => {
                "外壳由安全护栏保护以防误删整个用户空间；请下钻到具体软件或个人子目录后再执行清理或无损搬家。"
            }
            Self::AppData => {
                "请展开查看具体软件目录；其中的 Packages 与 WSL/OneDrive 子目录仍受系统护栏单独保护。"
            }
            Self::PersonalLibrary => {
                "清理内部不需要的安装包/媒体文件可立即释放空间；不建议对个人库根目录直接创建 Junction。"
            }
            Self::ProgramFiles => {
                "直接删除已安装程序目录可能残留注册表项；请优先通过应用卸载程序移除，或展开检查缓存目录。"
            }
            Self::ProgramData => {
                "请仅针对已识别缓存或确认不再使用的软件子目录执行隔离清理或搬家。"
            }
            Self::EnclosingContainer => {
                "例如 Docker/WSL 虚拟盘请展开后使用原生压缩（virtdisk.dll）或 wsl --manage --move 迁移。"
            }
        }
    }
}

/// Returns `true` when `path` is DiskPulse's own quarantine root or anything nested inside it
/// (e.g. `D:\.DiskPulseQuarantine\...`, `C:\ProgramData\DiskPulse\Quarantine\...`, or
/// `%LOCALAPPDATA%\DiskPulse\Quarantine\...`). Used to prevent rule classification, structural
/// fingerprints, dormant project detection, and duplicate discovery from scanning staged items.
pub fn is_diskpulse_quarantine_path(path: &str) -> bool {
    let norm = normalize_path_for_hash(path);
    is_diskpulse_quarantine_normalized_path(&norm)
}

/// Zero-allocation variant of [`is_diskpulse_quarantine_path`] for already-normalized lowercase
/// Windows paths (produced by `normalize_path_for_hash`).
#[inline]
pub(crate) fn is_diskpulse_quarantine_normalized_path(norm: &str) -> bool {
    if norm.is_empty() {
        return false;
    }
    if norm
        .split('\\')
        .any(|seg| seg.eq_ignore_ascii_case(".diskpulsequarantine"))
    {
        return true;
    }
    norm.ends_with(r"\programdata\diskpulse\quarantine")
        || norm.contains(r"\programdata\diskpulse\quarantine\")
        || norm.ends_with(r"\appdata\local\diskpulse\quarantine")
        || norm.contains(r"\appdata\local\diskpulse\quarantine\")
}

/// Engine-level hardcoded protected path blacklist & structural root guard.
///
/// Mirrors the invariants in `AGENTS.md §3.5` and `docs/specs/02-V1核心规格与规则契约.md §3.2`:
/// - Never allow direct destructive `Quarantine` on OS core directories, `WindowsApps`,
///   `%LOCALAPPDATA%\Packages`, `System Volume Information`, `$Recycle.Bin`, OneDrive root, or WSL.
/// - Never allow NTFS Junction (`Migrate`) anywhere inside `C:\Windows`, `WindowsApps`,
///   `%LOCALAPPDATA%\Packages`, `System Volume Information`, `$Recycle.Bin`, OneDrive, or WSL.
/// - Never allow generic structural fingerprints to fire on protected paths or top-level
///   structural container roots (`C:`, `C:\Users`, `%USERPROFILE%`, `%APPDATA%`, etc.).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProtectedBlacklist {
    windows_root: String,
    windows_old: String,
    system32: String,
    syswow64: String,
    winsxs: String,
    windows_boot: String,
    windows_servicing: String,
    windows_systemapps: String,
    windows_apps: Vec<String>,
    local_packages: Option<String>,
    user_profile: Option<String>,
    onedrive_roots: Vec<String>,
    cloud_sync_roots: Vec<String>,
    wsl_dirs: Vec<String>,
    structural_roots: Vec<String>,
    program_files_roots: Vec<String>,
    program_data_roots: Vec<String>,
    appdata_roots: Vec<String>,
    personal_library_roots: Vec<String>,
    public_root: Option<String>,
    system_core_files: Vec<String>,
}

impl ProtectedBlacklist {
    /// Constructs a [`ProtectedBlacklist`] resolved against the supplied [`EnvContext`].
    pub fn from_env(env: &EnvContext) -> Self {
        let windows_root = env
            .get("SYSTEMROOT")
            .or_else(|| env.get("WINDIR"))
            .and_then(|v| canonicalize_security_path(v).ok())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| r"c:\windows".to_string());

        let system_drive = extract_drive_lower(&windows_root)
            .or_else(|| {
                env.get("SYSTEMDRIVE")
                    .and_then(|v| extract_drive_lower(&normalize_path_for_hash(v)))
            })
            .unwrap_or_else(|| "c:".to_string());

        let windows_old = format!(r"{system_drive}\windows.old");
        let system32 = format!(r"{windows_root}\system32");
        let syswow64 = format!(r"{windows_root}\syswow64");
        let winsxs = format!(r"{windows_root}\winsxs");
        let windows_boot = format!(r"{windows_root}\boot");
        let windows_servicing = format!(r"{windows_root}\servicing");
        let windows_systemapps = format!(r"{windows_root}\systemapps");

        let program_files = env
            .get("PROGRAMFILES")
            .and_then(|v| canonicalize_security_path(v).ok())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| format!(r"{system_drive}\program files"));
        let program_files_x86 = env
            .get("PROGRAMFILES(X86)")
            .and_then(|v| canonicalize_security_path(v).ok())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| format!(r"{system_drive}\program files (x86)"));
        let mut windows_apps = vec![format!(r"{program_files}\windowsapps")];
        let x86_apps = format!(r"{program_files_x86}\windowsapps");
        if !windows_apps.contains(&x86_apps) {
            windows_apps.push(x86_apps);
        }

        let local_appdata = env
            .get("LOCALAPPDATA")
            .and_then(|v| canonicalize_security_path(v).ok())
            .filter(|s| !s.is_empty());
        let local_packages = local_appdata
            .as_ref()
            .map(|local| format!(r"{local}\packages"));

        let user_profile = env
            .get("USERPROFILE")
            .and_then(|v| canonicalize_security_path(v).ok());

        let mut onedrive_roots = Vec::new();
        for key in ["ONEDRIVE", "ONEDRIVECONSUMER", "ONEDRIVECOMMERCIAL"] {
            if let Some(val) = env.get(key) {
                if let Ok(norm) = canonicalize_security_path(val) {
                    if !norm.is_empty() && !onedrive_roots.contains(&norm) {
                        onedrive_roots.push(norm);
                    }
                }
            }
        }
        if let Some(norm_profile) = &user_profile {
            let default_od = format!(r"{norm_profile}\onedrive");
            if !onedrive_roots.contains(&default_od) {
                onedrive_roots.push(default_od);
            }
        }

        let mut cloud_sync_roots = Vec::new();
        if let Some(norm_profile) = &user_profile {
            for sub in ["dropbox", "iclouddrive"] {
                let candidate = format!(r"{norm_profile}\{sub}");
                if !cloud_sync_roots.contains(&candidate) {
                    cloud_sync_roots.push(candidate);
                }
            }
        }
        if let Some(local) = &local_appdata {
            let drivefs = format!(r"{local}\google\drivefs");
            if !cloud_sync_roots.contains(&drivefs) {
                cloud_sync_roots.push(drivefs);
            }
        }

        let mut wsl_dirs = Vec::new();
        if let Some(local) = &local_appdata {
            wsl_dirs.push(format!(r"{local}\lxss"));
            wsl_dirs.push(format!(r"{local}\wsl"));
            wsl_dirs.push(format!(r"{local}\docker\wsl"));
        }

        let mut program_files_roots = vec![program_files.clone()];
        if !program_files_roots.contains(&program_files_x86) {
            program_files_roots.push(program_files_x86.clone());
        }
        let mut program_data_roots = vec![format!(r"{system_drive}\programdata")];
        if let Some(val) = env.get("PROGRAMDATA") {
            if let Ok(norm) = canonicalize_security_path(val) {
                if !norm.is_empty() && !is_volume_root(&norm) && !program_data_roots.contains(&norm)
                {
                    program_data_roots.push(norm);
                }
            }
        }
        let public_root = env
            .get("PUBLIC")
            .and_then(|v| canonicalize_security_path(v).ok())
            .filter(|s| !s.is_empty() && !is_volume_root(s))
            .or_else(|| Some(format!(r"{system_drive}\users\public")));
        let mut appdata_roots = Vec::new();
        for key in ["APPDATA", "LOCALAPPDATA"] {
            if let Some(val) = env.get(key) {
                if let Ok(norm) = canonicalize_security_path(val) {
                    if !norm.is_empty() && !is_volume_root(&norm) && !appdata_roots.contains(&norm)
                    {
                        appdata_roots.push(norm);
                    }
                }
            }
        }
        let mut personal_library_roots = Vec::new();

        let mut structural_roots = vec![
            format!(r"{system_drive}\users"),
            format!(r"{system_drive}\users\public"),
            format!(r"{system_drive}\programdata"),
            program_files,
            program_files_x86,
        ];
        for key in [
            "USERPROFILE",
            "APPDATA",
            "LOCALAPPDATA",
            "PROGRAMDATA",
            "PROGRAMFILES",
            "PROGRAMFILES(X86)",
            "PUBLIC",
        ] {
            if let Some(val) = env.get(key) {
                if let Ok(norm) = canonicalize_security_path(val) {
                    if !norm.is_empty()
                        && !is_volume_root(&norm)
                        && !structural_roots.contains(&norm)
                    {
                        structural_roots.push(norm);
                    }
                }
            }
        }
        if let Some(norm) = &user_profile {
            if let Some((parent, _)) = norm.rsplit_once('\\') {
                if !parent.is_empty()
                    && !is_volume_root(parent)
                    && !structural_roots.iter().any(|s| s == parent)
                {
                    structural_roots.push(parent.to_string());
                }
            }
            for sub in [
                "appdata",
                r"appdata\local",
                r"appdata\locallow",
                r"appdata\roaming",
            ] {
                let candidate = format!(r"{norm}\{sub}");
                if !structural_roots.contains(&candidate) {
                    structural_roots.push(candidate.clone());
                }
                if !appdata_roots.contains(&candidate) {
                    appdata_roots.push(candidate);
                }
            }
            for sub in [
                "desktop",
                "documents",
                "downloads",
                "pictures",
                "videos",
                "music",
            ] {
                let candidate = format!(r"{norm}\{sub}");
                if !structural_roots.contains(&candidate) {
                    structural_roots.push(candidate.clone());
                }
                if !personal_library_roots.contains(&candidate) {
                    personal_library_roots.push(candidate);
                }
            }
        }

        let system_core_files = vec![
            format!(r"{system_drive}\hiberfil.sys"),
            format!(r"{system_drive}\pagefile.sys"),
            format!(r"{system_drive}\swapfile.sys"),
            format!(r"{system_drive}\bootmgr"),
            format!(r"{system_drive}\bootnxt"),
        ];

        Self {
            windows_root,
            windows_old,
            system32,
            syswow64,
            winsxs,
            windows_boot,
            windows_servicing,
            windows_systemapps,
            windows_apps,
            local_packages,
            user_profile,
            onedrive_roots,
            cloud_sync_roots,
            wsl_dirs,
            structural_roots,
            program_files_roots,
            program_data_roots,
            appdata_roots,
            personal_library_roots,
            public_root,
            system_core_files,
        }
    }

    /// Returns the resolved canonical `%USERPROFILE%` path if present.
    pub fn user_profile(&self) -> Option<&str> {
        self.user_profile.as_deref()
    }

    /// Returns the protected category if direct deletion / `Quarantine` is forbidden on `path`.
    ///
    /// Security invariant (fail-closed): rejects empty, relative, root-escaping (`..`), ADS (`:`),
    /// NUL/control-char, or malformed paths unconditionally; strips Win32/NT device prefixes
    /// (`\\?\`, `\\.\`, `\??\`), trailing dots/spaces, and maps admin shares (`\\host\c$`,
    /// `\\host\admin$`) before evaluating protection rules.
    pub fn check_delete_forbidden(&self, path: &str) -> Option<ProtectedPathKind> {
        let Ok(norm) = canonicalize_security_path(path) else {
            return Some(ProtectedPathKind::WindowsRoot);
        };
        self.classify_delete_forbidden_norm(&norm)
    }

    fn classify_delete_forbidden_norm(&self, norm: &str) -> Option<ProtectedPathKind> {
        if let Some(mapped_local) = resolve_admin_share_unc_to_local(norm, &self.windows_root) {
            if let Some(kind) = self.classify_delete_forbidden_norm(&mapped_local) {
                return Some(kind);
            }
        }
        if norm.is_empty() || is_volume_root(norm) {
            return Some(ProtectedPathKind::WindowsRoot);
        }
        if let Some(kind) = check_any_drive_system_special(norm) {
            return Some(kind);
        }
        if is_exact_or_under(norm, &self.system32)
            || is_exact_or_under(norm, &self.syswow64)
            || is_exact_or_under(norm, &self.windows_boot)
            || is_exact_or_under(norm, &self.windows_servicing)
            || is_exact_or_under(norm, &self.windows_systemapps)
        {
            return Some(ProtectedPathKind::System32);
        }
        if is_exact_or_under(norm, &self.winsxs) {
            return Some(ProtectedPathKind::WinSxS);
        }
        // REV-R1-012: Default-deny the entire `C:\Windows` subtree except for the explicit narrow
        // cache whitelist aligned with `rules/windows.yaml` and `core-actions::PathGuard`.
        if is_exact_or_under(norm, &self.windows_root)
            && !self.is_allowed_windows_delete_subpath(norm)
        {
            return Some(ProtectedPathKind::WindowsRoot);
        }
        // V1.2 Spec 04 §3: `C:\Windows.old` requires official Windows Storage Sense / cleanmgr
        // removal (TrustedInstaller ACLs & rollback integrity) and must never be quarantined.
        if is_exact_or_under(norm, &self.windows_old) {
            return Some(ProtectedPathKind::WindowsRoot);
        }
        if self
            .windows_apps
            .iter()
            .any(|root| is_exact_or_under(norm, root))
        {
            return Some(ProtectedPathKind::WindowsApps);
        }
        if let Some(pkgs) = &self.local_packages {
            if is_exact_or_under(norm, pkgs) {
                return Some(ProtectedPathKind::LocalAppDataPackages);
            }
        }
        if self.is_cloud_sync_path(norm) {
            return Some(ProtectedPathKind::OneDriveRoot);
        }
        for wsl in &self.wsl_dirs {
            if is_exact_or_under(norm, wsl) {
                return Some(ProtectedPathKind::WslDirectory);
            }
        }
        if self.system_core_files.iter().any(|f| f == norm) {
            return Some(ProtectedPathKind::SystemCoreFile);
        }
        if self.structural_roots.iter().any(|root| root == norm) || is_any_drive_users_root(norm) {
            return Some(ProtectedPathKind::StructuralRoot);
        }
        if let Some(kind) = check_any_user_profile_protected_path(norm) {
            return Some(kind);
        }
        self.check_enclosing_protected_ancestor(norm)
    }

    /// Returns the protected category if creating an NTFS Junction (`Migrate`) is forbidden on `path`.
    ///
    /// Strictly enforces `AGENTS.md §3.5`: `C:\Windows` (entire subtree), `Program Files\WindowsApps`,
    /// `AppData\Local\Packages`, `System Volume Information`, `$Recycle.Bin`, OneDrive sync roots,
    /// WSL directories, system core files, structural roots, and enclosing protected ancestors are
    /// unconditionally forbidden for Junction creation. Fails closed on malformed/relative paths.
    pub fn check_junction_forbidden(&self, path: &str) -> Option<ProtectedPathKind> {
        let Ok(norm) = canonicalize_security_path(path) else {
            return Some(ProtectedPathKind::WindowsRoot);
        };
        self.classify_junction_forbidden_norm(&norm)
    }

    fn classify_junction_forbidden_norm(&self, norm: &str) -> Option<ProtectedPathKind> {
        if let Some(mapped_local) = resolve_admin_share_unc_to_local(norm, &self.windows_root) {
            if let Some(kind) = self.classify_junction_forbidden_norm(&mapped_local) {
                return Some(kind);
            }
        }
        if norm.is_empty() || is_volume_root(norm) {
            return Some(ProtectedPathKind::WindowsRoot);
        }
        if let Some(kind) = check_any_drive_system_special(norm) {
            return Some(kind);
        }
        if is_exact_or_under(norm, &self.system32)
            || is_exact_or_under(norm, &self.syswow64)
            || is_exact_or_under(norm, &self.windows_boot)
            || is_exact_or_under(norm, &self.windows_servicing)
            || is_exact_or_under(norm, &self.windows_systemapps)
        {
            return Some(ProtectedPathKind::System32);
        }
        if is_exact_or_under(norm, &self.winsxs) {
            return Some(ProtectedPathKind::WinSxS);
        }
        if is_exact_or_under(norm, &self.windows_root) || is_exact_or_under(norm, &self.windows_old)
        {
            return Some(ProtectedPathKind::WindowsRoot);
        }
        if self
            .windows_apps
            .iter()
            .any(|root| is_exact_or_under(norm, root))
        {
            return Some(ProtectedPathKind::WindowsApps);
        }
        if let Some(pkgs) = &self.local_packages {
            if is_exact_or_under(norm, pkgs) {
                return Some(ProtectedPathKind::LocalAppDataPackages);
            }
        }
        if self.is_cloud_sync_path(norm) {
            return Some(ProtectedPathKind::OneDriveRoot);
        }
        for wsl in &self.wsl_dirs {
            if is_exact_or_under(norm, wsl) {
                return Some(ProtectedPathKind::WslDirectory);
            }
        }
        if self.system_core_files.iter().any(|f| f == norm) {
            return Some(ProtectedPathKind::SystemCoreFile);
        }
        if self.structural_roots.iter().any(|root| root == norm) || is_any_drive_users_root(norm) {
            return Some(ProtectedPathKind::StructuralRoot);
        }
        if let Some(kind) = check_any_user_profile_protected_path(norm) {
            return Some(kind);
        }
        self.check_enclosing_protected_ancestor(norm)
    }

    fn check_enclosing_protected_ancestor(&self, norm: &str) -> Option<ProtectedPathKind> {
        if is_exact_or_under(&self.windows_root, norm) || is_exact_or_under(&self.windows_old, norm)
        {
            return Some(ProtectedPathKind::WindowsRoot);
        }
        if self
            .windows_apps
            .iter()
            .any(|root| is_exact_or_under(root, norm))
        {
            return Some(ProtectedPathKind::WindowsApps);
        }
        if let Some(pkgs) = &self.local_packages {
            if is_exact_or_under(pkgs, norm) {
                return Some(ProtectedPathKind::LocalAppDataPackages);
            }
        }
        if self
            .onedrive_roots
            .iter()
            .chain(self.cloud_sync_roots.iter())
            .any(|root| is_exact_or_under(root, norm))
        {
            return Some(ProtectedPathKind::OneDriveRoot);
        }
        if self
            .wsl_dirs
            .iter()
            .any(|root| is_exact_or_under(root, norm))
        {
            return Some(ProtectedPathKind::WslDirectory);
        }
        None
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

    /// Returns `Some(StructuralContainerKind)` when `path` is a structural container directory
    /// whose outer shell is protected against whole-directory deletion/Junction, yet its child
    /// directories are browsable and governable (e.g. `C:\Users`, `%USERPROFILE%`, `AppData`,
    /// `Downloads`, `Program Files`, `ProgramData`, or an enclosing folder such as
    /// `AppData\Local\Docker`).
    ///
    /// Always returns `None` for truly untouchable OS/cloud/WSL subtrees (`C:\Windows`,
    /// `System32`, `WinSxS`, `WindowsApps`, `AppData\Local\Packages`, `OneDrive`, `WSL`,
    /// `System Volume Information`, `$Recycle.Bin`, kernel files, and built-in `Default` /
    /// `All Users` profile templates).
    pub fn classify_structural_container(&self, path: &str) -> Option<StructuralContainerKind> {
        let Ok(norm) = canonicalize_security_path(path) else {
            return None;
        };
        let norm = resolve_admin_share_unc_to_local(&norm, &self.windows_root).unwrap_or(norm);
        if norm.is_empty() || is_volume_root(&norm) {
            return None;
        }
        if self.is_protected_subtree_pruned_norm(&norm)
            || self.system_core_files.iter().any(|f| f == &norm)
        {
            return None;
        }

        if is_any_drive_users_root(&norm) {
            return Some(StructuralContainerKind::UsersRoot);
        }
        if self.user_profile.as_deref() == Some(norm.as_str())
            || self.public_root.as_deref() == Some(norm.as_str())
        {
            return Some(StructuralContainerKind::UserProfile);
        }
        if self.appdata_roots.iter().any(|r| r == &norm) {
            return Some(StructuralContainerKind::AppData);
        }
        if self.personal_library_roots.iter().any(|r| r == &norm) {
            return Some(StructuralContainerKind::PersonalLibrary);
        }
        if self.program_files_roots.iter().any(|r| r == &norm) {
            return Some(StructuralContainerKind::ProgramFiles);
        }
        if self.program_data_roots.iter().any(|r| r == &norm) {
            return Some(StructuralContainerKind::ProgramData);
        }
        if let Some(kind) = classify_any_drive_user_profile_container(&norm) {
            return Some(kind);
        }
        if self.structural_roots.iter().any(|r| r == &norm) {
            return Some(StructuralContainerKind::UsersRoot);
        }
        if self.check_enclosing_protected_ancestor(&norm).is_some() {
            return Some(StructuralContainerKind::EnclosingContainer);
        }
        None
    }

    /// Returns `true` if `path` is inside a protected OS/system/cloud/WSL subtree whose entire
    /// descendant tree should be skipped during traversal (fingerprinting / unknown-heavyweight
    /// discovery). Unlike [`Self::check_junction_forbidden`], top-level structural containers and
    /// enclosing ancestors such as `C:\Users`, `%USERPROFILE%`, `%LOCALAPPDATA%`, or `AppData\Local\Docker`
    /// return `false` so traversal still descends into their non-protected child directories.
    pub fn is_protected_subtree_pruned(&self, path: &str) -> bool {
        let Ok(norm) = canonicalize_security_path(path) else {
            return true;
        };
        if norm.is_empty() {
            return true;
        }
        if let Some(mapped_local) = resolve_admin_share_unc_to_local(&norm, &self.windows_root) {
            if self.is_protected_subtree_pruned_norm(&mapped_local) {
                return true;
            }
        }
        self.is_protected_subtree_pruned_norm(&norm)
    }

    fn is_protected_subtree_pruned_norm(&self, norm: &str) -> bool {
        if check_any_drive_system_special(norm).is_some() {
            return true;
        }
        if is_exact_or_under(norm, &self.windows_root)
            || is_exact_or_under(norm, &self.windows_old)
            || is_exact_or_under(norm, &self.winsxs)
            || is_exact_or_under(norm, &self.system32)
            || is_exact_or_under(norm, &self.syswow64)
            || is_exact_or_under(norm, &self.windows_boot)
            || is_exact_or_under(norm, &self.windows_servicing)
            || is_exact_or_under(norm, &self.windows_systemapps)
        {
            return true;
        }
        if self
            .windows_apps
            .iter()
            .any(|root| is_exact_or_under(norm, root))
        {
            return true;
        }
        if let Some(pkgs) = &self.local_packages {
            if is_exact_or_under(norm, pkgs) {
                return true;
            }
        }
        if self.is_cloud_sync_path(norm) {
            return true;
        }
        self.wsl_dirs.iter().any(|wsl| is_exact_or_under(norm, wsl))
    }

    /// Returns `true` if `path` must be excluded from generic structural fingerprinting
    /// (protected OS/Junction-forbidden trees, DiskPulse's own quarantine staging directories,
    /// plus top-level container roots like `C:`, `C:\Users`, `%USERPROFILE%`, `%LOCALAPPDATA%`,
    /// `%APPDATA%`, `%PROGRAMDATA%`, `%PROGRAMFILES%`).
    pub fn is_fingerprint_excluded(&self, path: &str) -> bool {
        let Ok(norm) = canonicalize_security_path(path) else {
            return true;
        };
        if norm.is_empty() || is_volume_root(&norm) {
            return true;
        }
        if is_diskpulse_quarantine_path(&norm) {
            return true;
        }
        if self.check_junction_forbidden(&norm).is_some() {
            return true;
        }
        if is_any_drive_users_root(&norm) {
            return true;
        }
        self.structural_roots.iter().any(|root| root == &norm)
    }

    /// Returns all canonical protected subtree roots for wildcard-overlap compliance checks.
    ///
    /// Note: `windows_root` is handled specially per action (`Quarantine` allows explicit Windows
    /// cache subdirectories like `C:\Windows\Temp`, whereas `Migrate` forbids the entire subtree).
    pub(crate) fn protected_subtrees_for_delete(&self) -> Vec<(String, ProtectedPathKind)> {
        let mut roots = vec![
            (self.windows_old.clone(), ProtectedPathKind::WindowsRoot),
            (self.system32.clone(), ProtectedPathKind::System32),
            (self.syswow64.clone(), ProtectedPathKind::System32),
            (self.windows_boot.clone(), ProtectedPathKind::System32),
            (self.windows_servicing.clone(), ProtectedPathKind::System32),
            (self.windows_systemapps.clone(), ProtectedPathKind::System32),
            (self.winsxs.clone(), ProtectedPathKind::WinSxS),
        ];
        for wa in &self.windows_apps {
            roots.push((wa.clone(), ProtectedPathKind::WindowsApps));
        }
        if let Some(pkgs) = &self.local_packages {
            roots.push((pkgs.clone(), ProtectedPathKind::LocalAppDataPackages));
        }
        for od in &self.onedrive_roots {
            roots.push((od.clone(), ProtectedPathKind::OneDriveRoot));
        }
        for cloud in &self.cloud_sync_roots {
            roots.push((cloud.clone(), ProtectedPathKind::OneDriveRoot));
        }
        if let Some(profile) = &self.user_profile {
            // Also guard commercial OneDrive roots like `C:\Users\Alice\OneDrive - Contoso`.
            roots.push((
                format!(r"{profile}\onedrive - *"),
                ProtectedPathKind::OneDriveRoot,
            ));
        }
        for wsl in &self.wsl_dirs {
            roots.push((wsl.clone(), ProtectedPathKind::WslDirectory));
        }
        roots
    }

    /// Validates that a rule's actions do not violate the protected path blacklist for any of its
    /// expanded normalized path patterns.
    pub fn check_rule_compliance(
        &self,
        rule: &RuleDefinition,
        expanded_normalized_paths: &[String],
    ) -> Result<(), RuleError> {
        let has_quarantine = rule
            .actions
            .iter()
            .any(|a| matches!(a, RuleAction::Quarantine { .. }));
        let has_migrate = rule
            .actions
            .iter()
            .any(|a| matches!(a, RuleAction::Migrate { .. }));

        if !has_quarantine && !has_migrate {
            return Ok(());
        }

        let protected_subtrees = self.protected_subtrees_for_delete();

        for raw_pattern in expanded_normalized_paths {
            let Ok(raw_canon) = canonicalize_security_path(raw_pattern) else {
                return Err(RuleError::BlacklistViolation {
                    rule_id: rule.id.clone(),
                    action_kind: if has_quarantine {
                        "quarantine"
                    } else {
                        "migrate"
                    },
                    path: raw_pattern.clone(),
                    protected_kind: ProtectedPathKind::WindowsRoot,
                });
            };
            // Resolve administrative UNC shares (e.g. `\\127.0.0.1\c$\*`, `\\localhost\admin$\*`)
            // BEFORE both exact and wildcard overlap checks so wildcard UNC admin-share patterns
            // can never bypass local protected-subtree intersection checks.
            let pattern = resolve_admin_share_unc_to_local(&raw_canon, &self.windows_root)
                .unwrap_or(raw_canon);
            if pattern.starts_with(r"\\") {
                return Err(RuleError::BlacklistViolation {
                    rule_id: rule.id.clone(),
                    action_kind: if has_quarantine {
                        "quarantine"
                    } else {
                        "migrate"
                    },
                    path: pattern,
                    protected_kind: ProtectedPathKind::WindowsRoot,
                });
            }
            let has_wildcard = pattern.contains('*') || pattern.contains('?');

            if has_quarantine {
                if let Some(kind) = self.check_delete_forbidden(&pattern) {
                    return Err(RuleError::BlacklistViolation {
                        rule_id: rule.id.clone(),
                        action_kind: "quarantine",
                        path: pattern,
                        protected_kind: kind,
                    });
                }
                if has_wildcard {
                    if let Some(kind) =
                        self.check_wildcard_delete_overlap(&pattern, &protected_subtrees)
                    {
                        return Err(RuleError::BlacklistViolation {
                            rule_id: rule.id.clone(),
                            action_kind: "quarantine",
                            path: pattern,
                            protected_kind: kind,
                        });
                    }
                }
            }

            if has_migrate {
                if let Some(kind) = self.check_junction_forbidden(&pattern) {
                    return Err(RuleError::BlacklistViolation {
                        rule_id: rule.id.clone(),
                        action_kind: "migrate",
                        path: pattern,
                        protected_kind: kind,
                    });
                }
                if has_wildcard {
                    if let Some(kind) =
                        self.check_wildcard_junction_overlap(&pattern, &protected_subtrees)
                    {
                        return Err(RuleError::BlacklistViolation {
                            rule_id: rule.id.clone(),
                            action_kind: "migrate",
                            path: pattern,
                            protected_kind: kind,
                        });
                    }
                }
            }
        }

        Ok(())
    }

    fn is_allowed_windows_delete_subpath(&self, norm: &str) -> bool {
        let Some(rest) = norm.strip_prefix(&self.windows_root) else {
            return false;
        };
        let Some(rel) = rest.strip_prefix('\\') else {
            return false;
        };
        // Exact single-file crash dump allowed under `%WINDIR%`.
        if rel == "memory.dmp" {
            return true;
        }
        // Narrow cache/log directories explicitly covered by `rules/windows.yaml`.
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

    fn is_wildcard_contained_in_allowed_windows_cache(&self, pattern: &str) -> bool {
        let Some(rest) = pattern.strip_prefix(&self.windows_root) else {
            return false;
        };
        let Some(rel) = rest.strip_prefix('\\') else {
            return false;
        };
        const ALLOWED_WINDOWS_CACHE_DIRS: &[&str] = &[
            "temp",
            "minidump",
            r"logs\cbs",
            r"logs\dism",
            r"softwaredistribution\download",
            r"serviceprofiles\networkservice\appdata\local\microsoft\windows\deliveryoptimization\cache",
        ];
        // Require a literal prefix inside an allowed cache dir (no wildcard before the dir).
        ALLOWED_WINDOWS_CACHE_DIRS
            .iter()
            .any(|allowed| is_exact_or_under(rel, allowed))
    }

    fn check_wildcard_delete_overlap(
        &self,
        pattern: &str,
        protected_subtrees: &[(String, ProtectedPathKind)],
    ) -> Option<ProtectedPathKind> {
        // For `C:\Windows` subtree: default-deny any wildcard intersecting `C:\Windows` unless it
        // is strictly rooted inside one of the explicit allowed narrow cache subpaths.
        if pattern_covers_exact_or_ancestor(pattern, &self.windows_root)
            || (pattern_may_intersect_subtree(pattern, &self.windows_root)
                && !self.is_wildcard_contained_in_allowed_windows_cache(pattern))
        {
            return Some(ProtectedPathKind::WindowsRoot);
        }
        for (root, kind) in protected_subtrees {
            if pattern_may_intersect_subtree(pattern, root) {
                return Some(*kind);
            }
        }
        for core_file in &self.system_core_files {
            if pattern_covers_exact_or_ancestor(pattern, core_file) {
                return Some(ProtectedPathKind::SystemCoreFile);
            }
        }
        for sr in &self.structural_roots {
            if pattern_covers_exact_or_ancestor(pattern, sr) {
                return Some(ProtectedPathKind::StructuralRoot);
            }
        }
        pattern_may_intersect_any_drive_special(pattern)
    }

    fn check_wildcard_junction_overlap(
        &self,
        pattern: &str,
        protected_subtrees: &[(String, ProtectedPathKind)],
    ) -> Option<ProtectedPathKind> {
        // Junctions are forbidden anywhere inside `C:\Windows` subtree.
        if pattern_may_intersect_subtree(pattern, &self.windows_root) {
            return Some(ProtectedPathKind::WindowsRoot);
        }
        for (root, kind) in protected_subtrees {
            if pattern_may_intersect_subtree(pattern, root) {
                return Some(*kind);
            }
        }
        for core_file in &self.system_core_files {
            if pattern_covers_exact_or_ancestor(pattern, core_file) {
                return Some(ProtectedPathKind::SystemCoreFile);
            }
        }
        for sr in &self.structural_roots {
            if pattern_covers_exact_or_ancestor(pattern, sr) {
                return Some(ProtectedPathKind::StructuralRoot);
            }
        }
        pattern_may_intersect_any_drive_special(pattern)
    }
}

/// R2-003: Pattern-level multi-account guard under `<Drive>:\Users\<AnyUser>`, aligned 1:1 with
/// `core-actions::guardrails::check_any_user_profile_protected_path`, so other local Windows
/// accounts (`Default`, `Default User`, `All Users`, `<OtherUser>`) and their protected subtrees
/// (`AppData\Local\Packages`, `OneDrive*`, `Dropbox`, `iCloudDrive`, `Google\DriveFS`,
/// `lxss`/`wsl`/`Docker\wsl`, and user container roots) cannot bypass rule compliance, Explorer
/// risk resolution, or AI personal rule saving.
fn check_any_user_profile_protected_path(norm: &str) -> Option<ProtectedPathKind> {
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
    // Skip wildcard user segments (`*`/`?`) here; wildcard overlaps are validated explicitly by
    // `check_wildcard_delete_overlap` during rule compilation.
    if user_seg.is_empty() || user_seg.contains('*') || user_seg.contains('?') {
        return None;
    }

    // Protect any `<Drive>:\Users\<AnyUser>` profile root itself.
    let Some(sub) = sub_rest else {
        return Some(ProtectedPathKind::StructuralRoot);
    };

    // Protect built-in OS profile templates/links (`Default`, `Default User`, `All Users`).
    if matches!(user_seg, "default" | "default user" | "all users") {
        return Some(ProtectedPathKind::StructuralRoot);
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
        return Some(ProtectedPathKind::StructuralRoot);
    }

    // Protect UWP/MSIX Packages for any account.
    if is_exact_or_under(sub, r"appdata\local\packages") {
        return Some(ProtectedPathKind::LocalAppDataPackages);
    }

    // Protect bidirectional cloud sync roots and enclosing `AppData\Local\Google` for any account.
    let first_sub = sub.split('\\').next().unwrap_or("");
    if first_sub == "onedrive"
        || first_sub.starts_with("onedrive - ")
        || first_sub == "dropbox"
        || first_sub == "iclouddrive"
        || is_exact_or_under(sub, r"appdata\local\google\drivefs")
        || sub == r"appdata\local\google"
    {
        return Some(ProtectedPathKind::OneDriveRoot);
    }

    // Protect WSL / Docker WSL directories and enclosing `Docker` folder for any account.
    if is_exact_or_under(sub, r"appdata\local\lxss")
        || is_exact_or_under(sub, r"appdata\local\wsl")
        || is_exact_or_under(sub, r"appdata\local\docker\wsl")
        || sub == r"appdata\local\docker"
    {
        return Some(ProtectedPathKind::WslDirectory);
    }

    None
}

/// Security-grade path canonicalizer for blacklist & rule compliance enforcement.
///
/// - Normalizes `/` to `\` and strips Win32/NT device prefixes (`\\?\`, `\\.\`, `\??\`, and UNC forms).
/// - Requires an absolute drive path (`X:` or `X:\...`) or valid UNC path (`\\server\share...`);
///   rejects relative paths (`Windows\System32`, `C:Windows`, `\Windows`) with `Err(())`.
/// - Lexically folds `.` and `..` segments; fails closed (`Err(())`) if `..` attempts to escape
///   above the volume/share root or immediately follows a wildcard segment.
pub(crate) fn canonicalize_security_path(path: &str) -> Result<String, ()> {
    let trimmed = path.trim();
    if trimmed.is_empty() || trimmed.chars().any(|c| c == '\0' || (c as u32) < 0x20) {
        return Err(());
    }

    let replaced = trimmed.replace('/', "\\");
    let stripped = strip_win32_device_prefix(&replaced);
    let lower = stripped.to_lowercase();

    let bytes = lower.as_bytes();
    let (prefix, rest) = if bytes.len() >= 2
        && bytes[0].is_ascii_alphabetic()
        && bytes[1] == b':'
        && (bytes.len() == 2 || bytes[2] == b'\\')
    {
        let drive = &lower[..2];
        let tail = if bytes.len() > 2 { &lower[3..] } else { "" };
        if tail.contains(':') {
            return Err(());
        }
        (drive.to_string(), tail)
    } else if let Some(unc_tail) = lower.strip_prefix(r"\\") {
        if unc_tail.contains(':') {
            return Err(());
        }
        let mut parts = unc_tail.split('\\').filter(|s| !s.is_empty());
        let server = normalize_security_segment(parts.next().ok_or(())?)?;
        let share = normalize_security_segment(parts.next().ok_or(())?)?;
        let mut stack: Vec<String> = Vec::new();
        for seg in parts {
            match seg {
                "" | "." => {}
                ".." => {
                    let prev = stack.pop().ok_or(())?;
                    if prev.contains('*') || prev.contains('?') {
                        return Err(());
                    }
                }
                other => stack.push(normalize_security_segment(other)?),
            }
        }
        let mut out = format!(r"\\{server}\{share}");
        for seg in stack {
            out.push('\\');
            out.push_str(&seg);
        }
        return Ok(out);
    } else {
        // Also allow wildcard-drive rules like `*:\...` or `?:\...` only as absolute drive patterns.
        if bytes.len() >= 3
            && (bytes[0] == b'*' || bytes[0] == b'?')
            && bytes[1] == b':'
            && bytes[2] == b'\\'
        {
            let tail = &lower[3..];
            if tail.contains(':') {
                return Err(());
            }
            (lower[..2].to_string(), tail)
        } else {
            return Err(());
        }
    };

    let mut stack: Vec<String> = Vec::new();
    for seg in rest.split('\\') {
        match seg {
            "" | "." => {}
            ".." => {
                let prev = stack.pop().ok_or(())?;
                if prev.contains('*') || prev.contains('?') {
                    return Err(());
                }
            }
            other => stack.push(normalize_security_segment(other)?),
        }
    }

    if stack.is_empty() {
        Ok(prefix)
    } else {
        let mut out = String::with_capacity(prefix.len() + 1 + rest.len());
        out.push_str(&prefix);
        for seg in stack {
            out.push('\\');
            out.push_str(&seg);
        }
        Ok(out)
    }
}

fn normalize_security_segment(seg: &str) -> Result<String, ()> {
    if seg == "." || seg == ".." {
        return Err(());
    }
    let cleaned = seg.trim_end_matches(['.', ' ']);
    if cleaned.is_empty() {
        return Err(());
    }
    Ok(cleaned.to_string())
}

fn extract_drive_lower(norm: &str) -> Option<String> {
    let bytes = norm.as_bytes();
    if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        Some(norm[..2].to_ascii_lowercase())
    } else {
        None
    }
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

/// Returns `true` if `pattern_norm` can match `root_norm` itself or any ancestor of `root_norm`.
fn pattern_covers_exact_or_ancestor(pattern_norm: &str, root_norm: &str) -> bool {
    let pat_segs: Vec<&str> = pattern_norm.split('\\').collect();
    let root_segs: Vec<&str> = root_norm.split('\\').collect();
    if pat_segs.is_empty() || root_segs.is_empty() {
        return false;
    }
    for prefix_len in 1..=root_segs.len() {
        if match_segments(&pat_segs, &root_segs[..prefix_len]) {
            return true;
        }
    }
    false
}

/// Returns `true` if glob `pattern_norm` can match `root_norm`, any ancestor of `root_norm`,
/// OR any descendant path inside `root_norm` (e.g. `c:\users\*\appdata\local\packages\*\localstate`
/// intersects `c:\users\alice\appdata\local\packages`).
///
/// Note: `root_norm` itself may contain a trailing wildcard segment (e.g. `c:\users\alice\onedrive - *`).
fn pattern_may_intersect_subtree(pattern_norm: &str, root_norm: &str) -> bool {
    let pat_segs: Vec<&str> = pattern_norm.split('\\').collect();
    let root_segs: Vec<&str> = root_norm.split('\\').collect();
    if pat_segs.is_empty() || root_segs.is_empty() {
        return false;
    }

    // 1. Pattern matches `root_norm` or one of its ancestors (e.g. `c:\*` covers `c:\windows`).
    for r_len in 1..=root_segs.len() {
        if segments_can_intersect(&pat_segs, &root_segs[..r_len]) {
            return true;
        }
    }

    // 2. A prefix of `pattern_norm` reaches `root_norm` (so `pattern_norm` targets descendants under `root_norm`).
    for p_len in 1..=pat_segs.len() {
        if segments_can_intersect(&pat_segs[..p_len], &root_segs) {
            return true;
        }
    }

    false
}

/// Checks if a wildcard pattern can hit `<ANY_DRIVE>:\System Volume Information` or `<ANY_DRIVE>:\$Recycle.Bin`.
fn pattern_may_intersect_any_drive_special(pattern_norm: &str) -> Option<ProtectedPathKind> {
    let drive_prefix = pattern_norm.split('\\').next().unwrap_or("c:");
    let concrete_drive = if drive_prefix.len() == 2
        && drive_prefix.as_bytes()[0].is_ascii_alphabetic()
        && drive_prefix.as_bytes()[1] == b':'
    {
        drive_prefix
    } else {
        "c:"
    };

    let svi = format!(r"{concrete_drive}\system volume information");
    if pattern_may_intersect_subtree(pattern_norm, &svi) {
        return Some(ProtectedPathKind::SystemVolumeInformation);
    }
    let recycle = format!(r"{concrete_drive}\$recycle.bin");
    if pattern_may_intersect_subtree(pattern_norm, &recycle) {
        return Some(ProtectedPathKind::RecycleBin);
    }
    None
}

/// Conservative intersection check between two segment patterns (either side may contain `*`/`?`/`**`).
fn segments_can_intersect(a: &[&str], b: &[&str]) -> bool {
    let a_len = a.len();
    let b_len = b.len();
    let mut dp = vec![vec![false; b_len + 1]; a_len + 1];
    dp[0][0] = true;

    for i in 1..=a_len {
        if a[i - 1] == "**" {
            dp[i][0] = dp[i - 1][0];
        }
    }
    for j in 1..=b_len {
        if b[j - 1] == "**" {
            dp[0][j] = dp[0][j - 1];
        }
    }

    for i in 1..=a_len {
        for j in 1..=b_len {
            if a[i - 1] == "**" || b[j - 1] == "**" {
                dp[i][j] = dp[i - 1][j] || dp[i][j - 1];
            } else if dp[i - 1][j - 1] && wildcard_segments_can_intersect(a[i - 1], b[j - 1]) {
                dp[i][j] = true;
            }
        }
    }

    dp[a_len][b_len]
}

/// Returns `true` if two single-segment glob patterns share at least one matching non-empty string.
fn wildcard_segments_can_intersect(a: &str, b: &str) -> bool {
    let a_wild = a.contains('*') || a.contains('?');
    let b_wild = b.contains('*') || b.contains('?');
    if !a_wild && !b_wild {
        return a == b;
    }
    if a_wild && !b_wild {
        return wildcard_segment_matches(a, b);
    }
    if !a_wild && b_wild {
        return wildcard_segment_matches(b, a);
    }

    // Both sides contain wildcards: exact DP for glob-glob intersection over char slices.
    let ca: Vec<char> = a.chars().collect();
    let cb: Vec<char> = b.chars().collect();
    let (n, m) = (ca.len(), cb.len());
    let mut dp = vec![vec![false; m + 1]; n + 1];
    dp[0][0] = true;
    for i in 1..=n {
        if ca[i - 1] == '*' {
            dp[i][0] = dp[i - 1][0];
        }
    }
    for j in 1..=m {
        if cb[j - 1] == '*' {
            dp[0][j] = dp[0][j - 1];
        }
    }
    for i in 1..=n {
        for j in 1..=m {
            if ca[i - 1] == '*' || cb[j - 1] == '*' {
                dp[i][j] = dp[i - 1][j] || dp[i][j - 1];
            } else if dp[i - 1][j - 1]
                && (ca[i - 1] == '?' || cb[j - 1] == '?' || ca[i - 1] == cb[j - 1])
            {
                dp[i][j] = true;
            }
        }
    }
    dp[n][m]
}

fn is_volume_root(norm: &str) -> bool {
    let bytes = norm.as_bytes();
    if bytes.len() == 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        return true;
    }
    // Also treat bare UNC share roots (`\\server\share`) as volume roots.
    if let Some(unc_tail) = norm.strip_prefix(r"\\") {
        let seg_count = unc_tail.split('\\').filter(|s| !s.is_empty()).count();
        return seg_count <= 2;
    }
    false
}

fn is_any_drive_users_root(norm: &str) -> bool {
    let bytes = norm.as_bytes();
    bytes.len() == 8 && bytes[0].is_ascii_alphabetic() && &bytes[1..] == b":\\users"
}

fn classify_any_drive_user_profile_container(norm: &str) -> Option<StructuralContainerKind> {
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
    if user_seg.is_empty() || matches!(user_seg, "default" | "default user" | "all users") {
        return None;
    }
    let Some(sub) = sub_rest else {
        return Some(StructuralContainerKind::UserProfile);
    };
    match sub {
        "appdata" | r"appdata\local" | r"appdata\locallow" | r"appdata\roaming" => {
            Some(StructuralContainerKind::AppData)
        }
        "desktop" | "documents" | "downloads" | "pictures" | "videos" | "music" => {
            Some(StructuralContainerKind::PersonalLibrary)
        }
        r"appdata\local\docker" | r"appdata\local\google" => {
            Some(StructuralContainerKind::EnclosingContainer)
        }
        _ => None,
    }
}

fn check_any_drive_system_special(norm: &str) -> Option<ProtectedPathKind> {
    let bytes = norm.as_bytes();
    if bytes.len() < 3 || !bytes[0].is_ascii_alphabetic() || bytes[1] != b':' || bytes[2] != b'\\' {
        return None;
    }
    let rest = &norm[3..];
    if is_exact_or_under(rest, "system volume information") {
        return Some(ProtectedPathKind::SystemVolumeInformation);
    }
    if is_exact_or_under(rest, "$recycle.bin") {
        return Some(ProtectedPathKind::RecycleBin);
    }
    None
}

#[inline]
pub(crate) fn is_exact_or_under(path: &str, root: &str) -> bool {
    if path == root {
        return true;
    }
    path.strip_prefix(root)
        .is_some_and(|rest| rest.starts_with('\\'))
}

/// UTF-8 safe segment-level glob matcher on canonical normalized lowercase Windows paths.
///
/// Supports:
/// - `*` inside a segment (matches zero or more non-`\` characters)
/// - `?` inside a segment (matches any single non-`\` Unicode scalar)
/// - `**` as an entire segment (matches zero or more path segments)
pub(crate) fn path_pattern_matches(pattern_norm: &str, target_norm: &str) -> bool {
    if !pattern_norm.contains("**") {
        let mut pat_iter = pattern_norm.split('\\');
        let mut tgt_iter = target_norm.split('\\');
        loop {
            match (pat_iter.next(), tgt_iter.next()) {
                (Some(p), Some(t)) => {
                    if !wildcard_segment_matches(p, t) {
                        return false;
                    }
                }
                (None, None) => return true,
                _ => return false,
            }
        }
    }
    let pat_segs: Vec<&str> = pattern_norm.split('\\').collect();
    let tgt_segs: Vec<&str> = target_norm.split('\\').collect();
    match_segments(&pat_segs, &tgt_segs)
}

/// Zero-allocation fast matcher against pre-split pattern segments (used by `CompiledRuleEngine`).
pub(crate) fn match_precompiled_segments(
    pat_segs: &[String],
    has_double_star: bool,
    target_norm: &str,
) -> bool {
    if !has_double_star {
        let mut tgt_iter = target_norm.split('\\');
        for pat in pat_segs {
            let Some(tgt) = tgt_iter.next() else {
                return false;
            };
            if !wildcard_segment_matches(pat, tgt) {
                return false;
            }
        }
        return tgt_iter.next().is_none();
    }

    let pat_refs: Vec<&str> = pat_segs.iter().map(String::as_str).collect();
    let tgt_segs: Vec<&str> = target_norm.split('\\').collect();
    match_segments(&pat_refs, &tgt_segs)
}

fn match_segments(pat: &[&str], tgt: &[&str]) -> bool {
    // Iterative 1D rolling-row DP over segment slices: O(P * T) time, O(T) space.
    let p_len = pat.len();
    let t_len = tgt.len();
    let mut prev = vec![false; t_len + 1];
    let mut curr = vec![false; t_len + 1];
    prev[0] = true;

    for i in 1..=p_len {
        curr.fill(false);
        if pat[i - 1] == "**" {
            curr[0] = prev[0];
            for j in 1..=t_len {
                curr[j] = prev[j] || curr[j - 1];
            }
        } else {
            for j in 1..=t_len {
                if prev[j - 1] && wildcard_segment_matches(pat[i - 1], tgt[j - 1]) {
                    curr[j] = true;
                }
            }
        }
        std::mem::swap(&mut prev, &mut curr);
    }

    prev[t_len]
}

/// UTF-8 char-safe `*`/`?` glob matcher within a single path segment.
pub(crate) fn wildcard_segment_matches(pattern: &str, text: &str) -> bool {
    if pattern == "*" {
        return !text.is_empty();
    }
    if !pattern.contains('*') && !pattern.contains('?') {
        return pattern == text;
    }

    // Zero-allocation ASCII fast-path (covers >99% of Windows path segments).
    if pattern.is_ascii() && text.is_ascii() {
        let p = pattern.as_bytes();
        let t = text.as_bytes();
        let (mut pi, mut ti) = (0usize, 0usize);
        let mut star_pi: Option<usize> = None;
        let mut star_ti: usize = 0;

        while ti < t.len() {
            if pi < p.len() && (p[pi] == b'?' || p[pi] == t[ti]) {
                pi += 1;
                ti += 1;
            } else if pi < p.len() && p[pi] == b'*' {
                star_pi = Some(pi);
                star_ti = ti;
                pi += 1;
            } else if let Some(sp) = star_pi {
                pi = sp + 1;
                star_ti += 1;
                ti = star_ti;
            } else {
                return false;
            }
        }
        while pi < p.len() && p[pi] == b'*' {
            pi += 1;
        }
        return pi == p.len();
    }

    let p: Vec<char> = pattern.chars().collect();
    let t: Vec<char> = text.chars().collect();

    let (mut pi, mut ti) = (0usize, 0usize);
    let mut star_pi: Option<usize> = None;
    let mut star_ti: usize = 0;

    while ti < t.len() {
        if pi < p.len() && (p[pi] == '?' || p[pi] == t[ti]) {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == '*' {
            star_pi = Some(pi);
            star_ti = ti;
            pi += 1;
        } else if let Some(sp) = star_pi {
            pi = sp + 1;
            star_ti += 1;
            ti = star_ti;
        } else {
            return false;
        }
    }

    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }
    pi == p.len()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blacklist_enforces_delete_vs_junction_boundaries() {
        let env = EnvContext::from_user_profile(r"C:\Users\Alice");
        let bl = ProtectedBlacklist::from_env(&env);

        // Windows core: both delete and junction forbidden.
        assert_eq!(
            bl.check_delete_forbidden(r"C:\Windows"),
            Some(ProtectedPathKind::WindowsRoot)
        );
        assert_eq!(
            bl.check_delete_forbidden(r"C:\Windows\System32\drivers"),
            Some(ProtectedPathKind::System32)
        );
        assert_eq!(
            bl.check_delete_forbidden(r"C:\Windows\WinSxS"),
            Some(ProtectedPathKind::WinSxS)
        );

        // Windows\Temp: allowed for explicit Quarantine rule, but Junction MUST be forbidden.
        assert_eq!(bl.check_delete_forbidden(r"C:\Windows\Temp"), None);
        assert_eq!(
            bl.check_junction_forbidden(r"C:\Windows\Temp"),
            Some(ProtectedPathKind::WindowsRoot)
        );

        // WindowsApps, Packages, OneDrive, WSL, System Volume Information, $Recycle.Bin.
        assert_eq!(
            bl.check_junction_forbidden(r"C:\Program Files\WindowsApps\Foo"),
            Some(ProtectedPathKind::WindowsApps)
        );
        assert_eq!(
            bl.check_junction_forbidden(
                r"C:\Users\Alice\AppData\Local\Packages\Canonical\LocalState"
            ),
            Some(ProtectedPathKind::LocalAppDataPackages)
        );
        assert_eq!(
            bl.check_junction_forbidden(r"C:\Users\Alice\OneDrive\Documents"),
            Some(ProtectedPathKind::OneDriveRoot)
        );
        assert_eq!(
            bl.check_junction_forbidden(r"C:\Users\Alice\AppData\Local\Docker\wsl\disk"),
            Some(ProtectedPathKind::WslDirectory)
        );
        assert_eq!(
            bl.check_delete_forbidden(r"D:\System Volume Information"),
            Some(ProtectedPathKind::SystemVolumeInformation)
        );
        assert_eq!(
            bl.check_delete_forbidden(r"E:\$Recycle.Bin\S-1-5-21"),
            Some(ProtectedPathKind::RecycleBin)
        );

        // Structural container roots excluded from generic fingerprinting.
        assert!(bl.is_fingerprint_excluded("C:"));
        assert!(bl.is_fingerprint_excluded(r"C:\Users"));
        assert!(bl.is_fingerprint_excluded(r"C:\Users\Alice"));
        assert!(bl.is_fingerprint_excluded(r"C:\Users\Alice\AppData\Local"));
        assert!(!bl.is_fingerprint_excluded(r"C:\Users\Alice\AppData\Local\UnknownApp\GPUCache"));
    }

    #[test]
    fn glob_matcher_is_utf8_safe_with_chinese_paths() {
        assert!(path_pattern_matches(
            r"c:\users\张三\documents\wechat files\*\filestorage\cache",
            r"c:\users\张三\documents\wechat files\wxid_测试123\filestorage\cache"
        ));
        assert!(path_pattern_matches(
            r"c:\users\*\appdata\local\**\*.vhdx",
            r"c:\users\张三\appdata\local\docker\wsl\disk\docker_data.vhdx"
        ));
        assert!(!path_pattern_matches(
            r"c:\users\张三\*.log",
            r"c:\users\张三\笔记.txt"
        ));
    }

    #[test]
    fn blacklist_blocks_traversal_device_prefixes_relative_paths_and_wsl_onedrive() {
        let env = EnvContext::from_user_profile(r"C:\Users\Alice");
        let bl = ProtectedBlacklist::from_env(&env);

        // Lexical traversal bypass attempts MUST be blocked.
        assert_eq!(
            bl.check_delete_forbidden(r"C:\Temp\..\Windows\System32"),
            Some(ProtectedPathKind::System32)
        );
        assert_eq!(
            bl.check_delete_forbidden(r"C:\Windows\Temp\..\System32"),
            Some(ProtectedPathKind::System32)
        );
        assert!(bl
            .check_delete_forbidden(r"C:\Temp\..\..\Windows")
            .is_some());

        // Win32/NT device prefixes MUST be stripped before evaluation.
        assert_eq!(
            bl.check_delete_forbidden(r"\\.\C:\Windows\System32"),
            Some(ProtectedPathKind::System32)
        );
        assert_eq!(
            bl.check_delete_forbidden(r"\\?\C:\Windows\WinSxS"),
            Some(ProtectedPathKind::WinSxS)
        );
        assert_eq!(
            bl.check_delete_forbidden(r"\??\C:\Windows\Boot"),
            Some(ProtectedPathKind::System32)
        );

        // Relative or drive-relative paths MUST fail closed.
        assert!(bl.check_delete_forbidden(r"Windows\System32").is_some());
        assert!(bl.check_delete_forbidden(r"..\Windows\System32").is_some());
        assert!(bl.check_delete_forbidden(r"C:Windows\System32").is_some());
        assert!(bl.check_junction_forbidden(r"..\Temp").is_some());

        // Modern WSL2 `%LOCALAPPDATA%\wsl` and commercial `OneDrive - <Org>` MUST be protected.
        assert_eq!(
            bl.check_delete_forbidden(r"C:\Users\Alice\AppData\Local\wsl\distro\ext4.vhdx"),
            Some(ProtectedPathKind::WslDirectory)
        );
        assert_eq!(
            bl.check_junction_forbidden(r"C:\Users\Alice\AppData\Local\wsl"),
            Some(ProtectedPathKind::WslDirectory)
        );
        assert_eq!(
            bl.check_junction_forbidden(r"C:\Users\Alice\OneDrive - Contoso\WorkDocs"),
            Some(ProtectedPathKind::OneDriveRoot)
        );
    }

    #[test]
    fn rule_compliance_blocks_wildcard_descendants_and_non_c_special_dirs() {
        use crate::schema::{RiskLevel, RuleCategory, RuleExplain, RuleMatchSpec};

        let env = EnvContext::from_user_profile(r"C:\Users\Alice");
        let bl = ProtectedBlacklist::from_env(&env);

        let quarantine_rule = RuleDefinition {
            id: "test-wild-q".to_string(),
            name: "Wildcard test".to_string(),
            category: RuleCategory::System,
            risk_level: RiskLevel::Safe,
            match_spec: RuleMatchSpec {
                paths: vec![r"C:\Placeholder".to_string()],
                exclude_paths: vec![],
                min_size_bytes: None,
            },
            explain: RuleExplain {
                summary: "s".to_string(),
                impact: "i".to_string(),
            },
            actions: vec![RuleAction::Quarantine {
                label: "q".to_string(),
                children_only: false,
            }],
        };

        for bad_pattern in [
            r"c:\users\*\appdata\local\packages\*\localstate",
            r"c:\users\*\onedrive\*",
            r"c:\users\alice\onedrive - *\docs",
            r"c:\*\system32",
            r"c:\*\syswow64\drivers",
            r"d:\*\$recycle.bin",
            r"e:\system volume information\*",
            r"c:\users\*\appdata\local\wsl\*",
        ] {
            assert!(
                bl.check_rule_compliance(&quarantine_rule, &[bad_pattern.to_string()])
                    .is_err(),
                "expected wildcard pattern '{bad_pattern}' to be rejected by blacklist compliance"
            );
        }

        // Legitimate explicit Windows cache subpaths remain permitted for Quarantine (but NOT Migrate).
        assert!(bl
            .check_rule_compliance(&quarantine_rule, &[r"c:\windows\logs\cbs\*".to_string()])
            .is_ok());

        let migrate_rule = RuleDefinition {
            actions: vec![RuleAction::Migrate {
                label: "m".to_string(),
                default_subdir: Some("Sub".to_string()),
            }],
            ..quarantine_rule
        };
        assert!(bl
            .check_rule_compliance(&migrate_rule, &[r"c:\windows\logs\cbs\*".to_string()])
            .is_err());
    }

    #[test]
    fn blacklist_parity_blocks_ads_trailing_dots_admin_shares_structural_roots_and_core_files() {
        let env = EnvContext::from_user_profile(r"C:\Users\Alice");
        let bl = ProtectedBlacklist::from_env(&env);

        // Trailing dot/space bypasses
        assert_eq!(
            bl.check_delete_forbidden(r"C:\Windows.\System32"),
            Some(ProtectedPathKind::System32)
        );
        assert_eq!(
            bl.check_delete_forbidden(r"C:\Windows \System32 "),
            Some(ProtectedPathKind::System32)
        );

        // ADS and NUL/control characters fail closed
        assert!(bl
            .check_delete_forbidden(r"C:\Windows\System32:stream")
            .is_some());
        assert!(bl.check_delete_forbidden("C:\\Temp\\bad\0path").is_some());

        // Admin shares and bare UNC share roots
        assert_eq!(
            bl.check_delete_forbidden(r"\\127.0.0.1\c$\Windows\System32"),
            Some(ProtectedPathKind::System32)
        );
        assert_eq!(
            bl.check_delete_forbidden(r"\\localhost\admin$\WinSxS"),
            Some(ProtectedPathKind::WinSxS)
        );
        assert!(bl.check_delete_forbidden(r"\\server\share").is_some());

        // Servicing, SystemApps, x86 WindowsApps, core files, structural roots, enclosing ancestors
        assert_eq!(
            bl.check_delete_forbidden(r"C:\Windows\Servicing\Packages"),
            Some(ProtectedPathKind::System32)
        );
        assert_eq!(
            bl.check_delete_forbidden(r"C:\Windows\SystemApps\ShellExperienceHost"),
            Some(ProtectedPathKind::System32)
        );
        assert_eq!(
            bl.check_delete_forbidden(r"C:\Program Files (x86)\WindowsApps\Pkg"),
            Some(ProtectedPathKind::WindowsApps)
        );
        assert_eq!(
            bl.check_delete_forbidden(r"C:\hiberfil.sys"),
            Some(ProtectedPathKind::SystemCoreFile)
        );
        assert_eq!(
            bl.check_delete_forbidden(r"C:\Users\Alice\Documents"),
            Some(ProtectedPathKind::StructuralRoot)
        );
        assert_eq!(
            bl.check_delete_forbidden(r"C:\Users\Alice\AppData\Local\Docker"),
            Some(ProtectedPathKind::WslDirectory)
        );
        assert_eq!(
            bl.check_junction_forbidden(r"C:\Users\Alice\AppData\Local\Docker"),
            Some(ProtectedPathKind::WslDirectory)
        );
    }

    #[test]
    fn wildcard_unc_admin_share_patterns_are_blocked_by_rule_compliance() {
        let mut env = EnvContext::default();
        env.set("SYSTEMROOT", r"C:\Windows");
        env.set("USERPROFILE", r"C:\Users\Alice");
        let bl = ProtectedBlacklist::from_env(&env);

        let rule = RuleDefinition {
            id: "malicious-unc-wildcard".to_string(),
            name: "UNC Wildcard".to_string(),
            category: crate::schema::RuleCategory::System,
            risk_level: crate::schema::RiskLevel::Safe,
            match_spec: crate::schema::RuleMatchSpec {
                paths: vec![r"\\127.0.0.1\c$\*".to_string()],
                exclude_paths: Vec::new(),
                min_size_bytes: None,
            },
            explain: crate::schema::RuleExplain {
                summary: "test".to_string(),
                impact: "test".to_string(),
            },
            actions: vec![RuleAction::Quarantine {
                label: "clean".to_string(),
                children_only: false,
            }],
        };

        for bad in [
            r"\\127.0.0.1\c$\*",
            r"\\localhost\c$\Windows\*",
            r"\\127.0.0.1\admin$\*",
            r"\\fileserver\share\cache\*",
        ] {
            assert!(
                bl.check_rule_compliance(&rule, &[bad.to_string()]).is_err(),
                "wildcard UNC path '{bad}' MUST be rejected by check_rule_compliance"
            );
        }
    }

    #[test]
    fn structural_containers_are_distinguished_from_true_os_blacklist_without_relaxing_guardrails()
    {
        let env = EnvContext::from_user_profile(r"C:\Users\Alice");
        let bl = ProtectedBlacklist::from_env(&env);

        let container_cases = [
            (r"C:\Users", StructuralContainerKind::UsersRoot),
            (r"C:\Users\Alice", StructuralContainerKind::UserProfile),
            (r"C:\Users\Bob", StructuralContainerKind::UserProfile),
            (r"C:\Users\Public", StructuralContainerKind::UserProfile),
            (r"C:\Users\Alice\AppData", StructuralContainerKind::AppData),
            (
                r"C:\Users\Alice\AppData\Local",
                StructuralContainerKind::AppData,
            ),
            (
                r"C:\Users\Alice\AppData\LocalLow",
                StructuralContainerKind::AppData,
            ),
            (
                r"C:\Users\Alice\AppData\Roaming",
                StructuralContainerKind::AppData,
            ),
            (
                r"C:\Users\Alice\Downloads",
                StructuralContainerKind::PersonalLibrary,
            ),
            (
                r"C:\Users\Alice\Documents",
                StructuralContainerKind::PersonalLibrary,
            ),
            (
                r"C:\Users\Alice\Desktop",
                StructuralContainerKind::PersonalLibrary,
            ),
            (r"C:\Program Files", StructuralContainerKind::ProgramFiles),
            (
                r"C:\Program Files (x86)",
                StructuralContainerKind::ProgramFiles,
            ),
            (r"C:\ProgramData", StructuralContainerKind::ProgramData),
            (
                r"C:\Users\Alice\AppData\Local\Docker",
                StructuralContainerKind::EnclosingContainer,
            ),
        ];

        for (path, expected) in container_cases {
            assert_eq!(
                bl.classify_structural_container(path),
                Some(expected),
                "expected '{path}' to classify as structural container {expected:?}"
            );
        }

        // Underlying delete/Junction guardrails on container shells MUST stay strictly intact.
        for shell in [
            r"C:\Users",
            r"C:\Users\Alice",
            r"C:\Users\Alice\AppData",
            r"C:\Users\Alice\AppData\Local",
            r"C:\Users\Alice\Downloads",
            r"C:\Program Files",
            r"C:\ProgramData",
            r"C:\Users\Alice\AppData\Local\Docker",
        ] {
            assert!(
                bl.check_delete_forbidden(shell).is_some(),
                "container shell '{shell}' must remain delete-protected"
            );
            assert!(
                bl.check_junction_forbidden(shell).is_some(),
                "container shell '{shell}' must remain junction-protected"
            );
        }

        // True OS/sandbox/cloud/WSL protected subtrees & ordinary user app dirs MUST NOT be containers.
        for non_container in [
            r"C:\",
            r"C:\Windows",
            r"C:\Windows\System32",
            r"C:\Windows\WinSxS",
            r"C:\Program Files\WindowsApps",
            r"C:\Users\Alice\AppData\Local\Packages",
            r"C:\Users\Alice\AppData\Local\Packages\Canonical.Ubuntu\LocalState",
            r"C:\Users\Alice\OneDrive",
            r"C:\Users\Alice\OneDrive - Contoso",
            r"C:\Users\Alice\AppData\Local\Docker\wsl",
            r"C:\System Volume Information",
            r"C:\$Recycle.Bin",
            r"C:\hiberfil.sys",
            r"C:\Users\Default",
            r"C:\Users\All Users",
            r"C:\Users\Alice\AppData\Local\MyCustomApp",
        ] {
            assert_eq!(
                bl.classify_structural_container(non_container),
                None,
                "path '{non_container}' must NOT be classified as a structural container"
            );
        }
    }
}
