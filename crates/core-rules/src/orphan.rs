use std::collections::HashSet;
use std::time::{SystemTime, UNIX_EPOCH};

use core_mft::{DirectoryTree, NodeId, TreeNode};
use core_protocol::normalize_path_for_hash;
use serde::{Deserialize, Serialize};

use crate::blacklist::ProtectedBlacklist;
use crate::env::EnvContext;
use crate::inventory::{
    split_package_family_name, InstalledSoftwareIndex, InstalledSoftwareInventory,
};
use crate::schema::{RiskLevel, RuleAction, RuleCategory, RuleExplain};

/// Default minimum directory size before flagging an orphan leftover (5 MiB).
pub const DEFAULT_ORPHAN_MIN_BYTES: u64 = 5 * 1024 * 1024;
/// Default minimum inactivity age in days before flagging a non-Appx folder as an orphan (30 days).
pub const DEFAULT_ORPHAN_MIN_STALE_DAYS: u32 = 30;
/// Inactivity age threshold (days) that upgrades a data-only orphan to `High` confidence.
pub const DEFAULT_ORPHAN_HIGH_CONFIDENCE_DAYS: u32 = 90;

const MS_PER_DAY: i64 = 86_400_000;

/// Top-level Windows application container where an orphan leftover was found.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OrphanContainerKind {
    LocalAppData,
    RoamingAppData,
    LocalLowAppData,
    ProgramData,
    ProgramFiles,
    ProgramFilesX86,
    /// `%LOCALAPPDATA%\Packages\<PackageFamilyName>` — strictly protected against direct delete/Junction.
    AppxPackages,
}

impl OrphanContainerKind {
    /// Human-readable Chinese label for the container.
    pub const fn display_label(self) -> &'static str {
        match self {
            Self::LocalAppData => "AppData\\Local",
            Self::RoamingAppData => "AppData\\Roaming",
            Self::LocalLowAppData => "AppData\\LocalLow",
            Self::ProgramData => "ProgramData",
            Self::ProgramFiles => "Program Files",
            Self::ProgramFilesX86 => "Program Files (x86)",
            Self::AppxPackages => "AppData\\Local\\Packages (Appx 容器)",
        }
    }
}

/// Confidence level assigned to an orphan leftover candidate.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OrphanConfidence {
    /// Unmatched stale directory in a standard app container; recommend human review before purge.
    Medium,
    /// Strong deterministic signal (missing Appx PackageFamilyName, or long-stale non-executable leftover).
    High,
}

/// Configurable thresholds and safety switches for orphan leftover detection.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct OrphanConfig {
    /// Minimum allocated/effective bytes required before reporting an orphan leftover.
    pub min_size_bytes: u64,
    /// Minimum days since last subtree modification for non-Appx containers.
    pub min_stale_days: u32,
    /// Age threshold (days) for elevating a non-executable orphan to `High` confidence.
    pub high_confidence_stale_days: u32,
    /// Whether to cross-check `%LOCALAPPDATA%\Packages\<PackageFamilyName>` against installed Appx packages.
    /// (Protected container: only emits non-destructive advisory guidance, never `Quarantine` or `Migrate`.)
    pub check_appx_packages: bool,
    /// In `Program Files` / `Program Files (x86)`, skip folders that still contain `.exe` binaries
    /// so portable apps without Uninstall entries are not falsely flagged.
    pub skip_program_files_with_executables: bool,
    /// If `true`, allow flagging directories whose subtree has no recorded modification timestamp (`0`).
    /// Defaults to `false` for safety on partial synthetic trees.
    pub allow_unknown_mtime: bool,
    /// Optional reference wall-clock time (Unix epoch ms) for deterministic tests.
    pub now_unix_ms: Option<i64>,
}

impl Default for OrphanConfig {
    fn default() -> Self {
        Self {
            min_size_bytes: DEFAULT_ORPHAN_MIN_BYTES,
            min_stale_days: DEFAULT_ORPHAN_MIN_STALE_DAYS,
            high_confidence_stale_days: DEFAULT_ORPHAN_HIGH_CONFIDENCE_DAYS,
            check_appx_packages: true,
            skip_program_files_with_executables: true,
            allow_unknown_mtime: false,
            now_unix_ms: None,
        }
    }
}

/// Transparent diagnostic evidence explaining why a directory was classified as an orphan leftover.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OrphanEvidence {
    pub container: OrphanContainerKind,
    pub app_folder_name: String,
    pub confidence: OrphanConfidence,
    /// Subtree latest modification time in Unix epoch milliseconds (`0` if unavailable).
    pub last_modified_ms: i64,
    /// Whole days elapsed since `last_modified_ms` (`None` if timestamp unavailable).
    pub days_since_modified: Option<u32>,
    pub file_count: u64,
    pub allocated_bytes: u64,
    pub has_executables: bool,
    pub checked_uninstall_count: usize,
    pub checked_appx_count: usize,
    pub reason: String,
}

/// Single detected orphan leftover directory produced by Layer 1 Uninstall/Appx cross-checking.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OrphanMatch {
    pub node_id: NodeId,
    pub path: String,
    pub category: RuleCategory,
    pub risk_level: RiskLevel,
    pub name: String,
    pub explain: RuleExplain,
    pub actions: Vec<RuleAction>,
    pub evidence: OrphanEvidence,
}

#[derive(Debug, Clone, Copy, Default)]
struct SubtreeActivity {
    latest_modified_ms: i64,
    effective_bytes: u64,
    has_executables: bool,
    has_sensitive_data: bool,
}

/// Detects suspected orphan leftover directories across standard Windows application containers
/// by cross-checking `tree` against `inventory` (Win32 Uninstall hives + Appx packages).
///
/// Safety guarantees:
/// - Skips any node present in `excluded_nodes` (e.g., already claimed by curated YAML rules or
///   generic structural fingerprints).
/// - Skips built-in Windows, runtime, GPU driver, and developer tool containers to minimize false
///   positives.
/// - Respects [`ProtectedBlacklist`]: never emits `Quarantine` or `Migrate` on protected paths
///   (Appx orphans under `%LOCALAPPDATA%\Packages` emit advisory `NativeMove` guidance only).
/// - Refuses to run when `inventory` is empty so an inaccessible registry cannot flag every app.
pub fn detect_orphan_leftovers(
    tree: &DirectoryTree,
    env: &EnvContext,
    blacklist: &ProtectedBlacklist,
    inventory: &InstalledSoftwareInventory,
    config: &OrphanConfig,
    excluded_nodes: Option<&HashSet<NodeId>>,
) -> Vec<OrphanMatch> {
    if tree.is_empty() || inventory.is_empty() {
        return Vec::new();
    }

    let index = InstalledSoftwareIndex::build(inventory);
    let now_ms = config.now_unix_ms.unwrap_or_else(current_unix_ms);
    let containers = resolve_candidate_containers(env, config.check_appx_packages);
    if containers.is_empty() {
        return Vec::new();
    }

    // Locate which container roots actually exist in this `DirectoryTree`.
    let mut located_containers: Vec<(OrphanContainerKind, NodeId)> = Vec::new();
    for (kind, container_path) in containers {
        if let Some(container_id) = tree.find_by_path(&container_path) {
            if tree.get(container_id).is_some_and(|n| n.is_dir) {
                located_containers.push((kind, container_id));
            }
        }
    }
    if located_containers.is_empty() {
        return Vec::new();
    }

    // Compute O(N) bottom-up subtree activity (latest mtime, effective bytes, executable presence).
    let activity = compute_subtree_activity(tree);

    let eval_ctx = OrphanEvalCtx {
        now_ms,
        index: &index,
        config,
    };

    let mut matches = Vec::new();
    let mut visited_nodes: HashSet<NodeId> = HashSet::new();

    for (container_kind, container_id) in located_containers {
        for child_id in tree.children(container_id) {
            if !visited_nodes.insert(child_id) {
                continue;
            }
            if excluded_nodes.is_some_and(|ex| ex.contains(&child_id)) {
                continue;
            }

            let Some(node) = tree.get(child_id) else {
                continue;
            };
            if !node.is_dir || node.is_meta || node.is_name_surrogate_reparse() {
                continue;
            }

            let act = activity[child_id.index()];
            let size_bytes = node.allocated_bytes.max(act.effective_bytes);
            if size_bytes < config.min_size_bytes {
                continue;
            }

            let full_path = tree.full_path(child_id);
            let norm_path = normalize_path_for_hash(&full_path);

            let candidate = OrphanCandidate {
                container: container_kind,
                node_id: child_id,
                node,
                full_path: &full_path,
                norm_path: &norm_path,
                size_bytes,
                act,
            };

            match container_kind {
                OrphanContainerKind::AppxPackages => {
                    if let Some(m) = evaluate_appx_orphan(&candidate, &eval_ctx) {
                        matches.push(m);
                    }
                }
                _ => {
                    // Hard safety gate: never emit destructive orphan match on any protected path.
                    if blacklist.check_delete_forbidden(&norm_path).is_some()
                        || blacklist.is_fingerprint_excluded(&norm_path)
                    {
                        continue;
                    }
                    if let Some(m) = evaluate_standard_orphan(&candidate, &eval_ctx) {
                        matches.push(m);
                    }
                }
            }
        }
    }

    // Deterministic output ordering: largest bytes first, then path ASC.
    matches.sort_by(|a, b| {
        b.evidence
            .allocated_bytes
            .cmp(&a.evidence.allocated_bytes)
            .then_with(|| a.path.to_lowercase().cmp(&b.path.to_lowercase()))
    });

    matches
}

struct OrphanEvalCtx<'a> {
    now_ms: i64,
    index: &'a InstalledSoftwareIndex,
    config: &'a OrphanConfig,
}

struct OrphanCandidate<'a> {
    container: OrphanContainerKind,
    node_id: NodeId,
    node: &'a TreeNode,
    full_path: &'a str,
    norm_path: &'a str,
    size_bytes: u64,
    act: SubtreeActivity,
}

fn evaluate_standard_orphan(
    cand: &OrphanCandidate<'_>,
    ctx: &OrphanEvalCtx<'_>,
) -> Option<OrphanMatch> {
    let container = cand.container;
    let node_id = cand.node_id;
    let node = cand.node;
    let full_path = cand.full_path;
    let norm_path = cand.norm_path;
    let size_bytes = cand.size_bytes;
    let act = cand.act;
    let now_ms = ctx.now_ms;
    let index = ctx.index;
    let config = ctx.config;
    // 0. Guard against empty Win32 Uninstall inventory (e.g. registry read failure while Inbox
    //    Appx entries remain non-empty) so installed Win32 apps are never mass-flagged as orphans.
    if index.uninstall_count() == 0 {
        return None;
    }

    // 1. Ignore built-in OS, driver, runtime, and common developer containers.
    if is_builtin_or_runtime_app_dir(&node.name) {
        return None;
    }

    // 2. Skip Program Files directories that still carry `.exe` binaries (portable app guard).
    if matches!(
        container,
        OrphanContainerKind::ProgramFiles | OrphanContainerKind::ProgramFilesX86
    ) && config.skip_program_files_with_executables
        && act.has_executables
    {
        return None;
    }

    // 3. Cross-check against installed Win32 Uninstall paths & names and Appx packages.
    if index.matches_installed_path(norm_path) || index.matches_installed_name(&node.name) {
        return None;
    }

    // 4. Require staleness unless `min_stale_days == 0`.
    let days_since = compute_days_since(act.latest_modified_ms, now_ms);
    match days_since {
        Some(days) if days < config.min_stale_days => return None,
        None if config.min_stale_days > 0 && !config.allow_unknown_mtime => return None,
        _ => {}
    }

    let confidence = match days_since {
        Some(days)
            if days >= config.high_confidence_stale_days
                && !act.has_executables
                && !act.has_sensitive_data =>
        {
            OrphanConfidence::High
        }
        _ => OrphanConfidence::Medium,
    };

    let age_text = match days_since {
        Some(days) => format!("最近修改距今 {days} 天"),
        None => "未能获取最近修改时间".to_string(),
    };
    let exe_note = if act.has_executables {
        "目录内仍含可执行文件（可能是绿色便携软件，清理前请确认）"
    } else if act.has_sensitive_data {
        "目录内包含疑似配置/数据库/凭据/密钥/存档或用户文档（已保守降级并排除出 🟢 批量清理）"
    } else {
        "目录内不含可执行程序，仅余数据/配置/缓存文件"
    };

    let reason = format!(
        "在 {} 下发现目录 '{}'，未命中本机 {} 条卸载记录与 {} 个 Appx 包，且{}；{}。",
        container.display_label(),
        node.name,
        index.uninstall_count(),
        index.appx_count(),
        age_text,
        exe_note
    );

    // Only High-confidence orphans (no `.exe` and stale >= high_confidence_stale_days) qualify
    // for 🟢 RiskLevel::Safe batch cleanup; Medium-confidence or `.exe`-bearing folders are kept
    // out of batch 🟢 cleanup so portable tools are never swept automatically.
    let (risk_level, impact_note) = if confidence == OrphanConfidence::High {
        (
            RiskLevel::Safe,
            "建议先移入隔离区观察 7 天确认无依赖后再手动清空；可随时一键原位恢复。",
        )
    } else {
        (
            RiskLevel::Migrate,
            "置信度为中等（目录含可执行文件或距上次修改未满高置信门槛），已自动排除出 🟢 批量清理；请人工核实非绿色便携软件后再单点隔离观察。",
        )
    };

    Some(OrphanMatch {
        node_id,
        path: full_path.to_string(),
        category: RuleCategory::Orphan,
        risk_level,
        name: format!("疑似已卸载软件残留：{}", node.name),
        explain: RuleExplain {
            summary: reason.clone(),
            impact: impact_note.to_string(),
        },
        actions: vec![RuleAction::Quarantine {
            label: "移入隔离区观察（7天可原位恢复）".to_string(),
            children_only: false,
        }],
        evidence: OrphanEvidence {
            container,
            app_folder_name: node.name.clone(),
            confidence,
            last_modified_ms: act.latest_modified_ms,
            days_since_modified: days_since,
            file_count: node.file_count,
            allocated_bytes: size_bytes,
            has_executables: act.has_executables,
            checked_uninstall_count: index.uninstall_count(),
            checked_appx_count: index.appx_count(),
            reason,
        },
    })
}

fn evaluate_appx_orphan(
    cand: &OrphanCandidate<'_>,
    ctx: &OrphanEvalCtx<'_>,
) -> Option<OrphanMatch> {
    let node_id = cand.node_id;
    let node = cand.node;
    let full_path = cand.full_path;
    let size_bytes = cand.size_bytes;
    let act = cand.act;
    let now_ms = ctx.now_ms;
    let index = ctx.index;
    let config = ctx.config;
    // Only inspect genuine Appx PackageFamilyName folders (`<Name>_<13-char-publisher-id>`).
    let (pkg_name, _publisher_id) = split_package_family_name(&node.name)?;

    // Never flag core Windows inbox / Shell / AAD / Store system package containers.
    if is_system_appx_package_name(pkg_name) {
        return None;
    }

    // Need at least one Appx package in inventory to trust absence checks.
    if index.appx_count() == 0 {
        return None;
    }

    if index.is_appx_family_installed(&node.name) {
        return None;
    }

    let days_since = compute_days_since(act.latest_modified_ms, now_ms);
    if let Some(days) = days_since {
        // Guard against freshly-installing/updating Store apps (within 1 day).
        if config.min_stale_days > 0 && days == 0 {
            return None;
        }
    }

    let age_text = match days_since {
        Some(days) => format!("最近修改距今 {days} 天"),
        None => "修改时间未知".to_string(),
    };
    let reason = format!(
        "Appx 数据容器 '{}' 不在当前已安装的 {} 个 UWP/MSIX 应用清单中（{}）。",
        node.name,
        index.appx_count(),
        age_text
    );

    // Hard invariant (`AGENTS.md §3.5` & `ProtectedBlacklist`):
    // `%LOCALAPPDATA%\Packages` is strictly forbidden for direct `Quarantine` or `Migrate` (Junction).
    // Emit `RiskLevel::Command` with non-destructive guidance only.
    Some(OrphanMatch {
        node_id,
        path: full_path.to_string(),
        category: RuleCategory::Orphan,
        risk_level: RiskLevel::Command,
        name: format!("疑似已卸载 Store/Appx 应用残留：{}", pkg_name),
        explain: RuleExplain {
            summary: reason.clone(),
            impact: "该目录位于受保护的 Windows 应用容器（AppData\\Local\\Packages）内，DiskPulse 禁止对其直接删除或建 Junction；请在「Windows 设置 → 应用」中确认已卸载后按指引手动清理。".to_string(),
        },
        actions: vec![RuleAction::NativeMove {
            label: "查看受保护 Appx 残留核验指引".to_string(),
            guide: Some(format!(
                "请在 PowerShell 运行 Get-AppxPackage -Name '*{pkg_name}*' 确认该应用未为任何用户安装后，再通过系统设置或手动核验清理该目录。"
            )),
            template_id: None,
        }],
        evidence: OrphanEvidence {
            container: OrphanContainerKind::AppxPackages,
            app_folder_name: node.name.clone(),
            confidence: OrphanConfidence::High,
            last_modified_ms: act.latest_modified_ms,
            days_since_modified: days_since,
            file_count: node.file_count,
            allocated_bytes: size_bytes,
            has_executables: act.has_executables,
            checked_uninstall_count: index.uninstall_count(),
            checked_appx_count: index.appx_count(),
            reason,
        },
    })
}

fn resolve_candidate_containers(
    env: &EnvContext,
    check_appx_packages: bool,
) -> Vec<(OrphanContainerKind, String)> {
    let mut out = Vec::new();
    if let Some(local) = env.get("LOCALAPPDATA") {
        out.push((OrphanContainerKind::LocalAppData, local.to_string()));
        if check_appx_packages {
            out.push((
                OrphanContainerKind::AppxPackages,
                format!(r"{local}\Packages"),
            ));
        }
    }
    if let Some(roaming) = env.get("APPDATA") {
        out.push((OrphanContainerKind::RoamingAppData, roaming.to_string()));
    }
    if let Some(profile) = env.get("USERPROFILE") {
        out.push((
            OrphanContainerKind::LocalLowAppData,
            format!(r"{profile}\AppData\LocalLow"),
        ));
    }
    if let Some(program_data) = env.get("PROGRAMDATA") {
        out.push((OrphanContainerKind::ProgramData, program_data.to_string()));
    }
    if let Some(pf) = env.get("PROGRAMFILES") {
        out.push((OrphanContainerKind::ProgramFiles, pf.to_string()));
    }
    if let Some(pf86) = env.get("PROGRAMFILES(X86)") {
        out.push((OrphanContainerKind::ProgramFilesX86, pf86.to_string()));
    }
    out
}

fn compute_subtree_activity(tree: &DirectoryTree) -> Vec<SubtreeActivity> {
    let len = tree.len();
    let mut out = vec![SubtreeActivity::default(); len];
    if len == 0 {
        return out;
    }

    let order: Vec<NodeId> = tree.iter_preorder().map(|(id, _)| id).collect();
    for &id in order.iter().rev() {
        let Some(node) = tree.get(id) else {
            continue;
        };
        let mut acc = out[id.index()];
        if node.modified_time_ms > acc.latest_modified_ms {
            acc.latest_modified_ms = node.modified_time_ms;
        }
        if node.is_dir {
            if is_orphan_sensitive_dir_name(&node.name) {
                acc.has_sensitive_data = true;
            }
        } else {
            if !node.is_hardlink_duplicate && !node.is_cloud_placeholder {
                let bytes = if node.allocated_bytes > 0 {
                    node.allocated_bytes
                } else {
                    node.logical_bytes
                };
                acc.effective_bytes = acc.effective_bytes.saturating_add(bytes);
            }
            if is_executable_filename(&node.name) {
                acc.has_executables = true;
            }
            if is_orphan_sensitive_filename(&node.name) {
                acc.has_sensitive_data = true;
            }
        }
        out[id.index()] = acc;

        if let Some(parent_id) = node.parent {
            let p = &mut out[parent_id.index()];
            if acc.latest_modified_ms > p.latest_modified_ms {
                p.latest_modified_ms = acc.latest_modified_ms;
            }
            p.effective_bytes = p.effective_bytes.saturating_add(acc.effective_bytes);
            p.has_executables |= acc.has_executables;
            p.has_sensitive_data |= acc.has_sensitive_data;
        }
    }

    out
}

fn is_executable_filename(name: &str) -> bool {
    let Some((_, ext)) = name.rsplit_once('.') else {
        return false;
    };
    ext.eq_ignore_ascii_case("exe")
        || ext.eq_ignore_ascii_case("msi")
        || ext.eq_ignore_ascii_case("bat")
        || ext.eq_ignore_ascii_case("cmd")
}

/// Directory names strongly indicating user saves, credentials, IME lexicons, or VCS data that
/// must never be upgraded to 🟢 High-confidence batch cleanup as an orphan.
fn is_orphan_sensitive_dir_name(name: &str) -> bool {
    matches!(
        name.to_ascii_lowercase().as_str(),
        "saves"
            | "savedgames"
            | "saved"
            | "savegames"
            | "profiles"
            | "credentials"
            | "keystore"
            | "vault"
            | ".ssh"
            | ".gnupg"
            | ".git"
            | "lexicon"
            | "dicts"
            | "userdict"
            | "tdata"
            | "workspacestorage"
            | "local storage"
    )
}

/// File names / extensions indicating user configs, credentials, private keys, databases, game
/// saves, IME dictionaries, or user documents. When present, an orphan candidate is downgraded to
/// `OrphanConfidence::Medium` (`RiskLevel::Migrate`, excluded from 🟢 batch cleanup).
fn is_orphan_sensitive_filename(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    if matches!(
        lower.as_str(),
        "settings.json"
            | "config.json"
            | "preferences"
            | "secure preferences"
            | "login data"
            | "cookies"
            | "bookmarks"
            | "key4.db"
            | "logins.json"
            | "credentials"
            | "id_rsa"
            | "id_ed25519"
            | ".env"
    ) || lower.starts_with(".env.")
    {
        return true;
    }

    let Some((_, ext)) = lower.rsplit_once('.') else {
        return false;
    };
    matches!(
        ext,
        "pem"
            | "key"
            | "ppk"
            | "p12"
            | "pfx"
            | "jks"
            | "kdbx"
            | "gpg"
            | "asc"
            | "db"
            | "sqlite"
            | "sqlite3"
            | "mdb"
            | "accdb"
            | "vscdb"
            | "sav"
            | "save"
            | "slot"
            | "scel"
            | "qcel"
            | "bdict"
            | "userdb"
            | "doc"
            | "docx"
            | "xls"
            | "xlsx"
            | "ppt"
            | "pptx"
            | "pdf"
            | "toml"
            | "yaml"
            | "yml"
            | "ini"
            | "cfg"
            | "conf"
            | "json"
    )
}

fn compute_days_since(modified_ms: i64, now_ms: i64) -> Option<u32> {
    if modified_ms <= 0 {
        return None;
    }
    let delta_ms = now_ms.saturating_sub(modified_ms).max(0);
    let days = delta_ms / MS_PER_DAY;
    Some(u32::try_from(days).unwrap_or(u32::MAX))
}

fn current_unix_ms() -> i64 {
    match SystemTime::now().duration_since(UNIX_EPOCH) {
        Ok(d) => i64::try_from(d.as_millis()).unwrap_or(i64::MAX),
        Err(_) => 0,
    }
}

pub(crate) fn is_system_appx_package_name(pkg_name: &str) -> bool {
    let lower = pkg_name.to_ascii_lowercase();
    lower.starts_with("microsoft.windows.")
        || lower.starts_with("microsoft.aad.")
        || lower.starts_with("microsoft.accounts")
        || lower.starts_with("microsoft.creddialog")
        || lower.starts_with("microsoft.lockapp")
        || lower.starts_with("microsoft.sechealthui")
        || lower.starts_with("microsoft.win32webviewhost")
        || lower.starts_with("microsoft.ui.")
        || lower.starts_with("microsoft.vclibs")
        || lower.starts_with("microsoft.net.")
        || lower.starts_with("microsoft.services.store")
        || lower.starts_with("microsoft.desktopappinstaller")
        || lower.starts_with("microsoft.storepurchaseapp")
        || lower.starts_with("microsoft.windowsstore")
        || lower.starts_with("windows.")
        || lower.starts_with("inputapp")
        || lower.starts_with("1527c705-839a-4832-9118-54d4bd6a0c89")
        || lower.starts_with("c5e2524a-ea46-4f67-841f-6a9465d9d515")
        || lower.starts_with("e2a4f912-2574-4a75-9bb0-0d023378592b")
        || lower.starts_with("f46d4000-fd22-4db4-ac8e-4e1ddde828fe")
}

/// Built-in Windows, GPU/hardware driver, and developer runtime directories that commonly exist
/// without a corresponding Uninstall registry entry.
fn is_builtin_or_runtime_app_dir(name: &str) -> bool {
    let lower = name.trim().to_ascii_lowercase();
    if lower.is_empty() || lower.starts_with('.') || lower.starts_with('$') {
        return true;
    }
    matches!(
        lower.as_str(),
        // Windows / Microsoft / OS shells & system folders
        "microsoft"
            | "microsoft visual studio"
            | "windows"
            | "windowsapps"
            | "windowspowershell"
            | "windows nt"
            | "windows defender"
            | "windows defender advanced threat protection"
            | "windows mail"
            | "windows media player"
            | "windows photo viewer"
            | "windows portable devices"
            | "windows sidebar"
            | "windows security"
            | "common files"
            | "internet explorer"
            | "modifiablewindowsapps"
            | "reference assemblies"
            | "msbuild"
            | "dotnet"
            | "package cache"
            | "packages"
            | "programs"
            | "temp"
            | "tmp"
            | "crashdumps"
            | "d3dscache"
            | "diagnostics"
            | "elevateddiagnostics"
            | "fontcache"
            | "comms"
            | "connecteddevicesplatform"
            | "peerdistrepub"
            | "publishers"
            | "speech"
            | "virtualstore"
            | "history"
            | "temporary internet files"
            | "application data"
            | "start menu"
            | "sendto"
            | "templates"
            | "identities"
            | "cache"
            | "logs"
            | "config"
            | "usoclient"
            | "usoshared"
            | "systemcertificates"
            | "regid.1991-06.com.microsoft"
            | "placeholdertilelogofolder"
            | "squirreltemp"
            | "cef"
            | "webview2"
            // Hardware & GPU drivers (installed via INF/PnP)
            | "nvidia"
            | "nvidia corporation"
            | "amd"
            | "ati"
            | "intel"
            | "realtek"
            | "qualcomm"
            | "broadcom"
            | "asus"
            | "msi"
            | "lenovo"
            | "dell"
            | "hp"
            | "hewlett-packard"
            | "logitech"
            | "razer"
            | "corsair"
            // Security & endpoint protection suites (never flag as orphan leftovers)
            | "huorong"
            | "360"
            | "360safe"
            | "kaspersky"
            | "kaspersky lab"
            | "eset"
            | "bitdefender"
            | "avast software"
            | "avg"
            | "norton"
            | "nortonlifelock"
            | "mcafee"
            | "symantec"
            | "crowdstrike"
            | "sentinelone"
            | "malwarebytes"
            | "sangfor"
            | "kingsoft"
            // Game anti-cheat engines (never flag as orphan leftovers — Spec 04 §3)
            | "riot vanguard"
            | "easyanticheat"
            | "easyanticheat_eos"
            | "battleye"
            | "anticheatexpert"
            // Bidirectional cloud sync clients & containers (never flag as orphan leftovers)
            | "onedrive"
            | "dropbox"
            | "iclouddrive"
            | "icloud"
            | "drivefs"
            // Standard developer runtimes & CLI caches (typically no Uninstall entry)
            | "pip"
            | "uv"
            | "npm"
            | "npm-cache"
            | "pnpm"
            | "yarn"
            | "cargo"
            | "rustup"
            | "go-build"
            | "go"
            | "nuget"
            | "gradle"
            | "maven"
            | "conda"
            | "docker"
            | "wsl"
            | "lxss"
            | "git"
            | "gnupg"
            | "ssh"
            | "kube"
            | "aws"
            | "azure"
            | "python"
            | "node"
            | "nodejs"
            | "jetbrains"
            | "google"
            | "mozilla"
    )
}
