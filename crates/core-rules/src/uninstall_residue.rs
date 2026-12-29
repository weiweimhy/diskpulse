//! Official uninstall post-verification hard gate and leftover residue review engine
//! (`E6.2a`, Spec 10 §4.2).
//!
//! Safety invariants:
//! - **Uninstall confirmation hard gate**: before emitting ANY residue candidate, re-collected
//!   [`InstalledSoftwareInventory`] must prove the target software is no longer installed. If the
//!   software is still present (or the relevant registry/AppModel hive is empty/unreadable),
//!   scanning fails closed with [`ResidueScanStatus::StillInstalled`] and zero candidates.
//! - **Cross-software shared vendor protection**: cross-checks every candidate and its immediate
//!   children against all remaining installed software via [`SoftwareAttributionIndex`] and
//!   [`InstalledSoftwareIndex`], stripping shared vendor/suite containers (e.g. `JetBrains`,
//!   `Adobe`, `Tencent`) while preserving product-specific child leftovers.
//! - **Protected blacklist & anti-cheat isolation**: blocks `C:\Windows` (entire subtree),
//!   `Windows.old`, `WindowsApps`, cloud sync roots, WSL, anti-cheat directories, structural
//!   containers, and reparse points; `%LOCALAPPDATA%\Packages\<Family>` emits read-only
//!   [`ResidueConfidence::Protected`] guidance only (`selectable = false`, `default_selected = false`).
//! - **Personal document low-confidence guard**: paths under `Documents`/`Desktop`/`Downloads`
//!   (and other personal libraries) or containing personal documents/databases/saves are forced to
//!   `requires_manual_review = true`, `default_selected = false`, and at most
//!   [`ResidueConfidence::Medium`].

use std::collections::{BTreeSet, HashMap, HashSet, VecDeque};
use std::fs;
use std::path::Path;

use core_mft::{DirectoryTree, NodeId};
use core_protocol::normalize_path_for_hash;
use serde::{Deserialize, Serialize};

use crate::attribution::{SoftwareAttributionIndex, SoftwareInstallKind};
use crate::blacklist::{is_exact_or_under, ProtectedBlacklist, ProtectedPathKind};
use crate::env::{normalize_display_path, EnvContext};
use crate::inventory::{
    compact_identifier, extract_dir_from_registry_value, InstalledSoftwareIndex,
    InstalledSoftwareInventory,
};

/// Default maximum number of files traversed per candidate directory when probing live disk state.
pub const DEFAULT_RESIDUE_MAX_WALK_FILES: usize = 16_384;
/// Default maximum directory traversal depth per candidate directory when probing live disk state.
pub const DEFAULT_RESIDUE_MAX_WALK_DEPTH: usize = 16;

/// File extensions treated as personal documents, creative projects, databases, keys, or game
/// saves that force manual review and `default_selected = false` (Spec 10 §4.2).
pub const UNINSTALL_RESIDUE_PERSONAL_DOC_EXTENSIONS: &[&str] = &[
    "docx", "doc", "xlsx", "xls", "pptx", "ppt", "pdf", "rtf", "odt", "ods", "odp", "pages",
    "numbers", "keynote", "psd", "psb", "prproj", "aep", "ai", "indd", "blend", "c4d", "sketch",
    "fig", "dwg", "dxf", "db", "sqlite", "sqlite3", "mdb", "accdb", "vscdb", "kdbx", "pem", "key",
    "ppk", "p12", "pfx", "sav", "save", "slot",
];

/// File extensions indicating remaining executable/binary code in a leftover directory.
pub const UNINSTALL_RESIDUE_EXECUTABLE_EXTENSIONS: &[&str] = &[
    "exe", "dll", "msi", "sys", "ocx", "cpl", "scr", "bat", "cmd", "ps1",
];

/// Anti-cheat directory names (whole-segment case-insensitive match) blocked from residue cleanup.
pub const UNINSTALL_RESIDUE_ANTI_CHEAT_SEGMENTS: &[&str] = &[
    "EasyAntiCheat",
    "EasyAntiCheat_EOS",
    "BattlEye",
    "Riot Vanguard",
    "nProtect",
    "GameGuard",
    "ACE",
    "AntiCheatExpert",
    "mhyprot",
    "Wellbia",
    "XIGNCODE3",
    "PunkBuster",
    "Vanguard",
];

/// Baseline identity & path snapshot captured BEFORE launching the official uninstaller.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UninstallWatchTarget {
    pub software_id: String,
    pub display_name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub publisher: Option<String>,
    pub install_kind: SoftwareInstallKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub registry_key: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub package_family_name: Option<String>,
    /// Installation directories recorded prior to uninstall.
    #[serde(default)]
    pub install_dirs: Vec<String>,
    /// All known software paths captured prior to uninstall (`install_dirs`, matched YAML rules,
    /// `AttributedData` directories, and dynamic path probe hits).
    #[serde(default)]
    pub before_paths: Vec<String>,
}

/// Reason why the post-uninstall verification hard gate concluded the software is still present.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", content = "value", rename_all = "snake_case")]
pub enum UninstallStillPresentMatch {
    RegistryKey(String),
    PackageFamilyName(String),
    InstallLocation(String),
    DisplayName(String),
    InventoryUnavailable,
    UnsupportedInstallKind,
}

/// Output of the post-uninstall verification hard gate (`verify_software_uninstalled`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UninstallVerificationResult {
    pub is_uninstalled: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub still_present_match: Option<UninstallStillPresentMatch>,
    pub checked_uninstall_count: usize,
    pub checked_appx_count: usize,
    pub reason: String,
}

/// Outcome status of a post-uninstall residue review scan (aligned with `uninstall_sessions.status`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ResidueScanStatus {
    StillInstalled,
    ResidueReady,
    NoResidue,
}

/// Confidence tier of a verified leftover residue candidate (Spec 10 §4.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ResidueConfidence {
    /// OS-protected container (`%LOCALAPPDATA%\Packages\*`); read-only guidance, never selectable.
    Protected,
    /// Needs manual review (`AppData\Roaming`, `ProgramData`, personal docs, or residual binaries).
    Medium,
    /// Default-selected (`install_location` empty/non-executable shell or unowned `AppData\Local` cache).
    High,
}

/// Semantic Windows container classification for a residue candidate.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ResidueContainerKind {
    InstallLocation,
    LocalAppData,
    RoamingAppData,
    LocalLowAppData,
    ProgramData,
    ProgramFiles,
    PersonalLibrary,
    AppxPackages,
    Other,
}

/// Single reviewed leftover candidate produced by `review_uninstall_residue_*`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UninstallResidueCandidate {
    pub path: String,
    pub normalized_path: String,
    pub container: ResidueContainerKind,
    pub confidence: ResidueConfidence,
    pub selectable: bool,
    pub default_selected: bool,
    pub requires_manual_review: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub manual_review_reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub read_only_guidance: Option<String>,
    pub size_bytes: u64,
    pub file_count: u64,
    pub is_empty_dir: bool,
    pub has_executables: bool,
    pub executable_count: usize,
    pub has_personal_documents: bool,
    #[serde(default)]
    pub personal_doc_extensions: Vec<String>,
    pub stats_truncated: bool,
    pub reason: String,
}

/// Record of a candidate directory stripped to protect remaining installed sibling software.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SharedVendorProtection {
    pub path: String,
    pub conflicting_software_ids: Vec<String>,
    pub conflicting_display_names: Vec<String>,
    pub reason: String,
}

/// Record of a candidate path blocked by engine-hardcoded blacklist, anti-cheat, or reparse rules.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlockedResiduePath {
    pub path: String,
    pub reason: String,
}

/// Full post-uninstall verification and residue review report.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UninstallResidueReviewReport {
    pub status: ResidueScanStatus,
    pub verification: UninstallVerificationResult,
    pub candidates: Vec<UninstallResidueCandidate>,
    pub protected_shared_paths: Vec<SharedVendorProtection>,
    pub blocked_paths: Vec<BlockedResiduePath>,
    pub removed_by_uninstaller_paths: Vec<String>,
    pub total_selectable_bytes: u64,
    pub default_selected_bytes: u64,
    pub summary: String,
}

/// Read-only filesystem statistics for a single residue candidate path.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResiduePathStats {
    pub exists: bool,
    pub is_dir: bool,
    pub is_reparse_point: bool,
    pub size_bytes: u64,
    pub file_count: u64,
    pub has_executables: bool,
    pub executable_count: usize,
    pub has_personal_documents: bool,
    #[serde(default)]
    pub personal_doc_extensions: Vec<String>,
    pub truncated: bool,
}

/// Read-only filesystem probe abstraction enabling both live-disk review and deterministic fixtures.
pub trait ResidueFsProbe {
    /// Inspects metadata and bounded subtree statistics for `path` without reading file contents
    /// and without following reparse points/symlinks.
    fn inspect_path(&self, path: &str) -> ResiduePathStats;

    /// Lists immediate child directory paths directly under `path` (non-recursive, no symlink follow).
    fn list_child_dirs(&self, path: &str) -> Vec<String>;
}

/// Live local disk implementation of [`ResidueFsProbe`] (metadata-only, reparse-safe, bounded).
#[derive(Debug, Clone, Copy)]
pub struct DiskResidueFsProbe {
    pub max_files: usize,
    pub max_depth: usize,
}

impl Default for DiskResidueFsProbe {
    fn default() -> Self {
        Self {
            max_files: DEFAULT_RESIDUE_MAX_WALK_FILES,
            max_depth: DEFAULT_RESIDUE_MAX_WALK_DEPTH,
        }
    }
}

impl ResidueFsProbe for DiskResidueFsProbe {
    fn inspect_path(&self, path: &str) -> ResiduePathStats {
        let target = Path::new(path);
        let root_meta = match fs::symlink_metadata(target) {
            Ok(meta) => meta,
            Err(_) => return ResiduePathStats::default(),
        };

        let is_reparse = is_metadata_reparse_point(&root_meta);
        if is_reparse {
            return ResiduePathStats {
                exists: true,
                is_dir: root_meta.is_dir(),
                is_reparse_point: true,
                ..ResiduePathStats::default()
            };
        }

        if root_meta.is_file() {
            let mut doc_exts = BTreeSet::new();
            let mut has_executables = false;
            let mut executable_count = 0;
            if let Some(name) = target.file_name().and_then(|n| n.to_str()) {
                if is_residue_executable_filename(name) {
                    has_executables = true;
                    executable_count = 1;
                }
                if let Some(ext) = is_personal_document_filename(name) {
                    doc_exts.insert(ext.to_string());
                }
            }
            return ResiduePathStats {
                exists: true,
                is_dir: false,
                is_reparse_point: false,
                size_bytes: physical_or_logical_file_size(target, &root_meta),
                file_count: 1,
                has_executables,
                executable_count,
                has_personal_documents: !doc_exts.is_empty(),
                personal_doc_extensions: doc_exts.into_iter().collect(),
                truncated: false,
            };
        }

        if !root_meta.is_dir() {
            return ResiduePathStats {
                exists: true,
                is_dir: false,
                is_reparse_point: false,
                ..ResiduePathStats::default()
            };
        }

        let max_files = self.max_files.max(1);
        let max_depth = self.max_depth;
        let mut queue: VecDeque<(std::path::PathBuf, usize)> = VecDeque::new();
        queue.push_back((target.to_path_buf(), 0));

        let mut size_bytes: u64 = 0;
        let mut file_count: u64 = 0;
        let mut has_executables = false;
        let mut executable_count: usize = 0;
        let mut doc_exts: BTreeSet<String> = BTreeSet::new();
        let mut truncated = false;

        while let Some((dir, depth)) = queue.pop_front() {
            let Ok(read_dir) = fs::read_dir(&dir) else {
                continue;
            };
            for entry_res in read_dir {
                let Ok(entry) = entry_res else {
                    continue;
                };
                let entry_path = entry.path();
                let Ok(meta) = fs::symlink_metadata(&entry_path) else {
                    continue;
                };
                if is_metadata_reparse_point(&meta) {
                    continue;
                }
                if meta.is_dir() {
                    if depth < max_depth {
                        queue.push_back((entry_path, depth + 1));
                    } else {
                        truncated = true;
                    }
                } else if meta.is_file() {
                    if file_count as usize >= max_files {
                        truncated = true;
                        break;
                    }
                    file_count = file_count.saturating_add(1);
                    size_bytes = size_bytes
                        .saturating_add(physical_or_logical_file_size(&entry_path, &meta));
                    if let Some(name) = entry_path.file_name().and_then(|n| n.to_str()) {
                        if is_residue_executable_filename(name) {
                            has_executables = true;
                            executable_count = executable_count.saturating_add(1);
                        }
                        if let Some(ext) = is_personal_document_filename(name) {
                            doc_exts.insert(ext.to_string());
                        }
                    }
                }
            }
            if truncated && (file_count as usize) >= max_files {
                break;
            }
        }

        ResiduePathStats {
            exists: true,
            is_dir: true,
            is_reparse_point: false,
            size_bytes,
            file_count,
            has_executables,
            executable_count,
            has_personal_documents: !doc_exts.is_empty(),
            personal_doc_extensions: doc_exts.into_iter().collect(),
            truncated,
        }
    }

    fn list_child_dirs(&self, path: &str) -> Vec<String> {
        let Ok(read_dir) = fs::read_dir(path) else {
            return Vec::new();
        };
        let mut children = Vec::new();
        for entry_res in read_dir {
            let Ok(entry) = entry_res else {
                continue;
            };
            let p = entry.path();
            let Ok(meta) = fs::symlink_metadata(&p) else {
                continue;
            };
            if !is_metadata_reparse_point(&meta) && meta.is_dir() {
                children.push(p.to_string_lossy().into_owned());
            }
        }
        children.sort_by_key(|a| a.to_ascii_lowercase());
        children
    }
}

/// In-memory [`DirectoryTree`] implementation of [`ResidueFsProbe`] (zero disk I/O).
pub struct TreeResidueFsProbe<'a> {
    tree: &'a DirectoryTree,
}

impl<'a> TreeResidueFsProbe<'a> {
    pub fn new(tree: &'a DirectoryTree) -> Self {
        Self { tree }
    }
}

impl ResidueFsProbe for TreeResidueFsProbe<'_> {
    fn inspect_path(&self, path: &str) -> ResiduePathStats {
        let Some(root_id) = self.tree.find_by_path(path) else {
            return ResiduePathStats::default();
        };
        let Some(root) = self.tree.get(root_id) else {
            return ResiduePathStats::default();
        };
        if root.is_name_surrogate_reparse() {
            return ResiduePathStats {
                exists: true,
                is_dir: root.is_dir,
                is_reparse_point: true,
                ..ResiduePathStats::default()
            };
        }
        if !root.is_dir {
            let mut doc_exts = BTreeSet::new();
            let has_executables = is_residue_executable_filename(&root.name);
            if let Some(ext) = is_personal_document_filename(&root.name) {
                doc_exts.insert(ext.to_string());
            }
            let size = if root.is_cloud_placeholder {
                0
            } else if root.allocated_bytes > 0 {
                root.allocated_bytes
            } else {
                root.logical_bytes
            };
            return ResiduePathStats {
                exists: true,
                is_dir: false,
                is_reparse_point: false,
                size_bytes: size,
                file_count: 1,
                has_executables,
                executable_count: usize::from(has_executables),
                has_personal_documents: !doc_exts.is_empty(),
                personal_doc_extensions: doc_exts.into_iter().collect(),
                truncated: false,
            };
        }

        let mut stack: Vec<NodeId> = vec![root_id];
        let mut size_bytes: u64 = 0;
        let mut file_count: u64 = 0;
        let mut has_executables = false;
        let mut executable_count: usize = 0;
        let mut doc_exts: BTreeSet<String> = BTreeSet::new();

        while let Some(id) = stack.pop() {
            for child_id in self.tree.children(id) {
                let Some(child) = self.tree.get(child_id) else {
                    continue;
                };
                if child.is_meta || child.is_name_surrogate_reparse() {
                    continue;
                }
                if child.is_dir {
                    stack.push(child_id);
                } else {
                    file_count = file_count.saturating_add(1);
                    if !child.is_hardlink_duplicate && !child.is_cloud_placeholder {
                        let sz = if child.own_allocated_bytes > 0 {
                            child.own_allocated_bytes
                        } else if child.allocated_bytes > 0 {
                            child.allocated_bytes
                        } else {
                            child.logical_bytes
                        };
                        size_bytes = size_bytes.saturating_add(sz);
                    }
                    if is_residue_executable_filename(&child.name) {
                        has_executables = true;
                        executable_count = executable_count.saturating_add(1);
                    }
                    if let Some(ext) = is_personal_document_filename(&child.name) {
                        doc_exts.insert(ext.to_string());
                    }
                }
            }
        }

        ResiduePathStats {
            exists: true,
            is_dir: true,
            is_reparse_point: false,
            size_bytes,
            file_count,
            has_executables,
            executable_count,
            has_personal_documents: !doc_exts.is_empty(),
            personal_doc_extensions: doc_exts.into_iter().collect(),
            truncated: false,
        }
    }

    fn list_child_dirs(&self, path: &str) -> Vec<String> {
        let Some(root_id) = self.tree.find_by_path(path) else {
            return Vec::new();
        };
        let mut children = Vec::new();
        for child_id in self.tree.children(root_id) {
            if let Some(child) = self.tree.get(child_id) {
                if child.is_dir && !child.is_meta && !child.is_name_surrogate_reparse() {
                    children.push(self.tree.full_path(child_id));
                }
            }
        }
        children.sort_by_key(|a| a.to_ascii_lowercase());
        children
    }
}

/// Deterministic mock [`ResidueFsProbe`] for unit tests.
#[derive(Debug, Default, Clone)]
pub struct MockResidueFsProbe {
    stats: HashMap<String, ResiduePathStats>,
    child_dirs: HashMap<String, Vec<String>>,
}

impl MockResidueFsProbe {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn insert_path(&mut self, path: impl AsRef<str>, stats: ResiduePathStats) {
        let norm = normalize_path_for_hash(path.as_ref());
        self.stats.insert(norm, stats);
    }

    pub fn insert_child_dirs(&mut self, parent: impl AsRef<str>, children: Vec<String>) {
        let norm = normalize_path_for_hash(parent.as_ref());
        self.child_dirs.insert(norm, children);
    }
}

impl ResidueFsProbe for MockResidueFsProbe {
    fn inspect_path(&self, path: &str) -> ResiduePathStats {
        let norm = normalize_path_for_hash(path);
        self.stats.get(&norm).cloned().unwrap_or_default()
    }

    fn list_child_dirs(&self, path: &str) -> Vec<String> {
        let norm = normalize_path_for_hash(path);
        self.child_dirs.get(&norm).cloned().unwrap_or_default()
    }
}

/// Hard gate verifying whether `target` has truly disappeared from a freshly re-collected
/// [`InstalledSoftwareInventory`] (Spec 10 §4.2).
///
/// Fails closed (returns `is_uninstalled = false`) whenever:
/// - `target.install_kind` is `System` or `RuleOnly` (never eligible for uninstall watch);
/// - the corresponding hive in `fresh_inventory` is empty (guards against registry read failure);
/// - the software still matches by `registry_key`, `package_family_name`, `install_location`,
///   or exact `display_name` (+ publisher corroboration when both are present).
pub fn verify_software_uninstalled(
    target: &UninstallWatchTarget,
    fresh_inventory: &InstalledSoftwareInventory,
) -> UninstallVerificationResult {
    let checked_uninstall_count = fresh_inventory.uninstall_entries.len();
    let checked_appx_count = fresh_inventory.appx_packages.len();

    match target.install_kind {
        SoftwareInstallKind::System | SoftwareInstallKind::RuleOnly => {
            return UninstallVerificationResult {
                is_uninstalled: false,
                still_present_match: Some(UninstallStillPresentMatch::UnsupportedInstallKind),
                checked_uninstall_count,
                checked_appx_count,
                reason: format!(
                    "目标 '{}' 为系统组件或仅规则项（{:?}），不支持官方卸载残留审查。",
                    target.display_name, target.install_kind
                ),
            };
        }
        SoftwareInstallKind::Win32 => {
            if fresh_inventory.uninstall_entries.is_empty() {
                return UninstallVerificationResult {
                    is_uninstalled: false,
                    still_present_match: Some(UninstallStillPresentMatch::InventoryUnavailable),
                    checked_uninstall_count,
                    checked_appx_count,
                    reason:
                        "无法重采本机 Win32 卸载注册表清单（返回 0 条记录），为防止误删在装软件已拒绝生成残留候选。"
                            .to_string(),
                };
            }

            let target_reg_key = target
                .registry_key
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty());
            let target_install_dirs: HashSet<String> = target
                .install_dirs
                .iter()
                .filter_map(|raw| normalize_existing_dir_key(raw))
                .collect();
            let target_name_trimmed = target.display_name.trim();
            let target_pub_compact = target
                .publisher
                .as_deref()
                .map(compact_identifier)
                .filter(|s| !s.is_empty());

            for entry in &fresh_inventory.uninstall_entries {
                if let Some(reg_key) = target_reg_key {
                    if entry.registry_key.trim().eq_ignore_ascii_case(reg_key) {
                        return still_installed_result(
                            &target.display_name,
                            UninstallStillPresentMatch::RegistryKey(entry.registry_key.clone()),
                            checked_uninstall_count,
                            checked_appx_count,
                        );
                    }
                }

                if !target_install_dirs.is_empty() {
                    let entry_dirs = collect_uninstall_entry_dirs(entry);
                    for dir in entry_dirs {
                        if target_install_dirs.contains(&dir) {
                            return still_installed_result(
                                &target.display_name,
                                UninstallStillPresentMatch::InstallLocation(dir),
                                checked_uninstall_count,
                                checked_appx_count,
                            );
                        }
                    }
                }

                if !target_name_trimmed.is_empty() {
                    if let Some(entry_name) = entry.display_name.as_deref().map(str::trim) {
                        if entry_name.eq_ignore_ascii_case(target_name_trimmed) {
                            let publisher_compatible = match (
                                target_pub_compact.as_deref(),
                                entry
                                    .publisher
                                    .as_deref()
                                    .map(compact_identifier)
                                    .filter(|s| !s.is_empty()),
                            ) {
                                (Some(a), Some(b)) => a == b || a.contains(&b) || b.contains(a),
                                _ => true,
                            };
                            if publisher_compatible {
                                return still_installed_result(
                                    &target.display_name,
                                    UninstallStillPresentMatch::DisplayName(entry_name.to_string()),
                                    checked_uninstall_count,
                                    checked_appx_count,
                                );
                            }
                        }
                    }
                }
            }
        }
        SoftwareInstallKind::Appx => {
            if fresh_inventory.appx_packages.is_empty() {
                return UninstallVerificationResult {
                    is_uninstalled: false,
                    still_present_match: Some(UninstallStillPresentMatch::InventoryUnavailable),
                    checked_uninstall_count,
                    checked_appx_count,
                    reason:
                        "无法重采本机 Appx/MSIX 应用清单（返回 0 条记录），为防止误删在装应用已拒绝生成残留候选。"
                            .to_string(),
                };
            }

            let target_family = target
                .package_family_name
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .or_else(|| {
                    target
                        .software_id
                        .strip_prefix("appx:")
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                });
            let target_install_dirs: HashSet<String> = target
                .install_dirs
                .iter()
                .filter_map(|raw| normalize_existing_dir_key(raw))
                .collect();

            for pkg in &fresh_inventory.appx_packages {
                if let Some(fam) = target_family {
                    if pkg.package_family_name.trim().eq_ignore_ascii_case(fam) {
                        return still_installed_result(
                            &target.display_name,
                            UninstallStillPresentMatch::PackageFamilyName(
                                pkg.package_family_name.clone(),
                            ),
                            checked_uninstall_count,
                            checked_appx_count,
                        );
                    }
                }
                if !target_install_dirs.is_empty() {
                    if let Some(loc) = pkg
                        .install_location
                        .as_deref()
                        .and_then(|v| extract_dir_from_registry_value(v, false))
                    {
                        if target_install_dirs.contains(&loc) {
                            return still_installed_result(
                                &target.display_name,
                                UninstallStillPresentMatch::InstallLocation(loc),
                                checked_uninstall_count,
                                checked_appx_count,
                            );
                        }
                    }
                }
            }
        }
    }

    UninstallVerificationResult {
        is_uninstalled: true,
        still_present_match: None,
        checked_uninstall_count,
        checked_appx_count,
        reason: format!(
            "已重采本机 {} 条 Win32 卸载记录与 {} 个 Appx/MSIX 应用，确认 '{}' 已完成卸载。",
            checked_uninstall_count, checked_appx_count, target.display_name
        ),
    }
}

/// Runs post-uninstall verification + 4-layer anti-false-positive residue review against live disk.
pub fn review_uninstall_residue_on_disk(
    target: &UninstallWatchTarget,
    fresh_inventory: &InstalledSoftwareInventory,
    env: &EnvContext,
    blacklist: &ProtectedBlacklist,
) -> UninstallResidueReviewReport {
    let probe = DiskResidueFsProbe::default();
    review_uninstall_residue_with_probe(target, fresh_inventory, env, blacklist, &probe)
}

/// Runs post-uninstall verification + 4-layer anti-false-positive residue review against an
/// in-memory [`DirectoryTree`].
pub fn review_uninstall_residue_in_tree(
    target: &UninstallWatchTarget,
    fresh_inventory: &InstalledSoftwareInventory,
    env: &EnvContext,
    blacklist: &ProtectedBlacklist,
    tree: &DirectoryTree,
) -> UninstallResidueReviewReport {
    let probe = TreeResidueFsProbe::new(tree);
    review_uninstall_residue_with_probe(target, fresh_inventory, env, blacklist, &probe)
}

/// Core deterministic post-uninstall residue review engine (Spec 10 §4.2).
///
/// Pipeline:
/// 1. **Uninstall confirmation hard gate** (`verify_software_uninstalled`).
/// 2. **Deduplicate baseline paths** (`target.install_dirs` + `target.before_paths`) and filter
///    paths already removed by the official uninstaller.
/// 3. **Protected blacklist / anti-cheat / reparse isolation** (`LocalAppData\Packages\<Family>`
///    downgraded to read-only [`ResidueConfidence::Protected`]).
/// 4. **Cross-software shared vendor / sibling protection** against `fresh_inventory`.
/// 5. **Personal document & executable classification** (`default_selected` / `requires_manual_review`).
/// 6. **Ancestor/descendant deduplication** across selectable candidates to prevent double counting.
pub fn review_uninstall_residue_with_probe(
    target: &UninstallWatchTarget,
    fresh_inventory: &InstalledSoftwareInventory,
    env: &EnvContext,
    blacklist: &ProtectedBlacklist,
    probe: &dyn ResidueFsProbe,
) -> UninstallResidueReviewReport {
    let verification = verify_software_uninstalled(target, fresh_inventory);
    if !verification.is_uninstalled {
        let summary = format!(
            "检测到 '{}' 尚未完成卸载，已阻止生成残留清理候选；请确认卸载向导已退出后重试。",
            target.display_name
        );
        return UninstallResidueReviewReport {
            status: ResidueScanStatus::StillInstalled,
            verification,
            candidates: Vec::new(),
            protected_shared_paths: Vec::new(),
            blocked_paths: Vec::new(),
            removed_by_uninstaller_paths: Vec::new(),
            total_selectable_bytes: 0,
            default_selected_bytes: 0,
            summary,
        };
    }

    let remaining_attr = SoftwareAttributionIndex::build(fresh_inventory);
    let remaining_idx = InstalledSoftwareIndex::build(fresh_inventory);
    let remaining_app_keys = collect_remaining_app_name_keys(&remaining_attr);
    let env_roots = EnvResidueRoots::from_env(env);

    // Build deduplicated baseline candidate list preserving install_location markers.
    let install_dir_norms: HashSet<String> = target
        .install_dirs
        .iter()
        .filter_map(|raw| normalize_existing_dir_key(raw))
        .collect();

    let mut raw_candidates: Vec<(String, String)> = Vec::new();
    let mut seen_norms: HashSet<String> = HashSet::new();
    for raw in target.install_dirs.iter().chain(target.before_paths.iter()) {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            continue;
        }
        let display = normalize_display_path(trimmed);
        let norm = normalize_path_for_hash(&display);
        if norm.is_empty() {
            continue;
        }
        if seen_norms.insert(norm.clone()) {
            raw_candidates.push((display, norm));
        }
    }

    let mut protected_shared_paths = Vec::new();
    let mut blocked_paths = Vec::new();
    let mut removed_by_uninstaller_paths = Vec::new();
    let mut selectable_candidates = Vec::new();
    let mut readonly_candidates = Vec::new();

    for (display_path, norm_path) in raw_candidates {
        let stats = probe.inspect_path(&display_path);
        if !stats.exists {
            removed_by_uninstaller_paths.push(display_path);
            continue;
        }

        if stats.is_reparse_point {
            blocked_paths.push(BlockedResiduePath {
                path: display_path,
                reason: "路径为符号链接或重解析点（Junction/Symlink），禁止作为卸载残留清理"
                    .to_string(),
            });
            continue;
        }

        // Anti-cheat hard block (Spec 10 §4.2).
        if let Some(ac) = is_anti_cheat_residue_path(&norm_path) {
            blocked_paths.push(BlockedResiduePath {
                path: display_path,
                reason: format!("命中反作弊保护目录 '{ac}'，硬黑名单禁止清理"),
            });
            continue;
        }

        // Engine-hardcoded blacklist check (`check_junction_forbidden` blocks the entire
        // `C:\Windows` subtree, `Windows.old`, `WindowsApps`, `LocalAppData\Packages`,
        // cloud sync roots, WSL, system core files, volume roots, and structural roots).
        if let Some(protected_kind) = blacklist.check_junction_forbidden(&display_path) {
            if protected_kind == ProtectedPathKind::LocalAppDataPackages
                && env_roots.is_strictly_inside_local_packages(&norm_path)
            {
                let pkg_leaf = norm_path
                    .rsplit_once('\\')
                    .map(|(_, leaf)| leaf)
                    .unwrap_or(&norm_path);
                readonly_candidates.push(UninstallResidueCandidate {
                    path: display_path.clone(),
                    normalized_path: norm_path.clone(),
                    container: ResidueContainerKind::AppxPackages,
                    confidence: ResidueConfidence::Protected,
                    selectable: false,
                    default_selected: false,
                    requires_manual_review: true,
                    manual_review_reason: Some(
                        "位于受 Windows 保护的 AppData\\Local\\Packages 应用容器内，不可自动隔离或删除。"
                            .to_string(),
                    ),
                    read_only_guidance: Some(format!(
                        "请确认 '{}' 已在「Windows 设置 → 应用」中为当前用户完全卸载，再按需手动核验清理容器 '{}'。",
                        target.display_name, pkg_leaf
                    )),
                    size_bytes: stats.size_bytes,
                    file_count: stats.file_count,
                    is_empty_dir: stats.is_dir && stats.file_count == 0,
                    has_executables: stats.has_executables,
                    executable_count: stats.executable_count,
                    has_personal_documents: stats.has_personal_documents,
                    personal_doc_extensions: stats.personal_doc_extensions,
                    stats_truncated: stats.truncated,
                    reason: "受 Windows 保护的 Appx/MSIX 容器（仅提供只读核验指引，禁止勾选隔离）"
                        .to_string(),
                });
            } else {
                blocked_paths.push(BlockedResiduePath {
                    path: display_path,
                    reason: format!(
                        "命中引擎硬编码保护黑名单（{protected_kind:?}），禁止作为卸载残留清理"
                    ),
                });
            }
            continue;
        }

        // Cross-software shared vendor / sibling protection against remaining installed software.
        if let Some(shared) = check_shared_vendor_or_sibling_protection(
            &display_path,
            &norm_path,
            env,
            &env_roots,
            &remaining_attr,
            &remaining_idx,
            &remaining_app_keys,
            probe,
        ) {
            protected_shared_paths.push(shared);
            continue;
        }

        let is_orig_install_dir = install_dir_norms.contains(&norm_path);
        let container = env_roots.classify_container(&norm_path, is_orig_install_dir);
        let candidate = build_selectable_candidate(
            display_path,
            norm_path,
            container,
            is_orig_install_dir,
            stats,
        );
        selectable_candidates.push(candidate);
    }

    // Deduplicate nested selectable candidates (if parent directory is already kept as selectable,
    // drop descendant candidates to prevent double counting and conflicting quarantine moves).
    let selectable_candidates = deduplicate_nested_candidates(selectable_candidates);

    let mut candidates = selectable_candidates;
    candidates.extend(readonly_candidates);

    // Deterministic ordering: High -> Medium -> Protected, then largest bytes DESC, then path ASC.
    candidates.sort_by(|a, b| {
        b.confidence
            .cmp(&a.confidence)
            .then_with(|| b.size_bytes.cmp(&a.size_bytes))
            .then_with(|| a.normalized_path.cmp(&b.normalized_path))
    });
    protected_shared_paths.sort_by_key(|a| a.path.to_lowercase());
    blocked_paths.sort_by_key(|a| a.path.to_lowercase());
    removed_by_uninstaller_paths.sort_by_key(|a| a.to_ascii_lowercase());

    let total_selectable_bytes = candidates
        .iter()
        .filter(|c| c.selectable)
        .fold(0u64, |acc, c| acc.saturating_add(c.size_bytes));
    let default_selected_bytes = candidates
        .iter()
        .filter(|c| c.selectable && c.default_selected)
        .fold(0u64, |acc, c| acc.saturating_add(c.size_bytes));

    let status = if candidates.is_empty() {
        ResidueScanStatus::NoResidue
    } else {
        ResidueScanStatus::ResidueReady
    };

    let selectable_count = candidates.iter().filter(|c| c.selectable).count();
    let default_count = candidates
        .iter()
        .filter(|c| c.selectable && c.default_selected)
        .count();
    let protected_ro_count = candidates.iter().filter(|c| !c.selectable).count();
    let summary = match status {
        ResidueScanStatus::NoResidue => format!(
            "确认 '{}' 已卸载；未发现待清理残留目录（官方卸载器已清除 {} 处，跳过共享厂商目录 {} 处）。",
            target.display_name,
            removed_by_uninstaller_paths.len(),
            protected_shared_paths.len()
        ),
        ResidueScanStatus::ResidueReady => format!(
            "确认 '{}' 已卸载：发现 {} 处可隔离残留（默认勾选 {} 处）、{} 处只读受保护容器，已自动保护 {} 处跨软件共享目录与 {} 处黑名单路径。",
            target.display_name,
            selectable_count,
            default_count,
            protected_ro_count,
            protected_shared_paths.len(),
            blocked_paths.len()
        ),
        ResidueScanStatus::StillInstalled => unreachable!(),
    };

    UninstallResidueReviewReport {
        status,
        verification,
        candidates,
        protected_shared_paths,
        blocked_paths,
        removed_by_uninstaller_paths,
        total_selectable_bytes,
        default_selected_bytes,
        summary,
    }
}

/// Returns the matched anti-cheat directory segment if `norm` contains a protected anti-cheat dir.
pub fn is_anti_cheat_residue_path(norm: &str) -> Option<&'static str> {
    for seg in norm.split(['\\', '/']).filter(|s| !s.is_empty()) {
        let cleaned = seg.trim().trim_end_matches(['.', ' ']);
        if let Some(&hit) = UNINSTALL_RESIDUE_ANTI_CHEAT_SEGMENTS
            .iter()
            .find(|name| cleaned.eq_ignore_ascii_case(name))
        {
            return Some(hit);
        }
    }
    None
}

/// Returns `true` if `name` has an executable/binary extension indicating residual program binaries.
pub fn is_residue_executable_filename(name: &str) -> bool {
    let Some((_, ext)) = name.rsplit_once('.') else {
        return false;
    };
    UNINSTALL_RESIDUE_EXECUTABLE_EXTENSIONS
        .iter()
        .any(|e| ext.eq_ignore_ascii_case(e))
}

/// Returns the lowercase personal document/project/database extension if `name` matches one.
pub fn is_personal_document_filename(name: &str) -> Option<&'static str> {
    let (_, ext) = name.rsplit_once('.')?;
    UNINSTALL_RESIDUE_PERSONAL_DOC_EXTENSIONS
        .iter()
        .copied()
        .find(|e| ext.eq_ignore_ascii_case(e))
}

fn still_installed_result(
    display_name: &str,
    matched: UninstallStillPresentMatch,
    checked_uninstall_count: usize,
    checked_appx_count: usize,
) -> UninstallVerificationResult {
    let detail = match &matched {
        UninstallStillPresentMatch::RegistryKey(k) => format!("卸载注册表键 '{k}' 仍存在"),
        UninstallStillPresentMatch::PackageFamilyName(f) => {
            format!("Appx/MSIX 应用包 '{f}' 仍已安装")
        }
        UninstallStillPresentMatch::InstallLocation(d) => format!("安装目录 '{d}' 仍在装"),
        UninstallStillPresentMatch::DisplayName(n) => format!("软件条目 '{n}' 仍在已安装清单中"),
        UninstallStillPresentMatch::InventoryUnavailable => "无法读取卸载清单".to_string(),
        UninstallStillPresentMatch::UnsupportedInstallKind => "不支持的软件安装类型".to_string(),
    };
    UninstallVerificationResult {
        is_uninstalled: false,
        still_present_match: Some(matched),
        checked_uninstall_count,
        checked_appx_count,
        reason: format!(
            "检测到 '{display_name}' 尚未完成卸载（{detail}），请确认卸载向导已退出后重试。"
        ),
    }
}

fn normalize_existing_dir_key(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let display = normalize_display_path(trimmed);
    let norm = normalize_path_for_hash(&display);
    if norm.len() < 4 {
        return None;
    }
    Some(norm)
}

fn collect_uninstall_entry_dirs(entry: &crate::inventory::UninstallEntry) -> Vec<String> {
    let mut out = Vec::new();
    if let Some(loc) = entry.install_location.as_deref() {
        if let Some(dir) = extract_dir_from_registry_value(loc, false) {
            out.push(dir);
        }
    }
    if let Some(uninst) = entry.uninstall_string.as_deref() {
        if let Some(dir) = extract_dir_from_registry_value(uninst, true) {
            if !out.contains(&dir) {
                out.push(dir);
            }
        }
    }
    if let Some(icon) = entry.display_icon.as_deref() {
        if let Some(dir) = extract_dir_from_registry_value(icon, true) {
            if !out.contains(&dir) {
                out.push(dir);
            }
        }
    }
    out
}

#[derive(Debug, Clone)]
struct EnvResidueRoots {
    local_appdata: Option<String>,
    local_packages: Option<String>,
    roaming_appdata: Option<String>,
    locallow_appdata: Option<String>,
    program_data: Option<String>,
    program_files: Vec<String>,
    personal_libraries: Vec<String>,
    standard_app_containers: Vec<String>,
}

impl EnvResidueRoots {
    fn from_env(env: &EnvContext) -> Self {
        let norm_opt = |key: &str| {
            env.get(key)
                .map(normalize_display_path)
                .map(|s| normalize_path_for_hash(&s))
                .filter(|s| !s.is_empty())
        };

        let user_profile = norm_opt("USERPROFILE");
        let local_appdata = norm_opt("LOCALAPPDATA")
            .or_else(|| user_profile.as_ref().map(|p| format!(r"{p}\appdata\local")));
        let local_packages = local_appdata.as_ref().map(|l| format!(r"{l}\packages"));
        let roaming_appdata = norm_opt("APPDATA").or_else(|| {
            user_profile
                .as_ref()
                .map(|p| format!(r"{p}\appdata\roaming"))
        });
        let locallow_appdata = user_profile
            .as_ref()
            .map(|p| format!(r"{p}\appdata\locallow"));
        let program_data = norm_opt("PROGRAMDATA").or_else(|| Some(r"c:\programdata".to_string()));

        let mut program_files = Vec::new();
        for key in ["PROGRAMFILES", "PROGRAMFILES(X86)"] {
            if let Some(p) = norm_opt(key) {
                if !program_files.contains(&p) {
                    program_files.push(p);
                }
            }
        }
        if program_files.is_empty() {
            program_files.push(r"c:\program files".to_string());
            program_files.push(r"c:\program files (x86)".to_string());
        }

        let mut personal_libraries = Vec::new();
        if let Some(profile) = &user_profile {
            for sub in [
                "documents",
                "desktop",
                "downloads",
                "pictures",
                "videos",
                "music",
            ] {
                personal_libraries.push(format!(r"{profile}\{sub}"));
            }
        }

        let mut standard_app_containers = Vec::new();
        if let Some(l) = &local_appdata {
            standard_app_containers.push(format!(r"{l}\programs"));
            standard_app_containers.push(l.clone());
        }
        if let Some(r) = &roaming_appdata {
            standard_app_containers.push(r.clone());
        }
        if let Some(ll) = &locallow_appdata {
            standard_app_containers.push(ll.clone());
        }
        if let Some(pd) = &program_data {
            standard_app_containers.push(pd.clone());
        }
        for pf in &program_files {
            standard_app_containers.push(pf.clone());
        }
        // Longest prefix first so `AppData\Local\Programs` wins over `AppData\Local`.
        standard_app_containers.sort_by_key(|s| std::cmp::Reverse(s.len()));

        Self {
            local_appdata,
            local_packages,
            roaming_appdata,
            locallow_appdata,
            program_data,
            program_files,
            personal_libraries,
            standard_app_containers,
        }
    }

    fn is_strictly_inside_local_packages(&self, norm: &str) -> bool {
        if let Some(pkgs) = &self.local_packages {
            if norm.len() > pkgs.len() + 1 && is_exact_or_under(norm, pkgs) {
                return true;
            }
        }
        // Also recognize any `<drive>:\users\<user>\appdata\local\packages\<family>`.
        if let Some(idx) = norm.find(r"\appdata\local\packages\") {
            return norm.len() > idx + r"\appdata\local\packages\".len();
        }
        false
    }

    fn is_inside_personal_library(&self, norm: &str) -> bool {
        if self
            .personal_libraries
            .iter()
            .any(|lib| is_exact_or_under(norm, lib))
        {
            return true;
        }
        // Fallback pattern for explicit non-default user profile paths.
        if let Some(rest) = strip_drive_users_prefix(norm) {
            if let Some((_, after_user)) = rest.split_once('\\') {
                let first = after_user.split('\\').next().unwrap_or("");
                if matches!(
                    first,
                    "documents" | "desktop" | "downloads" | "pictures" | "videos" | "music"
                ) {
                    return true;
                }
            }
        }
        false
    }

    /// Returns relative depth under the most specific standard app container (1 = direct child of
    /// `AppData\Local`, `Program Files`, etc.; 2 = `Vendor\App`).
    fn standard_container_depth(&self, norm: &str) -> Option<usize> {
        for root in &self.standard_app_containers {
            if let Some(rel) = norm.strip_prefix(root).and_then(|r| r.strip_prefix('\\')) {
                if !rel.is_empty() {
                    return Some(rel.split('\\').filter(|s| !s.is_empty()).count());
                }
            }
        }
        None
    }

    fn classify_container(&self, norm: &str, is_orig_install_dir: bool) -> ResidueContainerKind {
        if self.is_strictly_inside_local_packages(norm) {
            return ResidueContainerKind::AppxPackages;
        }
        if self.is_inside_personal_library(norm) {
            return ResidueContainerKind::PersonalLibrary;
        }
        if is_orig_install_dir {
            return ResidueContainerKind::InstallLocation;
        }
        if self
            .local_appdata
            .as_deref()
            .is_some_and(|r| is_exact_or_under(norm, r))
        {
            return ResidueContainerKind::LocalAppData;
        }
        if self
            .roaming_appdata
            .as_deref()
            .is_some_and(|r| is_exact_or_under(norm, r))
        {
            return ResidueContainerKind::RoamingAppData;
        }
        if self
            .locallow_appdata
            .as_deref()
            .is_some_and(|r| is_exact_or_under(norm, r))
        {
            return ResidueContainerKind::LocalLowAppData;
        }
        if self
            .program_data
            .as_deref()
            .is_some_and(|r| is_exact_or_under(norm, r))
        {
            return ResidueContainerKind::ProgramData;
        }
        if self
            .program_files
            .iter()
            .any(|r| is_exact_or_under(norm, r))
        {
            return ResidueContainerKind::ProgramFiles;
        }
        ResidueContainerKind::Other
    }
}

fn strip_drive_users_prefix(norm: &str) -> Option<&str> {
    let bytes = norm.as_bytes();
    if bytes.len() >= 10
        && bytes[0].is_ascii_alphabetic()
        && bytes[1] == b':'
        && &bytes[2..9] == b"\\users\\"
    {
        Some(&norm[9..])
    } else {
        None
    }
}

/// Builds a set of product-specific compact identifiers for remaining installed software
/// (display names & install directory leaf names, excluding broad vendor names).
fn collect_remaining_app_name_keys(
    remaining_attr: &SoftwareAttributionIndex,
) -> HashMap<String, Vec<(String, String)>> {
    let mut map: HashMap<String, Vec<(String, String)>> = HashMap::new();
    for entity in remaining_attr.entities() {
        let compact = compact_identifier(&entity.display_name);
        if compact.chars().count() >= 3 {
            map.entry(compact)
                .or_default()
                .push((entity.software_id.clone(), entity.display_name.clone()));
        }
        for dir in &entity.install_dirs {
            if let Some((_, leaf)) = dir.rsplit_once('\\') {
                let leaf_compact = compact_identifier(leaf);
                if leaf_compact.chars().count() >= 3 {
                    let entries = map.entry(leaf_compact).or_default();
                    if !entries.iter().any(|(id, _)| id == &entity.software_id) {
                        entries.push((entity.software_id.clone(), entity.display_name.clone()));
                    }
                }
            }
        }
    }
    map
}

fn push_conflict(
    conflicting_ids: &mut Vec<String>,
    conflicting_names: &mut Vec<String>,
    id: String,
    name: String,
) {
    if !conflicting_ids.contains(&id) {
        conflicting_ids.push(id);
    }
    if !conflicting_names.contains(&name) {
        conflicting_names.push(name);
    }
}

#[allow(clippy::too_many_arguments)]
fn check_shared_vendor_or_sibling_protection(
    display_path: &str,
    norm_path: &str,
    env: &EnvContext,
    env_roots: &EnvResidueRoots,
    remaining_attr: &SoftwareAttributionIndex,
    remaining_idx: &InstalledSoftwareIndex,
    remaining_app_keys: &HashMap<String, Vec<(String, String)>>,
    probe: &dyn ResidueFsProbe,
) -> Option<SharedVendorProtection> {
    let mut conflicting_ids: Vec<String> = Vec::new();
    let mut conflicting_names: Vec<String> = Vec::new();

    // 1. Direct install-directory overlap (exact, ancestor of an installed dir, or inside an
    //    installed dir) against every remaining installed software entity.
    for entity in remaining_attr.entities() {
        if entity
            .install_dirs
            .iter()
            .any(|inst| is_exact_or_under(inst, norm_path) || is_exact_or_under(norm_path, inst))
        {
            push_conflict(
                &mut conflicting_ids,
                &mut conflicting_names,
                entity.software_id.clone(),
                entity.display_name.clone(),
            );
        }
    }
    if !conflicting_ids.is_empty() {
        return Some(SharedVendorProtection {
            path: display_path.to_string(),
            conflicting_software_ids: conflicting_ids,
            reason: format!(
                "目录与仍在安装的软件安装路径重叠（{}），已自动保护剥离。",
                conflicting_names.join("、")
            ),
            conflicting_display_names: conflicting_names,
        });
    }

    // 2. Positive software attribution against remaining installed software (catches
    //    `ExactPath`, `StrongName`, and `PublisherContainer` such as `AppData\Local\JetBrains`
    //    or `AppData\Roaming\Adobe` when sibling software remains installed).
    if let Some(attr) = remaining_attr.match_directory_path(display_path, env) {
        push_conflict(
            &mut conflicting_ids,
            &mut conflicting_names,
            attr.software_id.clone(),
            attr.display_name.clone(),
        );
        return Some(SharedVendorProtection {
            path: display_path.to_string(),
            conflicting_software_ids: conflicting_ids,
            conflicting_display_names: conflicting_names,
            reason: format!(
                "检测到该目录仍被本机在装软件或共享厂商套件占用（{}：{}），已自动保护剥离。",
                attr.display_name, attr.reason
            ),
        });
    }

    // 3. Direct child directory cross-check: if any immediate child belongs to remaining installed
    //    software, this directory is a shared parent container and must be stripped.
    for child in probe.list_child_dirs(display_path) {
        let child_norm = normalize_path_for_hash(&child);
        if let Some(attr) = remaining_attr.match_directory_path(&child, env) {
            push_conflict(
                &mut conflicting_ids,
                &mut conflicting_names,
                attr.software_id,
                attr.display_name,
            );
        } else if remaining_idx.matches_installed_path(&child_norm) {
            push_conflict(
                &mut conflicting_ids,
                &mut conflicting_names,
                format!("path:{child_norm}"),
                child
                    .rsplit_once('\\')
                    .map(|(_, leaf)| leaf.to_string())
                    .unwrap_or_else(|| child.clone()),
            );
        }
    }
    if !conflicting_ids.is_empty() {
        return Some(SharedVendorProtection {
            path: display_path.to_string(),
            conflicting_software_ids: conflicting_ids,
            reason: format!(
                "目录包含仍在安装软件的子目录（{}），判定为跨软件共享容器并自动保护剥离。",
                conflicting_names.join("、")
            ),
            conflicting_display_names: conflicting_names,
        });
    }

    // 4. Depth-1 vendor/app folder cross-check via `InstalledSoftwareIndex` (catches vendor
    //    containers inferred from remaining install paths such as `Tencent` when QQ remains
    //    installed even if publisher strings vary).
    let leaf = norm_path
        .rsplit_once('\\')
        .map(|(_, l)| l)
        .unwrap_or(norm_path);
    let container_depth = env_roots.standard_container_depth(norm_path);
    if container_depth == Some(1) {
        if remaining_idx.matches_installed_path(norm_path)
            || remaining_idx.matches_installed_name(leaf)
        {
            return Some(SharedVendorProtection {
                path: display_path.to_string(),
                conflicting_software_ids: vec![format!("vendor:{leaf}")],
                conflicting_display_names: vec![leaf.to_string()],
                reason: format!(
                    "深度 1 应用/厂商目录 '{leaf}' 仍匹配本机在装软件或其发行商信号，已自动保护剥离。"
                ),
            });
        }
    } else {
        // For depth >= 2 (e.g. `AppData\Local\JetBrains\PyCharm2024.3`), protect if the leaf
        // itself matches a remaining installed product name or install path, without falsely
        // blocking a distinct uninstalled product like `IntelliJIdea2024.3` under `JetBrains`.
        if remaining_idx.matches_installed_path(norm_path) {
            return Some(SharedVendorProtection {
                path: display_path.to_string(),
                conflicting_software_ids: vec![format!("path:{norm_path}")],
                conflicting_display_names: vec![leaf.to_string()],
                reason: format!(
                    "路径 '{display_path}' 仍被本机已安装软件安装路径覆盖，已自动保护剥离。"
                ),
            });
        }
        let leaf_compact = compact_identifier(leaf);
        if let Some(matches) = remaining_app_keys.get(&leaf_compact) {
            for (id, name) in matches {
                push_conflict(
                    &mut conflicting_ids,
                    &mut conflicting_names,
                    id.clone(),
                    name.clone(),
                );
            }
            return Some(SharedVendorProtection {
                path: display_path.to_string(),
                conflicting_software_ids: conflicting_ids,
                reason: format!(
                    "子目录 '{leaf}' 匹配仍在安装的兄弟应用（{}），已自动保护剥离。",
                    conflicting_names.join("、")
                ),
                conflicting_display_names: conflicting_names,
            });
        }
    }

    None
}

fn build_selectable_candidate(
    display_path: String,
    norm_path: String,
    container: ResidueContainerKind,
    is_orig_install_dir: bool,
    stats: ResiduePathStats,
) -> UninstallResidueCandidate {
    let is_empty_dir = stats.is_dir && stats.file_count == 0;
    let in_personal_library = container == ResidueContainerKind::PersonalLibrary;

    let mut manual_reasons: Vec<String> = Vec::new();
    if in_personal_library {
        manual_reasons.push("位于个人文档/桌面/下载目录内，可能包含用户个人文件".to_string());
    }
    if stats.has_personal_documents {
        let preview: Vec<String> = stats
            .personal_doc_extensions
            .iter()
            .take(5)
            .map(|e| format!(".{e}"))
            .collect();
        manual_reasons.push(format!(
            "目录内检测到个人文档/创作工程/数据库或存档文件（{}）",
            preview.join(" / ")
        ));
    }
    if stats.has_executables {
        manual_reasons.push(format!(
            "目录内仍残余 {} 个可执行文件或动态库（.exe/.dll），清理前请确认非共享或绿色软件",
            stats.executable_count
        ));
    }

    let requires_manual_review = !manual_reasons.is_empty();
    let is_high_confidence_container =
        is_orig_install_dir || container == ResidueContainerKind::LocalAppData;

    let (confidence, default_selected, reason) = if !requires_manual_review
        && is_high_confidence_container
    {
        let reason = if is_orig_install_dir {
            if is_empty_dir {
                "原安装目录空壳残留（确认已卸载且无在装归属），建议移入隔离区观察。".to_string()
            } else {
                "原安装目录非可执行残余（确认已卸载且无在装归属、不含个人文档），建议移入隔离区观察。"
                        .to_string()
            }
        } else {
            "AppData\\Local 下无在装归属的应用缓存/运行残留（不含个人文档与可执行体），建议移入隔离区观察。"
                    .to_string()
        };
        (ResidueConfidence::High, true, reason)
    } else {
        let reason = if requires_manual_review {
            format!(
                "低置信/需人工复核残留（默认不勾选）：{}；仅支持移入隔离区可逆回收。",
                manual_reasons.join("；")
            )
        } else {
            match container {
                    ResidueContainerKind::RoamingAppData => {
                        "AppData\\Roaming 应用配置/同步数据残留（默认不勾选，确认无需保留配置后再移入隔离区）。"
                            .to_string()
                    }
                    ResidueContainerKind::ProgramData => {
                        "ProgramData 共享配置/缓存残留（默认不勾选，确认无其他组件依赖后再移入隔离区）。"
                            .to_string()
                    }
                    ResidueContainerKind::LocalLowAppData => {
                        "AppData\\LocalLow 低权限应用数据残留（默认不勾选，请人工核对后再移入隔离区）。"
                            .to_string()
                    }
                    _ => "已卸载软件关联数据残留（默认不勾选，请人工核对后再移入隔离区）。"
                        .to_string(),
                }
        };
        (ResidueConfidence::Medium, false, reason)
    };

    UninstallResidueCandidate {
        path: display_path,
        normalized_path: norm_path,
        container,
        confidence,
        selectable: true,
        default_selected,
        requires_manual_review,
        manual_review_reason: if manual_reasons.is_empty() {
            None
        } else {
            Some(manual_reasons.join("；"))
        },
        read_only_guidance: None,
        size_bytes: stats.size_bytes,
        file_count: stats.file_count,
        is_empty_dir,
        has_executables: stats.has_executables,
        executable_count: stats.executable_count,
        has_personal_documents: stats.has_personal_documents,
        personal_doc_extensions: stats.personal_doc_extensions,
        stats_truncated: stats.truncated,
        reason,
    }
}

fn deduplicate_nested_candidates(
    mut candidates: Vec<UninstallResidueCandidate>,
) -> Vec<UninstallResidueCandidate> {
    // Sort parents before descendants by path length ASC so ancestors are kept first.
    candidates.sort_by(|a, b| {
        a.normalized_path
            .len()
            .cmp(&b.normalized_path.len())
            .then_with(|| a.normalized_path.cmp(&b.normalized_path))
    });

    let mut kept: Vec<UninstallResidueCandidate> = Vec::with_capacity(candidates.len());
    for cand in candidates {
        let covered_by_parent = kept
            .iter()
            .any(|parent| is_exact_or_under(&cand.normalized_path, &parent.normalized_path));
        if !covered_by_parent {
            kept.push(cand);
        }
    }
    kept
}

#[cfg(windows)]
fn is_metadata_reparse_point(meta: &fs::Metadata) -> bool {
    use std::os::windows::fs::MetadataExt;
    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
    (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0
}

#[cfg(not(windows))]
fn is_metadata_reparse_point(meta: &fs::Metadata) -> bool {
    meta.file_type().is_symlink()
}

#[cfg(windows)]
fn physical_or_logical_file_size(path: &Path, meta: &fs::Metadata) -> u64 {
    use std::os::windows::ffi::OsStrExt;
    use windows::core::PCWSTR;
    use windows::Win32::Foundation::GetLastError;
    use windows::Win32::Storage::FileSystem::{GetCompressedFileSizeW, INVALID_FILE_SIZE};

    let wide: Vec<u16> = path
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    let mut high: u32 = 0;
    // SAFETY: `wide` is NUL-terminated and outlives the call.
    let low = unsafe { GetCompressedFileSizeW(PCWSTR(wide.as_ptr()), Some(&mut high)) };
    if low == INVALID_FILE_SIZE && unsafe { GetLastError().0 } != 0 {
        return meta.len();
    }
    ((high as u64) << 32) | (low as u64)
}

#[cfg(not(windows))]
fn physical_or_logical_file_size(_path: &Path, meta: &fs::Metadata) -> u64 {
    meta.len()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::inventory::{AppxPackageEntry, AppxSource, UninstallEntry, UninstallSource};

    fn test_env() -> EnvContext {
        EnvContext::from_user_profile(r"C:\Users\Alice")
    }

    fn make_win32_entry(
        key: &str,
        display_name: &str,
        publisher: Option<&str>,
        install_loc: Option<&str>,
    ) -> UninstallEntry {
        UninstallEntry {
            registry_key: key.to_string(),
            source: UninstallSource::Hklm64,
            display_name: Some(display_name.to_string()),
            publisher: publisher.map(ToString::to_string),
            install_location: install_loc.map(ToString::to_string),
            uninstall_string: None,
            display_icon: None,
            is_system_component: false,
        }
    }

    fn make_appx_entry(full_name: &str, pkg_name: &str, family: &str) -> AppxPackageEntry {
        AppxPackageEntry {
            package_full_name: full_name.to_string(),
            package_name: pkg_name.to_string(),
            package_family_name: family.to_string(),
            source: AppxSource::UserRepository,
            display_name: Some(pkg_name.to_string()),
            install_location: None,
        }
    }

    #[test]
    fn hard_gate_blocks_residue_scan_when_win32_software_still_installed() {
        let env = test_env();
        let blacklist = ProtectedBlacklist::from_env(&env);
        let target = UninstallWatchTarget {
            software_id: "win32:acmeapp".to_string(),
            display_name: "Acme Studio".to_string(),
            publisher: Some("Acme Corp".to_string()),
            install_kind: SoftwareInstallKind::Win32,
            registry_key: Some("AcmeStudio_is1".to_string()),
            package_family_name: None,
            install_dirs: vec![r"C:\Program Files\Acme Studio".to_string()],
            before_paths: vec![r"C:\Users\Alice\AppData\Local\Acme Studio".to_string()],
        };
        let fresh_inventory = InstalledSoftwareInventory::from_entries(
            vec![make_win32_entry(
                "AcmeStudio_is1",
                "Acme Studio",
                Some("Acme Corp"),
                Some(r"C:\Program Files\Acme Studio"),
            )],
            vec![],
        );
        let mut probe = MockResidueFsProbe::new();
        probe.insert_path(
            r"C:\Users\Alice\AppData\Local\Acme Studio",
            ResiduePathStats {
                exists: true,
                is_dir: true,
                size_bytes: 50_000_000,
                file_count: 100,
                ..ResiduePathStats::default()
            },
        );

        let report = review_uninstall_residue_with_probe(
            &target,
            &fresh_inventory,
            &env,
            &blacklist,
            &probe,
        );
        assert_eq!(report.status, ResidueScanStatus::StillInstalled);
        assert!(!report.verification.is_uninstalled);
        assert!(matches!(
            report.verification.still_present_match,
            Some(UninstallStillPresentMatch::RegistryKey(_))
        ));
        assert!(report.candidates.is_empty());
        assert_eq!(report.total_selectable_bytes, 0);
    }

    #[test]
    fn hard_gate_fails_closed_when_inventory_is_empty() {
        let env = test_env();
        let blacklist = ProtectedBlacklist::from_env(&env);
        let target = UninstallWatchTarget {
            software_id: "win32:acmeapp".to_string(),
            display_name: "Acme Studio".to_string(),
            publisher: None,
            install_kind: SoftwareInstallKind::Win32,
            registry_key: Some("AcmeStudio_is1".to_string()),
            package_family_name: None,
            install_dirs: vec![r"C:\Program Files\Acme Studio".to_string()],
            before_paths: vec![],
        };
        let empty_inventory = InstalledSoftwareInventory::default();
        let probe = MockResidueFsProbe::new();

        let report = review_uninstall_residue_with_probe(
            &target,
            &empty_inventory,
            &env,
            &blacklist,
            &probe,
        );
        assert_eq!(report.status, ResidueScanStatus::StillInstalled);
        assert!(!report.verification.is_uninstalled);
        assert_eq!(
            report.verification.still_present_match,
            Some(UninstallStillPresentMatch::InventoryUnavailable)
        );
        assert!(report.candidates.is_empty());
    }

    #[test]
    fn shared_vendor_protection_strips_jetbrains_root_but_keeps_uninstalled_idea_subdir() {
        let env = test_env();
        let blacklist = ProtectedBlacklist::from_env(&env);
        let target = UninstallWatchTarget {
            software_id: "win32:intellijidea".to_string(),
            display_name: "IntelliJ IDEA 2024.3".to_string(),
            publisher: Some("JetBrains s.r.o.".to_string()),
            install_kind: SoftwareInstallKind::Win32,
            registry_key: Some("IntelliJ IDEA 2024.3".to_string()),
            package_family_name: None,
            install_dirs: vec![r"C:\Program Files\JetBrains\IntelliJ IDEA 2024.3".to_string()],
            before_paths: vec![
                r"C:\Program Files\JetBrains".to_string(),
                r"C:\Users\Alice\AppData\Local\JetBrains".to_string(),
                r"C:\Users\Alice\AppData\Local\JetBrains\IntelliJIdea2024.3".to_string(),
                r"C:\Users\Alice\AppData\Local\JetBrains\PyCharm2024.3".to_string(),
                r"C:\Users\Alice\AppData\Roaming\JetBrains\IntelliJIdea2024.3".to_string(),
            ],
        };

        // PyCharm from JetBrains is STILL installed!
        let fresh_inventory = InstalledSoftwareInventory::from_entries(
            vec![make_win32_entry(
                "PyCharm 2024.3",
                "PyCharm 2024.3",
                Some("JetBrains s.r.o."),
                Some(r"C:\Program Files\JetBrains\PyCharm 2024.3"),
            )],
            vec![],
        );

        let mut probe = MockResidueFsProbe::new();
        probe.insert_path(
            r"C:\Program Files\JetBrains",
            ResiduePathStats {
                exists: true,
                is_dir: true,
                size_bytes: 2_000_000_000,
                file_count: 5000,
                ..ResiduePathStats::default()
            },
        );
        probe.insert_path(
            r"C:\Program Files\JetBrains\IntelliJ IDEA 2024.3",
            ResiduePathStats {
                exists: true,
                is_dir: true,
                size_bytes: 0,
                file_count: 0,
                ..ResiduePathStats::default()
            },
        );
        probe.insert_path(
            r"C:\Users\Alice\AppData\Local\JetBrains",
            ResiduePathStats {
                exists: true,
                is_dir: true,
                size_bytes: 900_000_000,
                file_count: 1000,
                ..ResiduePathStats::default()
            },
        );
        probe.insert_child_dirs(
            r"C:\Users\Alice\AppData\Local\JetBrains",
            vec![
                r"C:\Users\Alice\AppData\Local\JetBrains\IntelliJIdea2024.3".to_string(),
                r"C:\Users\Alice\AppData\Local\JetBrains\PyCharm2024.3".to_string(),
            ],
        );
        probe.insert_path(
            r"C:\Users\Alice\AppData\Local\JetBrains\IntelliJIdea2024.3",
            ResiduePathStats {
                exists: true,
                is_dir: true,
                size_bytes: 400_000_000,
                file_count: 420,
                ..ResiduePathStats::default()
            },
        );
        probe.insert_path(
            r"C:\Users\Alice\AppData\Local\JetBrains\PyCharm2024.3",
            ResiduePathStats {
                exists: true,
                is_dir: true,
                size_bytes: 500_000_000,
                file_count: 580,
                ..ResiduePathStats::default()
            },
        );
        probe.insert_path(
            r"C:\Users\Alice\AppData\Roaming\JetBrains\IntelliJIdea2024.3",
            ResiduePathStats {
                exists: true,
                is_dir: true,
                size_bytes: 20_000_000,
                file_count: 80,
                ..ResiduePathStats::default()
            },
        );

        let report = review_uninstall_residue_with_probe(
            &target,
            &fresh_inventory,
            &env,
            &blacklist,
            &probe,
        );
        assert_eq!(report.status, ResidueScanStatus::ResidueReady);
        assert!(report.verification.is_uninstalled);

        // Shared vendor folders + sibling PyCharm folder must ALL be protected!
        let protected_norms: HashSet<String> = report
            .protected_shared_paths
            .iter()
            .map(|p| normalize_path_for_hash(&p.path))
            .collect();
        assert!(protected_norms.contains(r"c:\program files\jetbrains"));
        assert!(protected_norms.contains(r"c:\users\alice\appdata\local\jetbrains"));
        assert!(protected_norms.contains(r"c:\users\alice\appdata\local\jetbrains\pycharm2024.3"));

        // IntelliJ IDEA specific leftovers remain selectable with expected confidence tiers.
        let by_norm: HashMap<&str, &UninstallResidueCandidate> = report
            .candidates
            .iter()
            .map(|c| (c.normalized_path.as_str(), c))
            .collect();
        assert_eq!(by_norm.len(), 3);

        let shell = by_norm[r"c:\program files\jetbrains\intellij idea 2024.3"];
        assert_eq!(shell.confidence, ResidueConfidence::High);
        assert!(shell.default_selected);
        assert!(shell.is_empty_dir);

        let local_cache = by_norm[r"c:\users\alice\appdata\local\jetbrains\intellijidea2024.3"];
        assert_eq!(local_cache.confidence, ResidueConfidence::High);
        assert!(local_cache.default_selected);

        let roaming_cfg = by_norm[r"c:\users\alice\appdata\roaming\jetbrains\intellijidea2024.3"];
        assert_eq!(roaming_cfg.confidence, ResidueConfidence::Medium);
        assert!(!roaming_cfg.default_selected);

        assert_eq!(report.default_selected_bytes, 400_000_000);
        assert_eq!(report.total_selectable_bytes, 420_000_000);
    }

    #[test]
    fn personal_docs_and_libraries_force_manual_review_and_default_unselected() {
        let env = test_env();
        let blacklist = ProtectedBlacklist::from_env(&env);
        let target = UninstallWatchTarget {
            software_id: "win32:videoeditor".to_string(),
            display_name: "PixelCut Pro".to_string(),
            publisher: Some("PixelCut Labs".to_string()),
            install_kind: SoftwareInstallKind::Win32,
            registry_key: Some("PixelCutPro".to_string()),
            package_family_name: None,
            install_dirs: vec![r"C:\Program Files\PixelCut Pro".to_string()],
            before_paths: vec![
                r"C:\Users\Alice\Documents\PixelCut Projects".to_string(),
                r"C:\Users\Alice\AppData\Local\PixelCut Pro".to_string(),
            ],
        };
        let fresh_inventory = InstalledSoftwareInventory::from_entries(
            vec![make_win32_entry(
                "OtherApp",
                "Other App",
                Some("Other Co"),
                Some(r"C:\Program Files\Other App"),
            )],
            vec![],
        );

        let mut probe = MockResidueFsProbe::new();
        // Original install dir already deleted by uninstaller.
        // Documents project folder.
        probe.insert_path(
            r"C:\Users\Alice\Documents\PixelCut Projects",
            ResiduePathStats {
                exists: true,
                is_dir: true,
                size_bytes: 120_000_000,
                file_count: 15,
                has_personal_documents: true,
                personal_doc_extensions: vec!["prproj".to_string(), "psd".to_string()],
                ..ResiduePathStats::default()
            },
        );
        // AppData\Local folder that happens to contain a SQLite database.
        probe.insert_path(
            r"C:\Users\Alice\AppData\Local\PixelCut Pro",
            ResiduePathStats {
                exists: true,
                is_dir: true,
                size_bytes: 30_000_000,
                file_count: 10,
                has_personal_documents: true,
                personal_doc_extensions: vec!["sqlite".to_string()],
                ..ResiduePathStats::default()
            },
        );

        let report = review_uninstall_residue_with_probe(
            &target,
            &fresh_inventory,
            &env,
            &blacklist,
            &probe,
        );
        assert_eq!(report.status, ResidueScanStatus::ResidueReady);
        assert_eq!(report.removed_by_uninstaller_paths.len(), 1);
        assert_eq!(report.candidates.len(), 2);
        for cand in &report.candidates {
            assert_eq!(cand.confidence, ResidueConfidence::Medium);
            assert!(cand.selectable);
            assert!(!cand.default_selected);
            assert!(cand.requires_manual_review);
            assert!(cand.manual_review_reason.is_some());
        }
        assert_eq!(report.default_selected_bytes, 0);
        assert_eq!(report.total_selectable_bytes, 150_000_000);
    }

    #[test]
    fn blacklist_anti_cheat_reparse_blocked_and_appx_packages_are_readonly_protected() {
        let env = test_env();
        let blacklist = ProtectedBlacklist::from_env(&env);
        let target = UninstallWatchTarget {
            software_id: "appx:acme.storeapp_8wekyb3d8bbwe".to_string(),
            display_name: "Acme Store App".to_string(),
            publisher: Some("Acme".to_string()),
            install_kind: SoftwareInstallKind::Appx,
            registry_key: None,
            package_family_name: Some("Acme.StoreApp_8wekyb3d8bbwe".to_string()),
            install_dirs: vec![],
            before_paths: vec![
                r"C:\Users\Alice\AppData\Local\Packages\Acme.StoreApp_8wekyb3d8bbwe".to_string(),
                r"C:\Windows\Temp\AcmeTemp".to_string(),
                r"C:\Users\Alice\OneDrive\AcmeSync".to_string(),
                r"C:\Program Files\AcmeGame\EasyAntiCheat".to_string(),
                r"C:\Users\Alice\AppData\Local\AcmeSymlink".to_string(),
            ],
        };
        let fresh_inventory = InstalledSoftwareInventory::from_entries(
            vec![],
            vec![make_appx_entry(
                "Other.App_1.0.0.0_x64__8wekyb3d8bbwe",
                "Other.App",
                "Other.App_8wekyb3d8bbwe",
            )],
        );

        let mut probe = MockResidueFsProbe::new();
        for p in &target.before_paths {
            let is_reparse = p.ends_with("AcmeSymlink");
            probe.insert_path(
                p,
                ResiduePathStats {
                    exists: true,
                    is_dir: true,
                    is_reparse_point: is_reparse,
                    size_bytes: 10_000_000,
                    file_count: 12,
                    ..ResiduePathStats::default()
                },
            );
        }

        let report = review_uninstall_residue_with_probe(
            &target,
            &fresh_inventory,
            &env,
            &blacklist,
            &probe,
        );
        assert_eq!(report.status, ResidueScanStatus::ResidueReady);
        // Only the Appx Packages entry should appear, strictly read-only Protected.
        assert_eq!(report.candidates.len(), 1);
        let appx_cand = &report.candidates[0];
        assert_eq!(appx_cand.confidence, ResidueConfidence::Protected);
        assert!(!appx_cand.selectable);
        assert!(!appx_cand.default_selected);
        assert!(appx_cand.read_only_guidance.is_some());
        assert_eq!(report.total_selectable_bytes, 0);

        // Windows\Temp, OneDrive, EasyAntiCheat, and symlink must ALL be blocked.
        assert_eq!(report.blocked_paths.len(), 4);
    }

    #[test]
    fn disk_probe_detects_executables_and_personal_documents_on_real_temp_dirs() {
        let unique = format!(
            "diskpulse-e62a-residue-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        );
        let root = std::env::temp_dir().join(unique);
        let cache_dir = root.join("AppData").join("Local").join("DeadApp");
        let docs_dir = root.join("Documents").join("DeadApp");
        let exe_dir = root.join("Program Files").join("DeadApp");
        fs::create_dir_all(&cache_dir).unwrap();
        fs::create_dir_all(&docs_dir).unwrap();
        fs::create_dir_all(&exe_dir).unwrap();

        fs::write(cache_dir.join("shader.cache"), vec![1u8; 4096]).unwrap();
        fs::write(docs_dir.join("report.docx"), vec![2u8; 2048]).unwrap();
        fs::write(exe_dir.join("leftover.dll"), vec![3u8; 1024]).unwrap();

        let mut env = EnvContext::new();
        env.set("SYSTEMDRIVE", "C:");
        env.set("SYSTEMROOT", r"C:\Windows");
        env.set("USERPROFILE", root.to_string_lossy().as_ref());
        env.set(
            "LOCALAPPDATA",
            root.join("AppData")
                .join("Local")
                .to_string_lossy()
                .as_ref(),
        );
        env.set(
            "APPDATA",
            root.join("AppData")
                .join("Roaming")
                .to_string_lossy()
                .as_ref(),
        );
        env.set(
            "PROGRAMFILES",
            root.join("Program Files").to_string_lossy().as_ref(),
        );
        let blacklist = ProtectedBlacklist::from_env(&env);

        let target = UninstallWatchTarget {
            software_id: "win32:deadapp".to_string(),
            display_name: "DeadApp".to_string(),
            publisher: Some("DeadCorp".to_string()),
            install_kind: SoftwareInstallKind::Win32,
            registry_key: Some("DeadApp".to_string()),
            package_family_name: None,
            install_dirs: vec![exe_dir.to_string_lossy().into_owned()],
            before_paths: vec![
                cache_dir.to_string_lossy().into_owned(),
                docs_dir.to_string_lossy().into_owned(),
            ],
        };
        let fresh_inventory = InstalledSoftwareInventory::from_entries(
            vec![make_win32_entry(
                "AliveApp",
                "AliveApp",
                Some("AliveCorp"),
                Some(r"C:\Program Files\AliveApp"),
            )],
            vec![],
        );

        let report = review_uninstall_residue_on_disk(&target, &fresh_inventory, &env, &blacklist);
        let _ = fs::remove_dir_all(&root);

        assert_eq!(report.status, ResidueScanStatus::ResidueReady);
        assert_eq!(report.candidates.len(), 3);

        let cache = report
            .candidates
            .iter()
            .find(|c| c.container == ResidueContainerKind::LocalAppData)
            .expect("cache candidate");
        assert_eq!(cache.confidence, ResidueConfidence::High);
        assert!(cache.default_selected);
        assert!(!cache.has_executables);
        assert!(!cache.has_personal_documents);

        let docs = report
            .candidates
            .iter()
            .find(|c| c.container == ResidueContainerKind::PersonalLibrary)
            .expect("docs candidate");
        assert_eq!(docs.confidence, ResidueConfidence::Medium);
        assert!(!docs.default_selected);
        assert!(docs.has_personal_documents);
        assert!(docs.personal_doc_extensions.contains(&"docx".to_string()));

        let exe = report
            .candidates
            .iter()
            .find(|c| c.container == ResidueContainerKind::InstallLocation)
            .expect("install_location candidate");
        assert_eq!(exe.confidence, ResidueConfidence::Medium);
        assert!(!exe.default_selected);
        assert!(exe.has_executables);
        assert_eq!(exe.executable_count, 1);
    }

    #[test]
    fn hard_gate_catches_appx_still_installed_and_win32_by_install_location() {
        let env = test_env();
        let blacklist = ProtectedBlacklist::from_env(&env);

        // Appx still present by PackageFamilyName.
        let appx_target = UninstallWatchTarget {
            software_id: "appx:acme.notes_8wekyb3d8bbwe".to_string(),
            display_name: "Acme Notes".to_string(),
            publisher: None,
            install_kind: SoftwareInstallKind::Appx,
            registry_key: None,
            package_family_name: Some("Acme.Notes_8wekyb3d8bbwe".to_string()),
            install_dirs: vec![],
            before_paths: vec![],
        };
        let inv = InstalledSoftwareInventory::from_entries(
            vec![make_win32_entry(
                "ChangedGuidKey",
                "Renamed App",
                Some("Acme"),
                Some(r"C:\Program Files\Acme Shared"),
            )],
            vec![make_appx_entry(
                "Acme.Notes_2.0.0.0_x64__8wekyb3d8bbwe",
                "Acme.Notes",
                "Acme.Notes_8wekyb3d8bbwe",
            )],
        );
        let probe = MockResidueFsProbe::new();
        let appx_rep =
            review_uninstall_residue_with_probe(&appx_target, &inv, &env, &blacklist, &probe);
        assert_eq!(appx_rep.status, ResidueScanStatus::StillInstalled);
        assert!(matches!(
            appx_rep.verification.still_present_match,
            Some(UninstallStillPresentMatch::PackageFamilyName(_))
        ));

        // Win32 key changed after repair/upgrade, but install_location still matches.
        let win32_target = UninstallWatchTarget {
            software_id: "win32:oldkey".to_string(),
            display_name: "Old Name".to_string(),
            publisher: Some("Acme".to_string()),
            install_kind: SoftwareInstallKind::Win32,
            registry_key: Some("OldGuidKey".to_string()),
            package_family_name: None,
            install_dirs: vec![r"C:\Program Files\Acme Shared".to_string()],
            before_paths: vec![r"C:\Users\Alice\AppData\Local\Acme".to_string()],
        };
        let win32_rep =
            review_uninstall_residue_with_probe(&win32_target, &inv, &env, &blacklist, &probe);
        assert_eq!(win32_rep.status, ResidueScanStatus::StillInstalled);
        assert!(matches!(
            win32_rep.verification.still_present_match,
            Some(UninstallStillPresentMatch::InstallLocation(_))
        ));
    }

    #[test]
    fn no_residue_status_and_parent_child_dedup_when_all_vendor_apps_uninstalled() {
        let env = test_env();
        let blacklist = ProtectedBlacklist::from_env(&env);
        let fresh_inventory = InstalledSoftwareInventory::from_entries(
            vec![make_win32_entry(
                "UnrelatedApp",
                "Unrelated App",
                Some("OtherVendor"),
                Some(r"C:\Program Files\Unrelated App"),
            )],
            vec![],
        );

        // Case 1: uninstaller cleanly removed everything -> NoResidue.
        let clean_target = UninstallWatchTarget {
            software_id: "win32:solo".to_string(),
            display_name: "SoloTool".to_string(),
            publisher: Some("SoloVendor".to_string()),
            install_kind: SoftwareInstallKind::Win32,
            registry_key: Some("SoloTool".to_string()),
            package_family_name: None,
            install_dirs: vec![r"C:\Program Files\SoloTool".to_string()],
            before_paths: vec![r"C:\Users\Alice\AppData\Local\SoloTool".to_string()],
        };
        let empty_probe = MockResidueFsProbe::new();
        let clean_rep = review_uninstall_residue_with_probe(
            &clean_target,
            &fresh_inventory,
            &env,
            &blacklist,
            &empty_probe,
        );
        assert_eq!(clean_rep.status, ResidueScanStatus::NoResidue);
        assert_eq!(clean_rep.removed_by_uninstaller_paths.len(), 2);

        // Case 2: parent + child both remain & no sibling apps -> deduplicated to parent only.
        let mut dedup_probe = MockResidueFsProbe::new();
        dedup_probe.insert_path(
            r"C:\Users\Alice\AppData\Local\SoloTool",
            ResiduePathStats {
                exists: true,
                is_dir: true,
                size_bytes: 80_000_000,
                file_count: 200,
                ..ResiduePathStats::default()
            },
        );
        dedup_probe.insert_path(
            r"C:\Users\Alice\AppData\Local\SoloTool\Cache",
            ResiduePathStats {
                exists: true,
                is_dir: true,
                size_bytes: 60_000_000,
                file_count: 150,
                ..ResiduePathStats::default()
            },
        );
        let mut dedup_target = clean_target;
        dedup_target
            .before_paths
            .push(r"C:\Users\Alice\AppData\Local\SoloTool\Cache".to_string());
        let dedup_rep = review_uninstall_residue_with_probe(
            &dedup_target,
            &fresh_inventory,
            &env,
            &blacklist,
            &dedup_probe,
        );
        assert_eq!(dedup_rep.status, ResidueScanStatus::ResidueReady);
        assert_eq!(dedup_rep.candidates.len(), 1);
        assert_eq!(
            dedup_rep.candidates[0].normalized_path,
            r"c:\users\alice\appdata\local\solotool"
        );
        assert_eq!(dedup_rep.total_selectable_bytes, 80_000_000);
    }
}
