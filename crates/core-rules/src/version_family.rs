//! Multi-version software family discovery (`VersionFamilyAdapter`, Spec 09 §8.1).
//!
//! Runs purely against an already-scanned in-memory [`DirectoryTree`] plus lightweight read-only
//! active-version signals (zero full-disk secondary I/O, zero UAC):
//! 1. **JetBrains** historical major versions (`%LOCALAPPDATA%\JetBrains\<Product><YYYY.N>`,
//!    `%APPDATA%\JetBrains\<Product><YYYY.N>`).
//! 2. **Electron / Squirrel** old versions (`%LOCALAPPDATA%\<App>\app-<semver>`), hard-excluding
//!    OneDrive and Windows/Microsoft system components.
//! 3. **IM / Browser** parallel version directories (WeChat `[3.9.x.y]` / Weixin `4.0.x.y`,
//!    Chrome / Edge / Brave / Vivaldi `Application\<major.minor.build.patch>`), hard-excluding
//!    `EdgeCore` / `EdgeWebView` and single-version directories.
//! 4. **Dev SDK / Runtime** version managers (`.rustup\toolchains\*`, `nvm\v*`,
//!    `.pyenv\versions\*`, `uv\python\*`, `.gradle\wrapper\dists\*`,
//!    `Android\Sdk\(ndk|platforms|build-tools)\*`), strictly forcing `default_selected = false`.
//!
//! **Hard safety invariants**:
//! - Families with `< 2` distinct parsed versions NEVER emit cleanup candidates.
//! - The union of all active signals AND the highest semantic version are locked as
//!   [`VersionEntryDisposition::ProtectedActive`] and must NEVER be selected or quarantined.
//! - Eligible old versions are strictly quarantine-only (`quarantine_only == true`), never
//!   mapped to `RiskLevel::Safe` or direct-delete.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fs;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use core_mft::{DirectoryTree, NodeId};
use core_protocol::normalize_path_for_hash;
use serde::{Deserialize, Serialize};

use crate::blacklist::{is_exact_or_under, ProtectedBlacklist};
use crate::env::{normalize_display_path, EnvContext};
use crate::inventory::{
    compact_identifier, extract_dir_from_registry_value, InstalledSoftwareInventory,
};
use crate::path_probes::MAX_PROBE_FILE_BYTES;

/// Default minimum reclaimable allocated bytes for a version family candidate (1 MiB).
pub const DEFAULT_VERSION_FAMILY_MIN_BYTES: u64 = 1024 * 1024;
/// Default recent-activity window (in days) that disables default selection for JetBrains old
/// versions (`Spec 09 §8.1`).
pub const DEFAULT_JETBRAINS_RECENT_PROTECT_DAYS: u32 = 30;
/// Default recent-activity window (in days) that locks SDK / Runtime versions as
/// `ProtectedActive` (`Spec 09 §8.1`).
pub const DEFAULT_SDK_RECENT_PROTECT_DAYS: u32 = 60;

const MS_PER_DAY: i64 = 86_400_000;

/// Supported multi-version software family taxonomy (`Spec 09 §8.1`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VersionFamilyKind {
    Jetbrains,
    ElectronSquirrel,
    ImBrowser,
    SdkRuntime,
}

impl VersionFamilyKind {
    /// All 4 supported version family categories in canonical display order.
    pub const ALL: [Self; 4] = [
        Self::Jetbrains,
        Self::ElectronSquirrel,
        Self::ImBrowser,
        Self::SdkRuntime,
    ];

    /// Canonical Chinese display label for UI cards and badges.
    pub const fn display_name(self) -> &'static str {
        match self {
            Self::Jetbrains => "JetBrains 历史大版本",
            Self::ElectronSquirrel => "Electron / Squirrel 应用旧版",
            Self::ImBrowser => "IM / 浏览器并行版本",
            Self::SdkRuntime => "开发 SDK / 运行时版本",
        }
    }
}

/// Confidence tier of a detected multi-version family (`Spec 09 §8.1`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VersionConfidence {
    Low,
    Medium,
    High,
}

/// Active-version evidence signal contributing to the hard-protection union (`Spec 09 §8.1`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VersionProtectionSignal {
    HighestVersion,
    RunningProcess,
    InstalledInventory,
    ShortcutTarget,
    ToolboxHistory,
    VisualElementsManifest,
    RustupSettings,
    PathEnvironment,
    RecentActivity,
    RollingChannel,
}

impl VersionProtectionSignal {
    /// Concise Chinese label explaining why this version is locked as active/protected.
    pub const fn label(self) -> &'static str {
        match self {
            Self::HighestVersion => "家族最高版本",
            Self::RunningProcess => "运行中进程路径命中",
            Self::InstalledInventory => "本机已安装清单/注册表命中",
            Self::ShortcutTarget => "桌面/开始菜单快捷方式指向",
            Self::ToolboxHistory => "JetBrains Toolbox 活跃记录命中",
            Self::VisualElementsManifest => "VisualElementsManifest 版本声明命中",
            Self::RustupSettings => "rustup settings.toml 默认或项目覆写工具链",
            Self::PathEnvironment => "当前 PATH 环境变量命中",
            Self::RecentActivity => "近期活跃写入保护",
            Self::RollingChannel => "滚动跟踪通道（stable/beta/nightly）",
        }
    }
}

/// Disposition assigned to each parsed version directory inside a [`VersionFamily`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VersionEntryDisposition {
    /// Locked active/highest version. Backend `preview_software_plan` MUST forcibly exclude it.
    ProtectedActive,
    /// Eligible historical version for dual-mode honest quarantine ONLY (never direct-delete).
    OldCandidate,
}

/// Lightweight Uninstall registry version record (includes `DisplayVersion` without altering
/// [`crate::inventory::UninstallEntry`] public struct layout).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct UninstallVersionRecord {
    pub display_name: Option<String>,
    pub display_version: Option<String>,
    pub install_location: Option<String>,
    pub uninstall_string: Option<String>,
    pub display_icon: Option<String>,
}

/// Active JetBrains Toolbox version hint parsed from `.history.json` or `state.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ToolboxVersionSignal {
    pub product_hint: String,
    pub version_label: String,
    pub install_path: Option<String>,
}

/// Injectable active-version signals collected from the local Windows host (or deterministic
/// unit-test fixtures). Every matching signal is unioned to protect active versions.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct VersionFamilyActiveSignals {
    /// Full executable paths of currently running processes.
    #[serde(default)]
    pub running_executable_paths: Vec<String>,
    /// Uninstall registry records carrying `DisplayVersion` alongside install paths.
    #[serde(default)]
    pub uninstall_display_versions: Vec<UninstallVersionRecord>,
    /// Target paths resolved from desktop / Start Menu shortcuts (when provided).
    #[serde(default)]
    pub shortcut_target_paths: Vec<String>,
    /// Active JetBrains versions parsed from Toolbox `.history.json` / `state.json`.
    #[serde(default)]
    pub toolbox_active_versions: Vec<ToolboxVersionSignal>,
    /// Map of normalized container dir (e.g. `c:\program files\google\chrome\application`) ->
    /// version strings declared in `*.VisualElementsManifest.xml` or sibling manifests.
    #[serde(default)]
    pub manifest_active_versions: HashMap<String, Vec<String>>,
    /// Active toolchains from `%USERPROFILE%\.rustup\settings.toml` (`default_toolchain` +
    /// `[overrides]`).
    #[serde(default)]
    pub rustup_active_toolchains: Vec<String>,
    /// Directory entries split from the user/process `PATH` environment variable.
    #[serde(default)]
    pub path_env_entries: Vec<String>,
}

/// Configuration knobs for [`discover_version_families`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VersionFamilyDiscoveryConfig {
    /// Minimum allocated bytes for an individual old candidate to be emitted (default `1 MiB`).
    pub min_bytes: u64,
    /// Recent write window in days for JetBrains old versions (`default_selected = false`, default `30`).
    pub jetbrains_recent_protect_days: u32,
    /// Recent write window in days that locks SDK/Runtime versions as `ProtectedActive` (default `60`).
    pub sdk_recent_protect_days: u32,
    /// Optional family kind filter (`None` or empty means all 4 kinds).
    #[serde(default)]
    pub family_kinds: Option<Vec<VersionFamilyKind>>,
    /// When `true`, retain families whose members are all `ProtectedActive` (useful for
    /// `AttributedData` drill-down metadata so protected versions are explicitly explained).
    #[serde(default)]
    pub include_fully_protected_families: bool,
    /// Optional deterministic wall-clock timestamp (Unix epoch ms) for tests.
    pub now_unix_ms: Option<i64>,
}

impl Default for VersionFamilyDiscoveryConfig {
    fn default() -> Self {
        Self {
            min_bytes: DEFAULT_VERSION_FAMILY_MIN_BYTES,
            jetbrains_recent_protect_days: DEFAULT_JETBRAINS_RECENT_PROTECT_DAYS,
            sdk_recent_protect_days: DEFAULT_SDK_RECENT_PROTECT_DAYS,
            family_kinds: None,
            include_fully_protected_families: false,
            now_unix_ms: None,
        }
    }
}

/// Single versioned directory belonging to a [`VersionFamily`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VersionMember {
    pub node_id: NodeId,
    pub path: String,
    pub dir_name: String,
    pub version_label: String,
    pub allocated_bytes: u64,
    pub logical_bytes: u64,
    pub file_count: u64,
    pub dir_count: u64,
    pub latest_modified_ms: i64,
    pub days_since_modified: Option<u32>,
    pub disposition: VersionEntryDisposition,
    pub protection_signals: Vec<VersionProtectionSignal>,
    pub protection_reasons: Vec<String>,
    /// Always `false` for `ProtectedActive`, `ImBrowser`, `SdkRuntime`, and recent/unknown-mtime entries.
    pub default_selected: bool,
    /// Always `true` (old versions are strictly quarantine-only, never `RiskLevel::Safe` direct-delete).
    pub quarantine_only: bool,
}

/// Aggregated multi-version software family with >= 2 distinct parsed versions.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VersionFamily {
    pub family_id: String,
    pub family_kind: VersionFamilyKind,
    pub display_name: String,
    pub product_key: String,
    pub container_paths: Vec<String>,
    pub confidence: VersionConfidence,
    pub total_version_count: usize,
    pub protected_version_count: usize,
    pub reclaimable_version_count: usize,
    pub total_allocated_bytes: u64,
    pub reclaimable_allocated_bytes: u64,
    pub default_selected_allocated_bytes: u64,
    pub members: Vec<VersionMember>,
    pub warnings: Vec<String>,
}

/// Aggregated result of running [`discover_version_families`] on a scanned volume.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VersionFamilyDiscoveryReport {
    pub volume: String,
    pub now_unix_ms: i64,
    pub families: Vec<VersionFamily>,
    pub total_reclaimable_bytes: u64,
    pub default_selected_bytes: u64,
    pub skipped_single_version_families: u32,
    pub skipped_below_min_bytes_count: u32,
    pub skipped_protected_families: u32,
}

/// Structured comparable version key.
#[derive(Debug, Clone, PartialEq, Eq)]
struct ParsedVersion {
    /// Canonical display version string (e.g. `"2024.3"`, `"1.0.9163"`, `"3.9.12.15"`).
    label: String,
    /// Numeric comparison segments (major, minor, patch, build...).
    numeric: Vec<u64>,
    /// Channel priority: rolling/stable (3) > rc (2) > beta (1) > alpha/nightly/canary (0).
    channel_rank: u8,
    /// Rolling unpinned rustup channel (`stable-*`, `beta-*`, `nightly-*` without date).
    is_rolling_channel: bool,
    /// Canonical identity key for counting distinct versions across e.g. Local + Roaming.
    distinct_key: String,
}

impl Ord for ParsedVersion {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        let max_len = self.numeric.len().max(other.numeric.len());
        for i in 0..max_len {
            let a = self.numeric.get(i).copied().unwrap_or(0);
            let b = other.numeric.get(i).copied().unwrap_or(0);
            match a.cmp(&b) {
                std::cmp::Ordering::Equal => continue,
                ord => return ord,
            }
        }
        self.channel_rank
            .cmp(&other.channel_rank)
            .then_with(|| self.distinct_key.cmp(&other.distinct_key))
    }
}

impl PartialOrd for ParsedVersion {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

#[derive(Debug, Clone)]
struct RawMemberCandidate {
    node_id: NodeId,
    path: String,
    norm_path: String,
    dir_name: String,
    container_norm: String,
    parsed: ParsedVersion,
    allocated_bytes: u64,
    logical_bytes: u64,
    file_count: u64,
    dir_count: u64,
    latest_modified_ms: i64,
    days_since_modified: Option<u32>,
}

#[derive(Debug, Clone)]
struct RawFamilyBucket {
    family_id: String,
    family_kind: VersionFamilyKind,
    display_name: String,
    product_key: String,
    confidence: VersionConfidence,
    container_paths: BTreeSet<String>,
    members: Vec<RawMemberCandidate>,
    warnings: Vec<String>,
}

/// Discovers multi-version software families strictly from an in-memory [`DirectoryTree`] plus
/// read-only active-version signals (zero secondary full-disk scan).
pub fn discover_version_families(
    tree: &DirectoryTree,
    env: &EnvContext,
    blacklist: &ProtectedBlacklist,
    inventory: &InstalledSoftwareInventory,
    signals: &VersionFamilyActiveSignals,
    config: &VersionFamilyDiscoveryConfig,
) -> VersionFamilyDiscoveryReport {
    let now_ms = config.now_unix_ms.unwrap_or_else(current_unix_ms);
    let volume = tree
        .get(NodeId::ROOT)
        .map(|n| n.name.clone())
        .unwrap_or_default();

    let allowed_kinds: Option<HashSet<VersionFamilyKind>> = config
        .family_kinds
        .as_ref()
        .filter(|list| !list.is_empty())
        .map(|list| list.iter().copied().collect());

    let allow_kind = |kind: VersionFamilyKind| -> bool {
        allowed_kinds.as_ref().is_none_or(|set| set.contains(&kind))
    };

    // Pre-normalize active signals once.
    let norm_running: Vec<String> = signals
        .running_executable_paths
        .iter()
        .map(|p| normalize_path_for_hash(&normalize_display_path(p)))
        .filter(|p| !p.is_empty())
        .collect();
    let norm_shortcuts: Vec<String> = signals
        .shortcut_target_paths
        .iter()
        .map(|p| normalize_path_for_hash(&normalize_display_path(p)))
        .filter(|p| !p.is_empty())
        .collect();
    let norm_path_entries: Vec<String> = signals
        .path_env_entries
        .iter()
        .map(|p| normalize_path_for_hash(&normalize_display_path(p)))
        .filter(|p| !p.is_empty())
        .collect();
    let system_component_compacts: HashSet<String> = inventory
        .uninstall_entries
        .iter()
        .filter(|e| e.is_system_component)
        .filter_map(|e| e.display_name.as_deref())
        .map(compact_identifier)
        .filter(|s| !s.is_empty())
        .collect();

    let mut buckets: BTreeMap<String, RawFamilyBucket> = BTreeMap::new();
    let mut skipped_protected_families = 0u32;

    // Precompute normalized known env roots when available.
    let env_local_appdata = env
        .get("LOCALAPPDATA")
        .map(|s| normalize_path_for_hash(&normalize_display_path(s)));
    let env_appdata = env
        .get("APPDATA")
        .map(|s| normalize_path_for_hash(&normalize_display_path(s)));
    let env_uv_python = env
        .get("UV_PYTHON_INSTALL_DIR")
        .map(|s| normalize_path_for_hash(&normalize_display_path(s)));
    let env_gradle_home = env
        .get("GRADLE_USER_HOME")
        .map(|s| normalize_path_for_hash(&normalize_display_path(s)));

    // Single top-down iterative walk over the in-memory DirectoryTree (never crosses name-surrogate
    // reparse points).
    let mut stack: Vec<NodeId> = vec![NodeId::ROOT];
    while let Some(cur_id) = stack.pop() {
        let Some(node) = tree.get(cur_id) else {
            continue;
        };
        if !node.is_dir {
            continue;
        }
        if cur_id != NodeId::ROOT && node.is_name_surrogate_reparse() {
            continue;
        }

        let full_path = tree.full_path(cur_id);
        let norm_path = normalize_path_for_hash(&full_path);

        // Skip Windows OS & hard-protected system roots immediately (except %LOCALAPPDATA% itself,
        // whose children are inspected individually against `ProtectedBlacklist`).
        if cur_id != NodeId::ROOT && is_system_subtree_to_prune(&norm_path) {
            continue;
        }

        // 1. JetBrains containers: `%LOCALAPPDATA%\JetBrains` / `%APPDATA%\JetBrains`
        if allow_kind(VersionFamilyKind::Jetbrains)
            && is_jetbrains_container(
                &norm_path,
                env_local_appdata.as_deref(),
                env_appdata.as_deref(),
            )
        {
            collect_jetbrains_members(
                tree,
                cur_id,
                &full_path,
                &norm_path,
                blacklist,
                now_ms,
                &mut buckets,
            );
        }

        // 2. Electron / Squirrel containers: direct children of `%LOCALAPPDATA%`
        if allow_kind(VersionFamilyKind::ElectronSquirrel)
            && is_local_appdata_root(&norm_path, env_local_appdata.as_deref())
        {
            collect_electron_squirrel_families(
                tree,
                cur_id,
                blacklist,
                &system_component_compacts,
                now_ms,
                &mut buckets,
                &mut skipped_protected_families,
            );
        }

        // 3. IM / Browser containers
        if allow_kind(VersionFamilyKind::ImBrowser) {
            collect_im_browser_container(
                tree,
                cur_id,
                &full_path,
                &norm_path,
                blacklist,
                now_ms,
                &mut buckets,
                &mut skipped_protected_families,
            );
        }

        // 4. Dev SDK / Runtime version managers
        if allow_kind(VersionFamilyKind::SdkRuntime) {
            collect_sdk_runtime_container(
                tree,
                cur_id,
                &full_path,
                &norm_path,
                blacklist,
                env_uv_python.as_deref(),
                env_gradle_home.as_deref(),
                now_ms,
                &mut buckets,
            );
        }

        for child_id in tree.children(cur_id) {
            if let Some(child) = tree.get(child_id) {
                if child.is_dir && !child.is_name_surrogate_reparse() {
                    stack.push(child_id);
                }
            }
        }
    }

    // Finalize every candidate family: enforce >= 2 distinct versions, union active signals,
    // lock ProtectedActive, apply min_bytes and default_selected policy.
    let mut families: Vec<VersionFamily> = Vec::new();
    let mut skipped_single_version_families = 0u32;
    let mut skipped_below_min_bytes_count = 0u32;

    for (_, mut bucket) in buckets {
        // Deduplicate nodes by normalized path (defensive).
        let mut seen_nodes = HashSet::new();
        bucket
            .members
            .retain(|m| seen_nodes.insert(m.norm_path.clone()));

        let distinct_versions: HashSet<&str> = bucket
            .members
            .iter()
            .map(|m| m.parsed.distinct_key.as_str())
            .collect();
        let total_version_count = distinct_versions.len();
        if total_version_count < 2 {
            skipped_single_version_families = skipped_single_version_families.saturating_add(1);
            continue;
        }

        // Determine highest parsed version across the family (always protected).
        let highest_distinct_key = bucket
            .members
            .iter()
            .max_by(|a, b| a.parsed.cmp(&b.parsed))
            .map(|m| m.parsed.distinct_key.clone())
            .unwrap_or_default();

        // Collect all distinct version keys that receive ANY active protection signal so sibling
        // dirs of the exact same version (e.g. JetBrains Local + Roaming `2024.3`) are locked
        // together as a single active unit.
        let mut version_signals: HashMap<String, BTreeSet<VersionProtectionSignal>> =
            HashMap::new();
        let mut per_member_signals: Vec<BTreeSet<VersionProtectionSignal>> =
            Vec::with_capacity(bucket.members.len());

        for member in &bucket.members {
            let mut sigs = BTreeSet::new();
            if member.parsed.distinct_key == highest_distinct_key {
                sigs.insert(VersionProtectionSignal::HighestVersion);
            }
            if member.parsed.is_rolling_channel {
                sigs.insert(VersionProtectionSignal::RollingChannel);
            }

            // Running process signal
            if matches_running_process(
                bucket.family_kind,
                &bucket.product_key,
                member,
                &norm_running,
            ) {
                sigs.insert(VersionProtectionSignal::RunningProcess);
            }

            // Shortcut target signal
            if norm_shortcuts
                .iter()
                .any(|s| is_exact_or_under(s, &member.norm_path))
            {
                sigs.insert(VersionProtectionSignal::ShortcutTarget);
            }

            // InstalledSoftwareInventory & Uninstall DisplayVersion signal
            if matches_installed_inventory(
                bucket.family_kind,
                &bucket.product_key,
                member,
                inventory,
                &signals.uninstall_display_versions,
            ) {
                sigs.insert(VersionProtectionSignal::InstalledInventory);
            }

            // JetBrains Toolbox .history.json / state.json signal
            if bucket.family_kind == VersionFamilyKind::Jetbrains
                && matches_toolbox_history(
                    &bucket.product_key,
                    member,
                    &signals.toolbox_active_versions,
                )
            {
                sigs.insert(VersionProtectionSignal::ToolboxHistory);
            }

            // VisualElementsManifest / sibling manifest signal (IM / Browser)
            if bucket.family_kind == VersionFamilyKind::ImBrowser
                && matches_visual_elements_manifest(member, &signals.manifest_active_versions)
            {
                sigs.insert(VersionProtectionSignal::VisualElementsManifest);
            }

            // Rustup settings.toml signal
            if bucket.family_id == "vf:sdk:rustup"
                && matches_rustup_settings(member, &signals.rustup_active_toolchains)
            {
                sigs.insert(VersionProtectionSignal::RustupSettings);
            }

            // PATH environment signal (SDK / Runtime, plus any general dir hit in PATH)
            if norm_path_entries.iter().any(|p| {
                is_exact_or_under(p, &member.norm_path) || is_exact_or_under(&member.norm_path, p)
            }) {
                sigs.insert(VersionProtectionSignal::PathEnvironment);
            }

            // SDK / Runtime recent activity hard protection (<= 60 days)
            if bucket.family_kind == VersionFamilyKind::SdkRuntime
                && member
                    .days_since_modified
                    .is_some_and(|d| d <= config.sdk_recent_protect_days)
            {
                sigs.insert(VersionProtectionSignal::RecentActivity);
            }

            if !sigs.is_empty() {
                version_signals
                    .entry(member.parsed.distinct_key.clone())
                    .or_default()
                    .extend(sigs.iter().copied());
            }
            per_member_signals.push(sigs);
        }

        // Materialize members with unioned protection signals.
        let mut members: Vec<VersionMember> = Vec::with_capacity(bucket.members.len());
        let mut protected_distinct: HashSet<String> = HashSet::new();
        let mut reclaimable_distinct: HashSet<String> = HashSet::new();
        let mut total_allocated_bytes = 0u64;
        let mut reclaimable_allocated_bytes = 0u64;
        let mut default_selected_allocated_bytes = 0u64;
        let mut any_jetbrains_recent_unchecked = false;
        let mut below_min_bytes_old_members = 0u32;

        // Sort raw members newest parsed version first, then path ASC for deterministic output.
        let mut indexed: Vec<(RawMemberCandidate, BTreeSet<VersionProtectionSignal>)> =
            bucket.members.into_iter().zip(per_member_signals).collect();
        indexed.sort_by(|a, b| {
            b.0.parsed
                .cmp(&a.0.parsed)
                .then_with(|| a.0.norm_path.cmp(&b.0.norm_path))
        });

        for (raw, mut sigs) in indexed {
            if let Some(shared) = version_signals.get(&raw.parsed.distinct_key) {
                sigs.extend(shared.iter().copied());
            }

            let is_protected = !sigs.is_empty();
            let disposition = if is_protected {
                protected_distinct.insert(raw.parsed.distinct_key.clone());
                VersionEntryDisposition::ProtectedActive
            } else {
                if raw.allocated_bytes < config.min_bytes {
                    below_min_bytes_old_members = below_min_bytes_old_members.saturating_add(1);
                    // Still include tiny old member? Only omit when filtering; keep family count accurate.
                    total_allocated_bytes =
                        total_allocated_bytes.saturating_add(raw.allocated_bytes);
                    continue;
                }
                reclaimable_distinct.insert(raw.parsed.distinct_key.clone());
                VersionEntryDisposition::OldCandidate
            };

            let protection_signals: Vec<VersionProtectionSignal> = sigs.into_iter().collect();
            let protection_reasons: Vec<String> = protection_signals
                .iter()
                .map(|s| s.label().to_string())
                .collect();

            let default_selected = match (disposition, bucket.family_kind) {
                (VersionEntryDisposition::ProtectedActive, _) => false,
                (VersionEntryDisposition::OldCandidate, VersionFamilyKind::Jetbrains) => {
                    let is_recent = raw
                        .days_since_modified
                        .is_none_or(|d| d <= config.jetbrains_recent_protect_days);
                    if is_recent {
                        any_jetbrains_recent_unchecked = true;
                    }
                    bucket.confidence == VersionConfidence::High && !is_recent
                }
                (VersionEntryDisposition::OldCandidate, VersionFamilyKind::ElectronSquirrel) => {
                    bucket.confidence == VersionConfidence::High
                }
                // Spec 09 §8.1: IM/Browser default unchecked; SDK/Runtime FORCED default_enabled = false.
                (VersionEntryDisposition::OldCandidate, VersionFamilyKind::ImBrowser)
                | (VersionEntryDisposition::OldCandidate, VersionFamilyKind::SdkRuntime) => false,
            };

            total_allocated_bytes = total_allocated_bytes.saturating_add(raw.allocated_bytes);
            if disposition == VersionEntryDisposition::OldCandidate {
                reclaimable_allocated_bytes =
                    reclaimable_allocated_bytes.saturating_add(raw.allocated_bytes);
            }
            if default_selected {
                default_selected_allocated_bytes =
                    default_selected_allocated_bytes.saturating_add(raw.allocated_bytes);
            }

            members.push(VersionMember {
                node_id: raw.node_id,
                path: raw.path,
                dir_name: raw.dir_name,
                version_label: raw.parsed.label,
                allocated_bytes: raw.allocated_bytes,
                logical_bytes: raw.logical_bytes,
                file_count: raw.file_count,
                dir_count: raw.dir_count,
                latest_modified_ms: raw.latest_modified_ms,
                days_since_modified: raw.days_since_modified,
                disposition,
                protection_signals,
                protection_reasons,
                default_selected,
                quarantine_only: true,
            });
        }

        let reclaimable_member_count = members
            .iter()
            .filter(|m| m.disposition == VersionEntryDisposition::OldCandidate)
            .count();

        if reclaimable_member_count == 0 {
            if below_min_bytes_old_members > 0 {
                skipped_below_min_bytes_count =
                    skipped_below_min_bytes_count.saturating_add(below_min_bytes_old_members);
            }
            if !config.include_fully_protected_families {
                continue;
            }
        }

        if any_jetbrains_recent_unchecked {
            bucket.warnings.push(format!(
                "包含最近 {} 天内有写入或缺少修改时间的 JetBrains 旧版本目录，已自动取消默认勾选。",
                config.jetbrains_recent_protect_days
            ));
        }
        if bucket.family_kind == VersionFamilyKind::SdkRuntime {
            bucket.warnings.push(
                "开发 SDK / 运行时旧版本可能被历史项目锁定，默认全部不勾选，且仅支持移入隔离区观察。"
                    .to_string(),
            );
        } else if bucket.family_kind == VersionFamilyKind::ImBrowser {
            bucket.warnings.push(
                "IM / 浏览器并行版本目录默认不勾选，请先关闭主程序并核对活跃版本号后再移入隔离区。"
                    .to_string(),
            );
        }

        families.push(VersionFamily {
            family_id: bucket.family_id,
            family_kind: bucket.family_kind,
            display_name: bucket.display_name,
            product_key: bucket.product_key,
            container_paths: bucket.container_paths.into_iter().collect(),
            confidence: bucket.confidence,
            total_version_count,
            protected_version_count: protected_distinct.len().max(1),
            reclaimable_version_count: reclaimable_distinct.len(),
            total_allocated_bytes,
            reclaimable_allocated_bytes,
            default_selected_allocated_bytes,
            members,
            warnings: bucket.warnings,
        });
    }

    // Sort families deterministically by reclaimable bytes DESC, total bytes DESC, family_id ASC.
    families.sort_by(|a, b| {
        b.reclaimable_allocated_bytes
            .cmp(&a.reclaimable_allocated_bytes)
            .then_with(|| b.total_allocated_bytes.cmp(&a.total_allocated_bytes))
            .then_with(|| a.family_id.cmp(&b.family_id))
    });

    let total_reclaimable_bytes = families.iter().fold(0u64, |acc, f| {
        acc.saturating_add(f.reclaimable_allocated_bytes)
    });
    let default_selected_bytes = families.iter().fold(0u64, |acc, f| {
        acc.saturating_add(f.default_selected_allocated_bytes)
    });

    VersionFamilyDiscoveryReport {
        volume,
        now_unix_ms: now_ms,
        families,
        total_reclaimable_bytes,
        default_selected_bytes,
        skipped_single_version_families,
        skipped_below_min_bytes_count,
        skipped_protected_families,
    }
}

// ============================================================================
// Family Collectors
// ============================================================================

fn is_system_subtree_to_prune(norm_path: &str) -> bool {
    let segs: Vec<&str> = norm_path.split('\\').collect();
    if segs.len() < 2 {
        return false;
    }
    matches!(
        segs[1],
        "windows" | "windows.old" | "$recycle.bin" | "system volume information" | "recovery"
    ) || (segs.len() >= 3
        && (segs[1] == "program files" || segs[1] == "program files (x86)")
        && matches!(
            segs[2],
            "windowsapps"
                | "modifiablewindowsapps"
                | "windows defender"
                | "windows defender advanced threat protection"
                | "windows nt"
                | "windowspowershell"
        ))
}

fn is_local_appdata_root(norm_path: &str, env_local_appdata: Option<&str>) -> bool {
    if let Some(expected) = env_local_appdata {
        if norm_path == expected {
            return true;
        }
    }
    norm_path.ends_with(r"\appdata\local")
}

fn is_jetbrains_container(
    norm_path: &str,
    env_local_appdata: Option<&str>,
    env_appdata: Option<&str>,
) -> bool {
    if let Some(local) = env_local_appdata {
        if norm_path == format!(r"{local}\jetbrains") {
            return true;
        }
    }
    if let Some(roaming) = env_appdata {
        if norm_path == format!(r"{roaming}\jetbrains") {
            return true;
        }
    }
    norm_path.ends_with(r"\appdata\local\jetbrains")
        || norm_path.ends_with(r"\appdata\roaming\jetbrains")
}

fn collect_jetbrains_members(
    tree: &DirectoryTree,
    container_id: NodeId,
    container_path: &str,
    container_norm: &str,
    blacklist: &ProtectedBlacklist,
    now_ms: i64,
    buckets: &mut BTreeMap<String, RawFamilyBucket>,
) {
    for child_id in tree.children(container_id) {
        let Some(child) = tree.get(child_id) else {
            continue;
        };
        if !child.is_dir || child.is_name_surrogate_reparse() {
            continue;
        }
        let Some((product_raw, parsed)) = parse_jetbrains_dir_name(&child.name) else {
            continue;
        };
        let member_path = tree.full_path(child_id);
        if blacklist.check_delete_forbidden(&member_path).is_some() {
            continue;
        }
        let member_norm = normalize_path_for_hash(&member_path);
        let product_key = product_raw.to_ascii_lowercase();
        let family_id = format!("vf:jetbrains:{product_key}");
        let display_name = format!("JetBrains {}", format_jetbrains_product_label(&product_raw));
        let latest_ms = compute_subtree_latest_mtime_ms(tree, child_id);

        let bucket = buckets
            .entry(family_id.clone())
            .or_insert_with(|| RawFamilyBucket {
                family_id,
                family_kind: VersionFamilyKind::Jetbrains,
                display_name,
                product_key,
                confidence: VersionConfidence::High,
                container_paths: BTreeSet::new(),
                members: Vec::new(),
                warnings: Vec::new(),
            });
        bucket.container_paths.insert(container_path.to_string());
        bucket.members.push(RawMemberCandidate {
            node_id: child_id,
            path: member_path,
            norm_path: member_norm,
            dir_name: child.name.clone(),
            container_norm: container_norm.to_string(),
            parsed,
            allocated_bytes: child.allocated_bytes,
            logical_bytes: child.logical_bytes,
            file_count: child.file_count,
            dir_count: child.dir_count,
            latest_modified_ms: latest_ms,
            days_since_modified: compute_days_since(latest_ms, now_ms),
        });
    }
}

fn collect_electron_squirrel_families(
    tree: &DirectoryTree,
    local_appdata_id: NodeId,
    blacklist: &ProtectedBlacklist,
    system_component_compacts: &HashSet<String>,
    now_ms: i64,
    buckets: &mut BTreeMap<String, RawFamilyBucket>,
    skipped_protected_families: &mut u32,
) {
    for app_id in tree.children(local_appdata_id) {
        let Some(app_node) = tree.get(app_id) else {
            continue;
        };
        if !app_node.is_dir || app_node.is_name_surrogate_reparse() {
            continue;
        }

        let app_path = tree.full_path(app_id);
        let app_norm = normalize_path_for_hash(&app_path);
        let app_lower = app_node.name.to_ascii_lowercase();
        let app_compact = compact_identifier(&app_node.name);

        let mut has_update_exe = false;
        let mut version_dirs: Vec<(NodeId, String, ParsedVersion, bool)> = Vec::new();
        for child_id in tree.children(app_id) {
            let Some(child) = tree.get(child_id) else {
                continue;
            };
            if !child.is_dir {
                if child.name.eq_ignore_ascii_case("update.exe")
                    || child.name.eq_ignore_ascii_case("squirrel.exe")
                {
                    has_update_exe = true;
                }
                continue;
            }
            if child.is_name_surrogate_reparse() {
                continue;
            }
            if let Some(parsed) = parse_squirrel_app_dir_name(&child.name) {
                let has_exe_inside = dir_has_direct_exe(tree, child_id);
                version_dirs.push((child_id, child.name.clone(), parsed, has_exe_inside));
            }
        }

        if version_dirs.is_empty() {
            continue;
        }

        // Hard-exclude OneDrive, Windows / Microsoft system components, and blacklisted paths.
        if blacklist.check_delete_forbidden(&app_path).is_some()
            || is_excluded_electron_app(&app_lower)
            || (!app_compact.is_empty() && system_component_compacts.contains(&app_compact))
        {
            *skipped_protected_families = skipped_protected_families.saturating_add(1);
            continue;
        }

        // Require `Update.exe` for High confidence; without `Update.exe`, require `.exe` binaries
        // inside version folders and downgrade to Medium (never default-selected).
        let confidence = if has_update_exe {
            VersionConfidence::High
        } else if version_dirs.iter().all(|(_, _, _, has_exe)| *has_exe) {
            VersionConfidence::Medium
        } else {
            continue;
        };

        let product_key = if app_compact.is_empty() {
            app_lower.clone()
        } else {
            app_compact
        };
        let family_id = format!("vf:electron:{product_key}");
        let display_name = format!("{} (Squirrel)", app_node.name);

        let bucket = buckets
            .entry(family_id.clone())
            .or_insert_with(|| RawFamilyBucket {
                family_id,
                family_kind: VersionFamilyKind::ElectronSquirrel,
                display_name,
                product_key,
                confidence,
                container_paths: BTreeSet::new(),
                members: Vec::new(),
                warnings: if confidence != VersionConfidence::High {
                    vec!["未检测到同级 Update.exe，已降级为中等置信度并取消默认勾选。".to_string()]
                } else {
                    Vec::new()
                },
            });
        bucket.container_paths.insert(app_path.clone());

        for (ver_id, ver_name, parsed, _) in version_dirs {
            let Some(ver_node) = tree.get(ver_id) else {
                continue;
            };
            let ver_path = tree.full_path(ver_id);
            if blacklist.check_delete_forbidden(&ver_path).is_some() {
                continue;
            }
            let latest_ms = compute_subtree_latest_mtime_ms(tree, ver_id);
            bucket.members.push(RawMemberCandidate {
                node_id: ver_id,
                path: ver_path.clone(),
                norm_path: normalize_path_for_hash(&ver_path),
                dir_name: ver_name,
                container_norm: app_norm.clone(),
                parsed,
                allocated_bytes: ver_node.allocated_bytes,
                logical_bytes: ver_node.logical_bytes,
                file_count: ver_node.file_count,
                dir_count: ver_node.dir_count,
                latest_modified_ms: latest_ms,
                days_since_modified: compute_days_since(latest_ms, now_ms),
            });
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn collect_im_browser_container(
    tree: &DirectoryTree,
    container_id: NodeId,
    container_path: &str,
    container_norm: &str,
    blacklist: &ProtectedBlacklist,
    now_ms: i64,
    buckets: &mut BTreeMap<String, RawFamilyBucket>,
    skipped_protected_families: &mut u32,
) {
    // Hard-exclude EdgeCore / EdgeWebView / EdgeUpdate (Windows WebView2 & OS core).
    if container_norm.contains(r"\microsoft\edgecore")
        || container_norm.contains(r"\microsoft\edgewebview")
        || container_norm.contains(r"\microsoft\edgeupdate")
        || container_norm.ends_with(r"\edgecore")
        || container_norm.ends_with(r"\edgewebview")
    {
        if has_any_four_part_version_child(tree, container_id) {
            *skipped_protected_families = skipped_protected_families.saturating_add(1);
        }
        return;
    }

    if blacklist.check_delete_forbidden(container_path).is_some() {
        return;
    }

    // Case A: Chromium-based browser `...\Application\<major.minor.build.patch>`
    let Some(container_node) = tree.get(container_id) else {
        return;
    };
    if container_node.name.eq_ignore_ascii_case("application") {
        if let Some((family_id, display_name, product_key)) =
            identify_browser_application_container(tree, container_id, container_norm)
        {
            let mut version_children = Vec::new();
            for child_id in tree.children(container_id) {
                let Some(child) = tree.get(child_id) else {
                    continue;
                };
                if !child.is_dir || child.is_name_surrogate_reparse() {
                    continue;
                }
                if let Some(parsed) = parse_four_part_version_dir(&child.name, false) {
                    version_children.push((child_id, child.name.clone(), parsed));
                }
            }
            if !version_children.is_empty() {
                let bucket = buckets
                    .entry(family_id.clone())
                    .or_insert_with(|| RawFamilyBucket {
                        family_id,
                        family_kind: VersionFamilyKind::ImBrowser,
                        display_name,
                        product_key,
                        confidence: VersionConfidence::Medium,
                        container_paths: BTreeSet::new(),
                        members: Vec::new(),
                        warnings: Vec::new(),
                    });
                bucket.container_paths.insert(container_path.to_string());
                for (cid, cname, parsed) in version_children {
                    let Some(cnode) = tree.get(cid) else {
                        continue;
                    };
                    let cpath = tree.full_path(cid);
                    if blacklist.check_delete_forbidden(&cpath).is_some() {
                        continue;
                    }
                    let latest_ms = compute_subtree_latest_mtime_ms(tree, cid);
                    bucket.members.push(RawMemberCandidate {
                        node_id: cid,
                        path: cpath.clone(),
                        norm_path: normalize_path_for_hash(&cpath),
                        dir_name: cname,
                        container_norm: container_norm.to_string(),
                        parsed,
                        allocated_bytes: cnode.allocated_bytes,
                        logical_bytes: cnode.logical_bytes,
                        file_count: cnode.file_count,
                        dir_count: cnode.dir_count,
                        latest_modified_ms: latest_ms,
                        days_since_modified: compute_days_since(latest_ms, now_ms),
                    });
                }
            }
            return;
        }
    }

    // Case B: WeChat 3.x (`[3.9.x.y]`) & WeChat 4.0 / Weixin (`[4.0.x.y]` or `4.0.x.y`)
    if let Some((family_id, display_name, product_key, allow_bare)) =
        identify_wechat_install_container(tree, container_id, container_norm)
    {
        let mut version_children = Vec::new();
        for child_id in tree.children(container_id) {
            let Some(child) = tree.get(child_id) else {
                continue;
            };
            if !child.is_dir || child.is_name_surrogate_reparse() {
                continue;
            }
            if let Some(parsed) = parse_four_part_version_dir(&child.name, true) {
                let is_bracketed = child.name.starts_with('[') && child.name.ends_with(']');
                if is_bracketed || allow_bare {
                    version_children.push((child_id, child.name.clone(), parsed));
                }
            }
        }
        if !version_children.is_empty() {
            let bucket = buckets
                .entry(family_id.clone())
                .or_insert_with(|| RawFamilyBucket {
                    family_id,
                    family_kind: VersionFamilyKind::ImBrowser,
                    display_name,
                    product_key,
                    confidence: VersionConfidence::Medium,
                    container_paths: BTreeSet::new(),
                    members: Vec::new(),
                    warnings: Vec::new(),
                });
            bucket.container_paths.insert(container_path.to_string());
            for (cid, cname, parsed) in version_children {
                let Some(cnode) = tree.get(cid) else {
                    continue;
                };
                let cpath = tree.full_path(cid);
                if blacklist.check_delete_forbidden(&cpath).is_some() {
                    continue;
                }
                let latest_ms = compute_subtree_latest_mtime_ms(tree, cid);
                bucket.members.push(RawMemberCandidate {
                    node_id: cid,
                    path: cpath.clone(),
                    norm_path: normalize_path_for_hash(&cpath),
                    dir_name: cname,
                    container_norm: container_norm.to_string(),
                    parsed,
                    allocated_bytes: cnode.allocated_bytes,
                    logical_bytes: cnode.logical_bytes,
                    file_count: cnode.file_count,
                    dir_count: cnode.dir_count,
                    latest_modified_ms: latest_ms,
                    days_since_modified: compute_days_since(latest_ms, now_ms),
                });
            }
        }
    }
}

#[derive(Debug, Clone, Copy)]
enum SdkManagerKind {
    Rustup,
    Nvm,
    Pyenv,
    UvPython,
    GradleWrapper,
    AndroidNdk,
    AndroidPlatforms,
    AndroidBuildTools,
}

impl SdkManagerKind {
    const fn meta(self) -> (&'static str, &'static str, &'static str) {
        match self {
            Self::Rustup => ("vf:sdk:rustup", "Rustup 工具链", "rustup"),
            Self::Nvm => ("vf:sdk:nvm", "Node.js (nvm)", "nvm"),
            Self::Pyenv => ("vf:sdk:pyenv", "Python (pyenv)", "pyenv"),
            Self::UvPython => ("vf:sdk:uv_python", "uv Python 运行时", "uv"),
            Self::GradleWrapper => ("vf:sdk:gradle_wrapper", "Gradle Wrapper 发行版", "gradle"),
            Self::AndroidNdk => ("vf:sdk:android_ndk", "Android NDK", "androidsdk"),
            Self::AndroidPlatforms => (
                "vf:sdk:android_platforms",
                "Android SDK Platforms",
                "androidsdk",
            ),
            Self::AndroidBuildTools => (
                "vf:sdk:android_build_tools",
                "Android SDK Build-Tools",
                "androidsdk",
            ),
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn collect_sdk_runtime_container(
    tree: &DirectoryTree,
    container_id: NodeId,
    container_path: &str,
    container_norm: &str,
    blacklist: &ProtectedBlacklist,
    env_uv_python: Option<&str>,
    env_gradle_home: Option<&str>,
    now_ms: i64,
    buckets: &mut BTreeMap<String, RawFamilyBucket>,
) {
    let sdk_kind = if container_norm.ends_with(r"\.rustup\toolchains") {
        Some(SdkManagerKind::Rustup)
    } else if container_norm.ends_with(r"\nvm") {
        Some(SdkManagerKind::Nvm)
    } else if container_norm.ends_with(r"\.pyenv\versions")
        || container_norm.ends_with(r"\.pyenv\pyenv-win\versions")
    {
        Some(SdkManagerKind::Pyenv)
    } else if container_norm.ends_with(r"\uv\python")
        || env_uv_python.is_some_and(|p| container_norm == p)
    {
        Some(SdkManagerKind::UvPython)
    } else if container_norm.ends_with(r"\.gradle\wrapper\dists")
        || env_gradle_home.is_some_and(|g| container_norm == format!(r"{g}\wrapper\dists"))
    {
        Some(SdkManagerKind::GradleWrapper)
    } else if container_norm.ends_with(r"\android\sdk\ndk") {
        Some(SdkManagerKind::AndroidNdk)
    } else if container_norm.ends_with(r"\android\sdk\platforms") {
        Some(SdkManagerKind::AndroidPlatforms)
    } else if container_norm.ends_with(r"\android\sdk\build-tools") {
        Some(SdkManagerKind::AndroidBuildTools)
    } else {
        None
    };

    let Some(sdk_kind) = sdk_kind else {
        return;
    };
    if blacklist.check_delete_forbidden(container_path).is_some() {
        return;
    }

    let (family_id, display_name, product_key) = sdk_kind.meta();
    let mut parsed_children = Vec::new();
    for child_id in tree.children(container_id) {
        let Some(child) = tree.get(child_id) else {
            continue;
        };
        if !child.is_dir || child.is_name_surrogate_reparse() {
            continue;
        }
        if let Some(parsed) = parse_sdk_child_version(sdk_kind, &child.name) {
            parsed_children.push((child_id, child.name.clone(), parsed));
        }
    }
    if parsed_children.is_empty() {
        return;
    }

    let bucket = buckets
        .entry(family_id.to_string())
        .or_insert_with(|| RawFamilyBucket {
            family_id: family_id.to_string(),
            family_kind: VersionFamilyKind::SdkRuntime,
            display_name: display_name.to_string(),
            product_key: product_key.to_string(),
            confidence: VersionConfidence::Medium,
            container_paths: BTreeSet::new(),
            members: Vec::new(),
            warnings: Vec::new(),
        });
    bucket.container_paths.insert(container_path.to_string());

    for (cid, cname, parsed) in parsed_children {
        let Some(cnode) = tree.get(cid) else {
            continue;
        };
        let cpath = tree.full_path(cid);
        if blacklist.check_delete_forbidden(&cpath).is_some() {
            continue;
        }
        let latest_ms = compute_subtree_latest_mtime_ms(tree, cid);
        bucket.members.push(RawMemberCandidate {
            node_id: cid,
            path: cpath.clone(),
            norm_path: normalize_path_for_hash(&cpath),
            dir_name: cname,
            container_norm: container_norm.to_string(),
            parsed,
            allocated_bytes: cnode.allocated_bytes,
            logical_bytes: cnode.logical_bytes,
            file_count: cnode.file_count,
            dir_count: cnode.dir_count,
            latest_modified_ms: latest_ms,
            days_since_modified: compute_days_since(latest_ms, now_ms),
        });
    }
}

// ============================================================================
// Version Parsers
// ============================================================================

/// Parses `<Product><YYYY.N[.M]>` such as `PyCharm2024.3`, `IntelliJIdea2023.3`, `RustRover2024.1`.
fn parse_jetbrains_dir_name(name: &str) -> Option<(String, ParsedVersion)> {
    let trimmed = name.trim();
    let bytes = trimmed.as_bytes();
    let digit_start = bytes.iter().position(|b| b.is_ascii_digit())?;
    if digit_start < 3 {
        return None;
    }
    let product = &trimmed[..digit_start];
    if !product
        .bytes()
        .all(|b| b.is_ascii_alphabetic() || b == b'-' || b == b'_')
    {
        return None;
    }
    let prod_lower = product.to_ascii_lowercase();
    if matches!(
        prod_lower.as_str(),
        "toolbox" | "consentoptions" | "transient" | "shared" | "logs" | "cache"
    ) {
        return None;
    }

    let ver_part = &trimmed[digit_start..];
    let nums = parse_dotted_u64(ver_part)?;
    if nums.len() < 2 || nums[0] < 2015 || nums[0] > 2099 || nums[1] > 99 {
        return None;
    }
    let label = nums
        .iter()
        .map(u64::to_string)
        .collect::<Vec<_>>()
        .join(".");
    let distinct_key = format!("{prod_lower}:{label}");
    Some((
        product.to_string(),
        ParsedVersion {
            label,
            numeric: nums,
            channel_rank: 3,
            is_rolling_channel: false,
            distinct_key,
        },
    ))
}

fn format_jetbrains_product_label(raw: &str) -> String {
    match raw.to_ascii_lowercase().as_str() {
        "intellijidea" => "IntelliJ IDEA".to_string(),
        "ideaic" => "IntelliJ IDEA Community".to_string(),
        "pycharm" => "PyCharm".to_string(),
        "pycharmce" => "PyCharm Community".to_string(),
        "webstorm" => "WebStorm".to_string(),
        "clion" => "CLion".to_string(),
        "goland" => "GoLand".to_string(),
        "rustrover" => "RustRover".to_string(),
        "rider" => "Rider".to_string(),
        "phpstorm" => "PhpStorm".to_string(),
        "datagrip" => "DataGrip".to_string(),
        "rubymine" => "RubyMine".to_string(),
        "androidstudio" => "Android Studio".to_string(),
        _ => raw.to_string(),
    }
}

/// Parses Squirrel version directories like `app-1.0.9163`, `app-4.38.0-beta.1`.
fn parse_squirrel_app_dir_name(name: &str) -> Option<ParsedVersion> {
    let lower = name.trim().to_ascii_lowercase();
    let rest = lower.strip_prefix("app-")?;
    parse_semver_like(rest)
}

/// Parses 4-part dotted version folders like `131.0.6778.205` or `[3.9.12.15]`.
fn parse_four_part_version_dir(name: &str, allow_brackets: bool) -> Option<ParsedVersion> {
    let trimmed = name.trim();
    let inner = if allow_brackets && trimmed.starts_with('[') && trimmed.ends_with(']') {
        &trimmed[1..trimmed.len() - 1]
    } else {
        trimmed
    };
    let nums = parse_dotted_u64(inner)?;
    if nums.len() != 4 {
        return None;
    }
    let label = inner.to_string();
    Some(ParsedVersion {
        distinct_key: label.clone(),
        label,
        numeric: nums,
        channel_rank: 3,
        is_rolling_channel: false,
    })
}

fn parse_sdk_child_version(kind: SdkManagerKind, name: &str) -> Option<ParsedVersion> {
    let trimmed = name.trim();
    let lower = trimmed.to_ascii_lowercase();
    if trimmed.is_empty() || lower.starts_with('.') || lower == "tmp" || lower == "temp" {
        return None;
    }

    match kind {
        SdkManagerKind::Rustup => {
            // Examples:
            // - `stable-x86_64-pc-windows-msvc` (rolling channel -> always protected)
            // - `beta-x86_64-pc-windows-msvc` (rolling channel -> always protected)
            // - `nightly-x86_64-pc-windows-msvc` (rolling channel -> always protected)
            // - `nightly-2024-05-01-x86_64-pc-windows-msvc`
            // - `1.78.0-x86_64-pc-windows-msvc`
            if let Some(rest) = lower.strip_prefix("nightly-") {
                let parts: Vec<&str> = rest.split('-').collect();
                if parts.len() >= 3
                    && parts[0].len() == 4
                    && parts[0].bytes().all(|b| b.is_ascii_digit())
                    && parts[1].bytes().all(|b| b.is_ascii_digit())
                    && parts[2].bytes().all(|b| b.is_ascii_digit())
                {
                    let y = parts[0].parse::<u64>().ok()?;
                    let m = parts[1].parse::<u64>().ok()?;
                    let d = parts[2].parse::<u64>().ok()?;
                    return Some(ParsedVersion {
                        label: trimmed.to_string(),
                        numeric: vec![0, y, m, d],
                        channel_rank: 0,
                        is_rolling_channel: false,
                        distinct_key: lower,
                    });
                }
                return Some(ParsedVersion {
                    label: trimmed.to_string(),
                    numeric: vec![u64::MAX - 2],
                    channel_rank: 1,
                    is_rolling_channel: true,
                    distinct_key: lower,
                });
            }
            if lower.starts_with("stable-") || lower == "stable" {
                return Some(ParsedVersion {
                    label: trimmed.to_string(),
                    numeric: vec![u64::MAX],
                    channel_rank: 3,
                    is_rolling_channel: true,
                    distinct_key: lower,
                });
            }
            if lower.starts_with("beta-") || lower == "beta" {
                return Some(ParsedVersion {
                    label: trimmed.to_string(),
                    numeric: vec![u64::MAX - 1],
                    channel_rank: 2,
                    is_rolling_channel: true,
                    distinct_key: lower,
                });
            }
            // Pinned semver toolchain: `1.78.0-x86_64-pc-windows-msvc`
            let first_seg = lower.split('-').next()?;
            let nums = parse_dotted_u64(first_seg)?;
            if nums.len() >= 2 {
                return Some(ParsedVersion {
                    label: trimmed.to_string(),
                    numeric: nums,
                    channel_rank: 3,
                    is_rolling_channel: false,
                    distinct_key: lower,
                });
            }
            None
        }
        SdkManagerKind::Nvm => {
            let rest = lower.strip_prefix('v')?;
            parse_semver_like(rest).map(|mut p| {
                p.label = trimmed.to_string();
                p
            })
        }
        SdkManagerKind::Pyenv => parse_semver_like(&lower).map(|mut p| {
            p.label = trimmed.to_string();
            p
        }),
        SdkManagerKind::UvPython => {
            // e.g. `cpython-3.11.9-windows-x86_64-none`
            let seg = extract_embedded_semver(&lower)?;
            let mut parsed = parse_semver_like(seg)?;
            parsed.label = trimmed.to_string();
            parsed.distinct_key = lower;
            Some(parsed)
        }
        SdkManagerKind::GradleWrapper => {
            // e.g. `gradle-8.5-bin`, `gradle-8.10.2-all`
            if !lower.starts_with("gradle-") {
                return None;
            }
            let seg = extract_embedded_semver(&lower)?;
            let mut parsed = parse_semver_like(seg)?;
            parsed.label = trimmed.to_string();
            parsed.distinct_key = lower;
            Some(parsed)
        }
        SdkManagerKind::AndroidNdk | SdkManagerKind::AndroidBuildTools => parse_semver_like(&lower)
            .map(|mut p| {
                p.label = trimmed.to_string();
                p
            }),
        SdkManagerKind::AndroidPlatforms => {
            // e.g. `android-33`, `android-34`, `android-35`
            let rest = lower.strip_prefix("android-")?;
            let api_str = rest.split(['-', '.']).next()?;
            let api = api_str.parse::<u64>().ok()?;
            Some(ParsedVersion {
                label: trimmed.to_string(),
                numeric: vec![api],
                channel_rank: 3,
                is_rolling_channel: false,
                distinct_key: lower,
            })
        }
    }
}

fn parse_semver_like(s: &str) -> Option<ParsedVersion> {
    let trimmed = s.trim();
    if trimmed.is_empty() {
        return None;
    }
    let (core, pre) = match trimmed.split_once('-') {
        Some((c, p)) => (c, Some(p)),
        None => (trimmed, None),
    };
    let nums = parse_dotted_u64(core)?;
    if nums.len() < 2 {
        return None;
    }
    let channel_rank = match pre {
        None => 3,
        Some(p) if p.contains("rc") => 2,
        Some(p) if p.contains("beta") => 1,
        Some(_) => 0,
    };
    Some(ParsedVersion {
        label: trimmed.to_string(),
        numeric: nums,
        channel_rank,
        is_rolling_channel: false,
        distinct_key: trimmed.to_ascii_lowercase(),
    })
}

fn parse_dotted_u64(s: &str) -> Option<Vec<u64>> {
    let mut out = Vec::new();
    for seg in s.split('.') {
        if seg.is_empty() || !seg.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        out.push(seg.parse::<u64>().ok()?);
    }
    if out.is_empty() {
        None
    } else {
        Some(out)
    }
}

fn extract_embedded_semver(s: &str) -> Option<&str> {
    s.split('-').find(|part| {
        part.contains('.')
            && part.bytes().next().is_some_and(|b| b.is_ascii_digit())
            && parse_dotted_u64(part).is_some_and(|v| v.len() >= 2)
    })
}

// ============================================================================
// Active-Signal Matching & Exclusion Helpers
// ============================================================================

fn is_excluded_electron_app(app_lower: &str) -> bool {
    matches!(
        app_lower,
        "onedrive"
            | "microsoft"
            | "microsoft onedrive"
            | "packages"
            | "programs"
            | "windows"
            | "temp"
            | "squirreltemp"
            | "connecteddevicesplatform"
            | "d3dscache"
            | "fontcache"
            | "comms"
            | "elevateddiagnostics"
            | "publishers"
            | "virtualstore"
            | "crashdumps"
            | "diagnostics"
            | "cef"
            | "edge"
            | "edgecore"
            | "edgewebview"
            | "jetbrains"
            | "google"
            | "bravesoftware"
            | "mozilla"
            | "tencent"
            | "wechat"
            | "weixin"
            | "nuget"
            | "pip"
            | "pnpm"
            | "npm-cache"
            | "uv"
    ) || app_lower.contains("onedrive")
}

fn dir_has_direct_exe(tree: &DirectoryTree, dir_id: NodeId) -> bool {
    tree.children(dir_id).any(|cid| {
        tree.get(cid)
            .is_some_and(|n| !n.is_dir && n.name.to_ascii_lowercase().ends_with(".exe"))
    })
}

fn has_any_four_part_version_child(tree: &DirectoryTree, dir_id: NodeId) -> bool {
    tree.children(dir_id).any(|cid| {
        tree.get(cid)
            .is_some_and(|n| n.is_dir && parse_four_part_version_dir(&n.name, false).is_some())
    })
}

fn identify_browser_application_container(
    tree: &DirectoryTree,
    container_id: NodeId,
    container_norm: &str,
) -> Option<(String, String, String)> {
    let mut has_chrome = false;
    let mut has_edge = false;
    let mut has_brave = false;
    let mut has_vivaldi = false;
    for cid in tree.children(container_id) {
        let Some(c) = tree.get(cid) else {
            continue;
        };
        if c.is_dir {
            continue;
        }
        let lower = c.name.to_ascii_lowercase();
        if lower == "chrome.exe" {
            has_chrome = true;
        } else if lower == "msedge.exe" {
            has_edge = true;
        } else if lower == "brave.exe" {
            has_brave = true;
        } else if lower == "vivaldi.exe" {
            has_vivaldi = true;
        }
    }

    if has_chrome || container_norm.ends_with(r"\google\chrome\application") {
        Some((
            "vf:im_browser:chrome".to_string(),
            "Google Chrome".to_string(),
            "chrome".to_string(),
        ))
    } else if has_edge || container_norm.ends_with(r"\microsoft\edge\application") {
        Some((
            "vf:im_browser:edge".to_string(),
            "Microsoft Edge".to_string(),
            "edge".to_string(),
        ))
    } else if has_brave || container_norm.ends_with(r"\bravesoftware\brave-browser\application") {
        Some((
            "vf:im_browser:brave".to_string(),
            "Brave Browser".to_string(),
            "brave".to_string(),
        ))
    } else if has_vivaldi || container_norm.ends_with(r"\vivaldi\application") {
        Some((
            "vf:im_browser:vivaldi".to_string(),
            "Vivaldi".to_string(),
            "vivaldi".to_string(),
        ))
    } else {
        None
    }
}

fn identify_wechat_install_container(
    tree: &DirectoryTree,
    container_id: NodeId,
    container_norm: &str,
) -> Option<(String, String, String, bool)> {
    let mut has_wechat_exe = false;
    let mut has_weixin_exe = false;
    for cid in tree.children(container_id) {
        let Some(c) = tree.get(cid) else {
            continue;
        };
        if c.is_dir {
            continue;
        }
        if c.name.eq_ignore_ascii_case("wechat.exe") {
            has_wechat_exe = true;
        } else if c.name.eq_ignore_ascii_case("weixin.exe") {
            has_weixin_exe = true;
        }
    }

    if has_weixin_exe || container_norm.ends_with(r"\tencent\weixin") {
        Some((
            "vf:im_browser:weixin".to_string(),
            "微信 4.0 (Weixin)".to_string(),
            "weixin".to_string(),
            true,
        ))
    } else if has_wechat_exe || container_norm.ends_with(r"\tencent\wechat") {
        Some((
            "vf:im_browser:wechat".to_string(),
            "微信 (WeChat)".to_string(),
            "wechat".to_string(),
            false,
        ))
    } else {
        None
    }
}

fn matches_running_process(
    kind: VersionFamilyKind,
    product_key: &str,
    member: &RawMemberCandidate,
    norm_running: &[String],
) -> bool {
    for proc_path in norm_running {
        if is_exact_or_under(proc_path, &member.norm_path) {
            return true;
        }
        if kind == VersionFamilyKind::Jetbrains
            && proc_path.contains(product_key)
            && proc_path.contains(&member.parsed.label)
        {
            return true;
        }
    }
    false
}

fn matches_installed_inventory(
    kind: VersionFamilyKind,
    product_key: &str,
    member: &RawMemberCandidate,
    inventory: &InstalledSoftwareInventory,
    extra_versions: &[UninstallVersionRecord],
) -> bool {
    let ver_label = member.parsed.label.as_str();
    let ver_major_minor = major_minor_prefix(&member.parsed);

    // 1. Check standard InstalledSoftwareInventory fields.
    for entry in &inventory.uninstall_entries {
        let path_fields = [
            entry.install_location.as_deref(),
            entry.uninstall_string.as_deref(),
            entry.display_icon.as_deref(),
        ];
        for raw in path_fields.into_iter().flatten() {
            if let Some(dir) = extract_dir_from_registry_value(raw, true) {
                if dir == member.norm_path || is_exact_or_under(&dir, &member.norm_path) {
                    return true;
                }
            }
            let raw_lower = raw.to_ascii_lowercase();
            if raw_lower.contains(&member.norm_path) {
                return true;
            }
        }

        if let Some(display_name) = entry.display_name.as_deref() {
            let dn_lower = display_name.to_ascii_lowercase();
            let dn_compact = compact_identifier(display_name);
            let name_matches_product = dn_compact.contains(product_key)
                || product_key_matches_display_name(kind, product_key, &dn_lower);
            if name_matches_product
                && (dn_lower.contains(ver_label)
                    || (kind == VersionFamilyKind::Jetbrains
                        && ver_major_minor
                            .as_deref()
                            .is_some_and(|mm| dn_lower.contains(mm))))
            {
                return true;
            }
        }
    }

    // 2. Check UninstallVersionRecord (`DisplayVersion` + `InstallLocation`).
    for rec in extra_versions {
        let loc_matches = rec
            .install_location
            .as_deref()
            .and_then(|s| extract_dir_from_registry_value(s, false))
            .is_some_and(|dir| {
                dir == member.norm_path
                    || is_exact_or_under(&dir, &member.norm_path)
                    || dir == member.container_norm
            });
        let name_matches = rec.display_name.as_deref().is_some_and(|dn| {
            let dn_lower = dn.to_ascii_lowercase();
            let dn_compact = compact_identifier(dn);
            dn_compact.contains(product_key)
                || product_key_matches_display_name(kind, product_key, &dn_lower)
        });

        if !loc_matches && !name_matches {
            continue;
        }
        if let Some(dv) = rec.display_version.as_deref() {
            let dv_trimmed = dv.trim();
            if version_string_matches(dv_trimmed, ver_label, ver_major_minor.as_deref(), kind) {
                return true;
            }
        }
        if let Some(loc) = rec.install_location.as_deref() {
            let loc_norm = normalize_path_for_hash(&normalize_display_path(loc));
            if loc_norm == member.norm_path
                || is_exact_or_under(&loc_norm, &member.norm_path)
                || (kind == VersionFamilyKind::Jetbrains && loc_norm.contains(ver_label))
            {
                return true;
            }
        }
    }

    false
}

fn product_key_matches_display_name(
    kind: VersionFamilyKind,
    product_key: &str,
    dn_lower: &str,
) -> bool {
    match kind {
        VersionFamilyKind::Jetbrains => {
            if product_key == "intellijidea" || product_key == "ideaic" {
                dn_lower.contains("intellij idea")
            } else if product_key == "pycharmce" {
                dn_lower.contains("pycharm")
            } else if product_key == "androidstudio" {
                dn_lower.contains("android studio")
            } else {
                dn_lower.contains(product_key)
            }
        }
        VersionFamilyKind::ImBrowser => match product_key {
            "wechat" => dn_lower.contains("wechat") || dn_lower.contains("微信"),
            "weixin" => dn_lower.contains("weixin") || dn_lower.contains("微信"),
            "chrome" => dn_lower.contains("google chrome"),
            "edge" => dn_lower.contains("microsoft edge"),
            "brave" => dn_lower.contains("brave"),
            "vivaldi" => dn_lower.contains("vivaldi"),
            _ => dn_lower.contains(product_key),
        },
        _ => dn_lower.contains(product_key),
    }
}

fn version_string_matches(
    installed_ver: &str,
    member_label: &str,
    major_minor: Option<&str>,
    kind: VersionFamilyKind,
) -> bool {
    let iv = installed_ver
        .trim()
        .trim_start_matches('v')
        .to_ascii_lowercase();
    let ml = member_label
        .trim()
        .trim_start_matches('v')
        .to_ascii_lowercase();
    if iv.is_empty() || ml.is_empty() {
        return false;
    }
    if iv == ml || iv.starts_with(&format!("{ml}.")) || ml.starts_with(&format!("{iv}.")) {
        return true;
    }
    if kind == VersionFamilyKind::Jetbrains {
        if let Some(mm) = major_minor {
            if iv == mm || iv.starts_with(&format!("{mm}.")) {
                return true;
            }
        }
    }
    false
}

fn major_minor_prefix(parsed: &ParsedVersion) -> Option<String> {
    if parsed.numeric.len() >= 2 {
        Some(format!("{}.{}", parsed.numeric[0], parsed.numeric[1]))
    } else {
        None
    }
}

fn matches_toolbox_history(
    product_key: &str,
    member: &RawMemberCandidate,
    toolbox_signals: &[ToolboxVersionSignal],
) -> bool {
    let ver_label = member.parsed.label.as_str();
    let mm = major_minor_prefix(&member.parsed);
    for sig in toolbox_signals {
        let hint_compact = compact_identifier(&sig.product_hint);
        let hint_lower = sig.product_hint.to_ascii_lowercase();
        let product_matches = hint_compact.contains(product_key)
            || product_key.contains(&hint_compact)
            || product_key_matches_display_name(
                VersionFamilyKind::Jetbrains,
                product_key,
                &hint_lower,
            );
        if product_matches
            && version_string_matches(
                &sig.version_label,
                ver_label,
                mm.as_deref(),
                VersionFamilyKind::Jetbrains,
            )
        {
            return true;
        }
        if let Some(ref p) = sig.install_path {
            let p_norm = normalize_path_for_hash(&normalize_display_path(p));
            if p_norm == member.norm_path || is_exact_or_under(&p_norm, &member.norm_path) {
                return true;
            }
        }
    }
    false
}

fn matches_visual_elements_manifest(
    member: &RawMemberCandidate,
    manifest_map: &HashMap<String, Vec<String>>,
) -> bool {
    let Some(versions) = manifest_map.get(&member.container_norm) else {
        return false;
    };
    versions.iter().any(|v| {
        let v_clean = v.trim().trim_matches(|c| c == '[' || c == ']');
        v_clean.eq_ignore_ascii_case(&member.parsed.label)
    })
}

fn matches_rustup_settings(member: &RawMemberCandidate, active_toolchains: &[String]) -> bool {
    let dir_lower = member.dir_name.to_ascii_lowercase();
    for tc in active_toolchains {
        let tc_lower = tc.trim().to_ascii_lowercase();
        if tc_lower.is_empty() {
            continue;
        }
        if dir_lower == tc_lower || dir_lower.starts_with(&format!("{tc_lower}-")) {
            return true;
        }
    }
    false
}

fn compute_subtree_latest_mtime_ms(tree: &DirectoryTree, root_id: NodeId) -> i64 {
    let mut latest = 0i64;
    let mut stack = vec![root_id];
    while let Some(cur_id) = stack.pop() {
        let Some(node) = tree.get(cur_id) else {
            continue;
        };
        if node.modified_time_ms > latest {
            latest = node.modified_time_ms;
        }
        if node.is_dir && (cur_id == root_id || !node.is_name_surrogate_reparse()) {
            for child_id in tree.children(cur_id) {
                stack.push(child_id);
            }
        }
    }
    latest
}

fn compute_days_since(modified_ms: i64, now_ms: i64) -> Option<u32> {
    if modified_ms <= 0 {
        return None;
    }
    let delta_ms = now_ms.saturating_sub(modified_ms).max(0);
    Some(u32::try_from(delta_ms / MS_PER_DAY).unwrap_or(u32::MAX))
}

fn current_unix_ms() -> i64 {
    match SystemTime::now().duration_since(UNIX_EPOCH) {
        Ok(d) => i64::try_from(d.as_millis()).unwrap_or(i64::MAX),
        Err(_) => 0,
    }
}

// ============================================================================
// Pure Parsers & Safe Local Signal Collectors (Read-Only, <= 1 MiB cap)
// ============================================================================

/// Parses `%USERPROFILE%\.rustup\settings.toml` for `default_toolchain` and `[overrides]` values
/// without requiring any external TOML parser crate.
pub fn parse_rustup_settings_toml(content: &str) -> Vec<String> {
    let mut out = BTreeSet::new();
    let mut in_overrides = false;
    for raw_line in content.lines() {
        let line = strip_toml_comment(raw_line).trim();
        if line.is_empty() {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            let section = line[1..line.len() - 1].trim();
            in_overrides = section.eq_ignore_ascii_case("overrides");
            continue;
        }
        let Some((lhs, rhs)) = line.split_once('=') else {
            continue;
        };
        let key = lhs.trim();
        let val = unquote_toml_string(rhs.trim());
        if val.is_empty() {
            continue;
        }
        if (!in_overrides && key == "default_toolchain") || in_overrides {
            out.insert(val);
        }
    }
    out.into_iter().collect()
}

fn strip_toml_comment(line: &str) -> &str {
    let mut in_double = false;
    let mut in_single = false;
    let mut escaped = false;
    for (idx, ch) in line.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        match ch {
            '\\' if in_double => escaped = true,
            '"' if !in_single => in_double = !in_double,
            '\'' if !in_double => in_single = !in_single,
            '#' if !in_double && !in_single => return &line[..idx],
            _ => {}
        }
    }
    line
}

fn unquote_toml_string(s: &str) -> String {
    let trimmed = s.trim();
    if trimmed.len() >= 2
        && ((trimmed.starts_with('"') && trimmed.ends_with('"'))
            || (trimmed.starts_with('\'') && trimmed.ends_with('\'')))
    {
        trimmed[1..trimmed.len() - 1].trim().to_string()
    } else {
        trimmed.to_string()
    }
}

/// Parses JetBrains Toolbox `.history.json` or `state.json` payloads to extract active/current
/// tool versions.
pub fn parse_jetbrains_toolbox_history(content: &str) -> Vec<ToolboxVersionSignal> {
    let Ok(val) = serde_json::from_str::<serde_json::Value>(content) else {
        return Vec::new();
    };
    let mut out = Vec::new();

    // Shape 1: `.history.json` -> `{ "history": [ { "item": { "name"|"toolId", "version", "majorVersion" } } ] }`
    // Take the latest entry in `history` array (the currently active channel version).
    if let Some(history) = val.get("history").and_then(|v| v.as_array()) {
        if let Some(latest) = history.last() {
            if let Some(sig) = extract_toolbox_item_signal(latest.get("item").unwrap_or(latest)) {
                out.push(sig);
            }
        }
    }

    // Shape 2: `state.json` -> `{ "tools": [ { "toolId", "displayName", "version", "installLocation" } ] }`
    if let Some(tools) = val.get("tools").and_then(|v| v.as_array()) {
        for tool in tools {
            if let Some(sig) = extract_toolbox_item_signal(tool) {
                out.push(sig);
            }
        }
    }

    out
}

fn extract_toolbox_item_signal(obj: &serde_json::Value) -> Option<ToolboxVersionSignal> {
    let product_hint = obj
        .get("displayName")
        .or_else(|| obj.get("name"))
        .or_else(|| obj.get("toolId"))
        .and_then(|v| v.as_str())?
        .trim()
        .to_string();
    let version_label = obj
        .get("majorVersion")
        .or_else(|| obj.get("version"))
        .or_else(|| obj.get("displayVersion"))
        .and_then(|v| v.as_str())?
        .trim()
        .to_string();
    if product_hint.is_empty() || version_label.is_empty() {
        return None;
    }
    let install_path = obj
        .get("installLocation")
        .and_then(|v| v.as_str())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    Some(ToolboxVersionSignal {
        product_hint,
        version_label,
        install_path,
    })
}

/// Parses Chromium-style `*.VisualElementsManifest.xml` to extract active 4-part version prefixes
/// such as `131.0.6778.205` from `Square150x150Logo="131.0.6778.205\VisualElements\Logo.png"`.
pub fn parse_visual_elements_manifest(content: &str) -> Vec<String> {
    let mut versions = BTreeSet::new();
    for attr in ["Square150x150Logo", "Square70x70Logo", "Logo"] {
        let mut rest = content;
        while let Some(pos) = rest.find(attr) {
            let after = &rest[pos + attr.len()..];
            if let Some(eq) = after.find('=') {
                let val_part = after[eq + 1..].trim_start();
                let quote = val_part.as_bytes().first().copied();
                if quote == Some(b'"') || quote == Some(b'\'') {
                    let qchar = quote.unwrap() as char;
                    if let Some(end) = val_part[1..].find(qchar) {
                        let raw_val = &val_part[1..1 + end];
                        let first_seg = raw_val.split(['\\', '/']).next().unwrap_or("");
                        if parse_four_part_version_dir(first_seg, false).is_some() {
                            versions.insert(first_seg.to_string());
                        }
                    }
                }
            }
            rest = &rest[pos + attr.len()..];
        }
    }
    versions.into_iter().collect()
}

/// Reads a small UTF-8 / UTF-16 text file safely (<= `MAX_PROBE_FILE_BYTES`, rejects symlinks).
fn read_small_config_text(path: &Path) -> Option<String> {
    let meta = fs::symlink_metadata(path).ok()?;
    if meta.file_type().is_symlink() || !meta.is_file() || meta.len() > MAX_PROBE_FILE_BYTES {
        return None;
    }
    let bytes = fs::read(path).ok()?;
    if bytes.len() as u64 > MAX_PROBE_FILE_BYTES {
        return None;
    }
    Some(String::from_utf8_lossy(&bytes).into_owned())
}

/// Collects local read-only active-version signals from `EnvContext`, `.rustup\settings.toml`,
/// JetBrains Toolbox `state.json` / `.history.json`, Windows Uninstall `DisplayVersion` registry
/// keys, and `VisualElementsManifest.xml` files adjacent to browser containers found in `tree`.
pub fn collect_local_version_signals(
    tree: &DirectoryTree,
    env: &EnvContext,
    user_sid: Option<&str>,
    running_executable_paths: Vec<String>,
) -> VersionFamilyActiveSignals {
    let mut signals = VersionFamilyActiveSignals {
        running_executable_paths,
        uninstall_display_versions: collect_uninstall_display_versions(user_sid, env),
        ..VersionFamilyActiveSignals::default()
    };

    // 1. PATH environment entries
    if let Some(path_val) = env.get("PATH").or_else(|| env.get("Path")) {
        for seg in path_val.split(';') {
            let trimmed = seg.trim().trim_matches('"');
            if !trimmed.is_empty() {
                signals.path_env_entries.push(trimmed.to_string());
            }
        }
    }

    // 2. `.rustup\settings.toml`
    if let Some(rustup_home) = env
        .get("RUSTUP_HOME")
        .map(str::to_string)
        .or_else(|| env.get("USERPROFILE").map(|u| format!(r"{u}\.rustup")))
    {
        let settings_path = Path::new(&rustup_home).join("settings.toml");
        if let Some(text) = read_small_config_text(&settings_path) {
            signals.rustup_active_toolchains = parse_rustup_settings_toml(&text);
        }
    }

    // 3. JetBrains Toolbox `state.json` & `.history.json` (bounded depth <= 3)
    if let Some(local_app) = env.get("LOCALAPPDATA") {
        let tb_root = Path::new(local_app).join("JetBrains").join("Toolbox");
        let state_json = tb_root.join("state.json");
        if let Some(text) = read_small_config_text(&state_json) {
            signals
                .toolbox_active_versions
                .extend(parse_jetbrains_toolbox_history(&text));
        }
        let tb_apps = tb_root.join("apps");
        if let Ok(entries) = fs::read_dir(&tb_apps) {
            for prod_entry in entries.flatten().take(32) {
                let prod_path = prod_entry.path();
                if let Ok(ch_entries) = fs::read_dir(&prod_path) {
                    for ch_entry in ch_entries.flatten().take(8) {
                        let hist = ch_entry.path().join(".history.json");
                        if let Some(text) = read_small_config_text(&hist) {
                            signals
                                .toolbox_active_versions
                                .extend(parse_jetbrains_toolbox_history(&text));
                        }
                    }
                }
            }
        }
    }

    // 4. `*.VisualElementsManifest.xml` for browser `Application` directories present in `tree`
    for node_idx in 0..tree.len() {
        let node_id = NodeId(node_idx as u32);
        let Some(node) = tree.get(node_id) else {
            continue;
        };
        if !node.is_dir || !node.name.eq_ignore_ascii_case("application") {
            continue;
        }
        let full_path = tree.full_path(node_id);
        let norm_path = normalize_path_for_hash(&full_path);
        if identify_browser_application_container(tree, node_id, &norm_path).is_none() {
            continue;
        }
        let mut found_versions = Vec::new();
        for cid in tree.children(node_id) {
            let Some(c) = tree.get(cid) else {
                continue;
            };
            if !c.is_dir
                && c.name
                    .to_ascii_lowercase()
                    .ends_with("visualelementsmanifest.xml")
            {
                let xml_path = tree.full_path(cid);
                if let Some(text) = read_small_config_text(Path::new(&xml_path)) {
                    found_versions.extend(parse_visual_elements_manifest(&text));
                }
            }
        }
        if !found_versions.is_empty() {
            signals
                .manifest_active_versions
                .entry(norm_path)
                .or_default()
                .extend(found_versions);
        }
    }

    signals
}

/// Collects Uninstall registry `DisplayVersion` records alongside install paths (read-only).
pub fn collect_uninstall_display_versions(
    user_sid: Option<&str>,
    expand_env: &EnvContext,
) -> Vec<UninstallVersionRecord> {
    #[cfg(windows)]
    {
        win_uninstall_versions::collect(user_sid, expand_env)
    }
    #[cfg(not(windows))]
    {
        let _ = (user_sid, expand_env);
        Vec::new()
    }
}

#[cfg(windows)]
mod win_uninstall_versions {
    use windows::core::PCWSTR;
    use windows::Win32::Foundation::{ERROR_MORE_DATA, ERROR_NO_MORE_ITEMS, ERROR_SUCCESS};
    use windows::Win32::System::Registry::{
        RegCloseKey, RegEnumKeyExW, RegOpenKeyExW, RegQueryValueExW, HKEY, HKEY_CURRENT_USER,
        HKEY_LOCAL_MACHINE, HKEY_USERS, KEY_READ, KEY_WOW64_32KEY, KEY_WOW64_64KEY, REG_EXPAND_SZ,
        REG_SAM_FLAGS, REG_SZ, REG_VALUE_TYPE,
    };

    use super::UninstallVersionRecord;
    use crate::env::EnvContext;

    const UNINSTALL_SUBKEY: &str = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall";

    struct OwnedHkey(HKEY);

    impl Drop for OwnedHkey {
        fn drop(&mut self) {
            unsafe {
                let _ = RegCloseKey(self.0);
            }
        }
    }

    pub(super) fn collect(
        user_sid: Option<&str>,
        expand_env: &EnvContext,
    ) -> Vec<UninstallVersionRecord> {
        let mut out = Vec::new();
        read_hive(
            HKEY_LOCAL_MACHINE,
            UNINSTALL_SUBKEY,
            KEY_READ | KEY_WOW64_64KEY,
            expand_env,
            &mut out,
        );
        read_hive(
            HKEY_LOCAL_MACHINE,
            UNINSTALL_SUBKEY,
            KEY_READ | KEY_WOW64_32KEY,
            expand_env,
            &mut out,
        );
        if let Some(sid) = user_sid.map(str::trim).filter(|s| !s.is_empty()) {
            let sub = format!(r"{sid}\{UNINSTALL_SUBKEY}");
            read_hive(HKEY_USERS, &sub, KEY_READ, expand_env, &mut out);
        } else {
            read_hive(
                HKEY_CURRENT_USER,
                UNINSTALL_SUBKEY,
                KEY_READ,
                expand_env,
                &mut out,
            );
        }
        out
    }

    fn to_wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    fn open_key(root: HKEY, subkey: &str, sam: REG_SAM_FLAGS) -> Option<OwnedHkey> {
        let wide = to_wide(subkey);
        let mut hkey = HKEY::default();
        let res = unsafe { RegOpenKeyExW(root, PCWSTR(wide.as_ptr()), Some(0), sam, &mut hkey) };
        if res == ERROR_SUCCESS {
            Some(OwnedHkey(hkey))
        } else {
            None
        }
    }

    fn enum_subkeys(parent: HKEY) -> Vec<String> {
        let mut names = Vec::new();
        let mut index = 0u32;
        let mut buf = vec![0u16; 260];
        loop {
            let mut len = buf.len() as u32;
            let res = unsafe {
                RegEnumKeyExW(
                    parent,
                    index,
                    Some(windows::core::PWSTR(buf.as_mut_ptr())),
                    &mut len,
                    None,
                    None,
                    None,
                    None,
                )
            };
            if res == ERROR_NO_MORE_ITEMS {
                break;
            }
            if res == ERROR_MORE_DATA {
                buf.resize(buf.len() * 2, 0);
                continue;
            }
            if res != ERROR_SUCCESS {
                break;
            }
            names.push(String::from_utf16_lossy(&buf[..len as usize]));
            index += 1;
        }
        names
    }

    fn query_string(key: HKEY, name: &str, expand_env: Option<&EnvContext>) -> Option<String> {
        let wide_name = to_wide(name);
        let mut vtype = REG_VALUE_TYPE::default();
        let mut byte_len = 0u32;
        let res = unsafe {
            RegQueryValueExW(
                key,
                PCWSTR(wide_name.as_ptr()),
                None,
                Some(&mut vtype),
                None,
                Some(&mut byte_len),
            )
        };
        if res != ERROR_SUCCESS || byte_len == 0 || byte_len > 32_768 {
            return None;
        }
        if vtype != REG_SZ && vtype != REG_EXPAND_SZ {
            return None;
        }
        let mut buf = vec![0u8; byte_len as usize];
        let res2 = unsafe {
            RegQueryValueExW(
                key,
                PCWSTR(wide_name.as_ptr()),
                None,
                Some(&mut vtype),
                Some(buf.as_mut_ptr()),
                Some(&mut byte_len),
            )
        };
        if res2 != ERROR_SUCCESS {
            return None;
        }
        let u16_slice: Vec<u16> = buf
            .as_chunks::<2>()
            .0
            .iter()
            .map(|c| u16::from_le_bytes(*c))
            .collect();
        let nul = u16_slice
            .iter()
            .position(|&c| c == 0)
            .unwrap_or(u16_slice.len());
        let raw = String::from_utf16_lossy(&u16_slice[..nul])
            .trim()
            .to_string();
        if raw.is_empty() {
            return None;
        }
        if vtype == REG_EXPAND_SZ {
            if let Some(env) = expand_env {
                if let Ok(crate::env::PathExpansionOutcome::Expanded(exp)) =
                    env.expand_path_template(&raw)
                {
                    return Some(exp.display);
                }
            }
        }
        Some(raw)
    }

    fn read_hive(
        root: HKEY,
        subkey: &str,
        sam: REG_SAM_FLAGS,
        expand_env: &EnvContext,
        out: &mut Vec<UninstallVersionRecord>,
    ) {
        let Some(parent) = open_key(root, subkey, sam) else {
            return;
        };
        for child_name in enum_subkeys(parent.0) {
            let Some(child) = open_key(parent.0, &child_name, sam) else {
                continue;
            };
            let display_version = query_string(child.0, "DisplayVersion", None);
            let display_name = query_string(child.0, "DisplayName", None);
            if display_version.is_none() && display_name.is_none() {
                continue;
            }
            out.push(UninstallVersionRecord {
                display_name,
                display_version,
                install_location: query_string(child.0, "InstallLocation", Some(expand_env)),
                uninstall_string: query_string(child.0, "UninstallString", Some(expand_env)),
                display_icon: query_string(child.0, "DisplayIcon", Some(expand_env)),
            });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::inventory::{UninstallEntry, UninstallSource};
    use core_mft::{
        build_tree_from_mft, DataStream, FileNameAttr, FileNameNamespace, FileReference, MftRecord,
        FILE_ATTR_DIRECTORY, FRN_ROOT_DIR,
    };

    const NOW_MS: i64 = 1_750_000_000_000;
    const DAY_MS: i64 = 86_400_000;
    const FILETIME_UNIX_EPOCH_TICKS: u64 = 116_444_736_000_000_000;

    fn unix_ms_to_filetime(ms: i64) -> u64 {
        if ms <= 0 {
            0
        } else {
            FILETIME_UNIX_EPOCH_TICKS + (ms as u64) * 10_000
        }
    }

    fn test_env() -> EnvContext {
        EnvContext::from_user_context(
            r"C:\Users\alice",
            Some(r"C:\Users\alice\AppData\Local"),
            &BTreeMap::new(),
        )
    }

    struct TestTreeBuilder {
        next_frn: u64,
        records: Vec<MftRecord>,
        dir_lookup: HashMap<(u64, String), u64>,
    }

    impl TestTreeBuilder {
        fn new() -> Self {
            Self {
                next_frn: 100,
                records: Vec::new(),
                dir_lookup: HashMap::new(),
            }
        }

        fn ensure_dir_path(&mut self, segs: &[&str], mtime_ms: i64) -> u64 {
            let mut cur = FRN_ROOT_DIR;
            let ft = unix_ms_to_filetime(mtime_ms);
            for seg in segs {
                let key = (cur, seg.to_ascii_lowercase());
                if let Some(&existing) = self.dir_lookup.get(&key) {
                    cur = existing;
                    continue;
                }
                let frn = self.next_frn;
                self.next_frn += 1;
                self.records.push(MftRecord {
                    frn,
                    sequence_number: 1,
                    is_directory: true,
                    is_meta: false,
                    file_attributes: FILE_ATTR_DIRECTORY,
                    created_time: ft,
                    modified_time: ft,
                    hard_link_count: 1,
                    reparse_tag: None,
                    names: vec![FileNameAttr {
                        parent_ref: FileReference::from_parts(cur, 1),
                        created_time: ft,
                        modified_time: ft,
                        mft_modified_time: ft,
                        accessed_time: ft,
                        allocated_size: 0,
                        real_size: 0,
                        flags: FILE_ATTR_DIRECTORY,
                        reparse_value: 0,
                        namespace: FileNameNamespace::Win32,
                        name: (*seg).to_string(),
                    }],
                    streams: Vec::new(),
                    allocated_size: 0,
                    logical_size: 0,
                    is_compressed_or_sparse: false,
                    merged_extension_count: 0,
                });
                self.dir_lookup.insert(key, frn);
                cur = frn;
            }
            cur
        }

        fn add_file(&mut self, parent_frn: u64, name: &str, bytes: u64, mtime_ms: i64) {
            let frn = self.next_frn;
            self.next_frn += 1;
            let ft = unix_ms_to_filetime(mtime_ms);
            self.records.push(MftRecord {
                frn,
                sequence_number: 1,
                is_directory: false,
                is_meta: false,
                file_attributes: 0x20,
                created_time: ft,
                modified_time: ft,
                hard_link_count: 1,
                reparse_tag: None,
                names: vec![FileNameAttr {
                    parent_ref: FileReference::from_parts(parent_frn, 1),
                    created_time: ft,
                    modified_time: ft,
                    mft_modified_time: ft,
                    accessed_time: ft,
                    allocated_size: bytes,
                    real_size: bytes,
                    flags: 0x20,
                    reparse_value: 0,
                    namespace: FileNameNamespace::Win32,
                    name: name.to_string(),
                }],
                streams: vec![DataStream {
                    name: String::new(),
                    is_resident: false,
                    is_compressed: false,
                    is_sparse: false,
                    compression_unit: 0,
                    allocated_size: bytes,
                    logical_size: bytes,
                }],
                allocated_size: bytes,
                logical_size: bytes,
                is_compressed_or_sparse: false,
                merged_extension_count: 0,
            });
        }

        fn build(self) -> DirectoryTree {
            build_tree_from_mft("C:", &self.records).unwrap()
        }
    }

    #[test]
    fn jetbrains_protects_highest_and_toolbox_and_unchecks_recent_old_version() {
        let mut b = TestTreeBuilder::new();
        let old_90d = NOW_MS - 90 * DAY_MS;
        let old_10d = NOW_MS - 10 * DAY_MS;
        let cur_2d = NOW_MS - 2 * DAY_MS;

        let jb_233 = b.ensure_dir_path(
            &[
                "Users",
                "alice",
                "AppData",
                "Local",
                "JetBrains",
                "PyCharm2023.3",
            ],
            old_90d,
        );
        b.add_file(jb_233, "caches.dat", 50 * 1024 * 1024, old_90d);

        let jb_241 = b.ensure_dir_path(
            &[
                "Users",
                "alice",
                "AppData",
                "Local",
                "JetBrains",
                "PyCharm2024.1",
            ],
            old_10d,
        );
        b.add_file(jb_241, "index.dat", 80 * 1024 * 1024, old_10d);

        let jb_242 = b.ensure_dir_path(
            &[
                "Users",
                "alice",
                "AppData",
                "Local",
                "JetBrains",
                "PyCharm2024.2",
            ],
            cur_2d,
        );
        b.add_file(jb_242, "index.dat", 120 * 1024 * 1024, cur_2d);

        let jb_243 = b.ensure_dir_path(
            &[
                "Users",
                "alice",
                "AppData",
                "Local",
                "JetBrains",
                "PyCharm2024.3",
            ],
            cur_2d,
        );
        b.add_file(jb_243, "index.dat", 150 * 1024 * 1024, cur_2d);

        // Single-version WebStorm must be rejected (< 2 versions)
        let ws_only = b.ensure_dir_path(
            &[
                "Users",
                "alice",
                "AppData",
                "Local",
                "JetBrains",
                "WebStorm2024.3",
            ],
            old_90d,
        );
        b.add_file(ws_only, "cache.bin", 40 * 1024 * 1024, old_90d);
        // Same version in Roaming must STILL count as 1 distinct version!
        let ws_roam = b.ensure_dir_path(
            &[
                "Users",
                "alice",
                "AppData",
                "Roaming",
                "JetBrains",
                "WebStorm2024.3",
            ],
            old_90d,
        );
        b.add_file(ws_roam, "options.xml", 10 * 1024 * 1024, old_90d);

        let tree = b.build();

        let env = test_env();
        let bl = ProtectedBlacklist::from_env(&env);
        let inv = InstalledSoftwareInventory::default();
        let mut signals = VersionFamilyActiveSignals::default();
        signals.toolbox_active_versions.push(ToolboxVersionSignal {
            product_hint: "PyCharm".to_string(),
            version_label: "2024.2".to_string(),
            install_path: None,
        });

        let cfg = VersionFamilyDiscoveryConfig {
            now_unix_ms: Some(NOW_MS),
            ..Default::default()
        };
        let report = discover_version_families(&tree, &env, &bl, &inv, &signals, &cfg);
        assert_eq!(report.skipped_single_version_families, 1);
        assert_eq!(report.families.len(), 1);

        let fam = &report.families[0];
        assert_eq!(fam.family_id, "vf:jetbrains:pycharm");
        assert_eq!(fam.total_version_count, 4);
        assert_eq!(fam.protected_version_count, 2); // 2024.3 (Highest) + 2024.2 (Toolbox)
        assert_eq!(fam.reclaimable_version_count, 2); // 2024.1 + 2023.3

        let by_ver: HashMap<&str, &VersionMember> = fam
            .members
            .iter()
            .map(|m| (m.version_label.as_str(), m))
            .collect();
        assert_eq!(
            by_ver["2024.3"].disposition,
            VersionEntryDisposition::ProtectedActive
        );
        assert!(by_ver["2024.3"]
            .protection_signals
            .contains(&VersionProtectionSignal::HighestVersion));
        assert_eq!(
            by_ver["2024.2"].disposition,
            VersionEntryDisposition::ProtectedActive
        );
        assert!(by_ver["2024.2"]
            .protection_signals
            .contains(&VersionProtectionSignal::ToolboxHistory));
        // 2024.1 modified 10 days ago -> OldCandidate but unchecked (<= 30 days)
        assert_eq!(
            by_ver["2024.1"].disposition,
            VersionEntryDisposition::OldCandidate
        );
        assert!(!by_ver["2024.1"].default_selected);
        // 2023.3 modified 90 days ago -> OldCandidate & default_selected
        assert_eq!(
            by_ver["2023.3"].disposition,
            VersionEntryDisposition::OldCandidate
        );
        assert!(by_ver["2023.3"].default_selected);
        assert!(by_ver["2023.3"].quarantine_only);
    }

    #[test]
    fn electron_squirrel_excludes_onedrive_and_protects_running_older_version() {
        let mut b = TestTreeBuilder::new();
        let old = NOW_MS - 45 * DAY_MS;

        // Discord with 3 versions + Update.exe
        let discord = b.ensure_dir_path(&["Users", "alice", "AppData", "Local", "Discord"], old);
        b.add_file(discord, "Update.exe", 2 * 1024 * 1024, old);
        for (ver, sz) in [
            ("app-1.0.9160", 40),
            ("app-1.0.9162", 45),
            ("app-1.0.9165", 50),
        ] {
            let vdir =
                b.ensure_dir_path(&["Users", "alice", "AppData", "Local", "Discord", ver], old);
            b.add_file(vdir, "Discord.exe", sz * 1024 * 1024, old);
        }

        // OneDrive under LocalAppData with app-* MUST be hard excluded!
        let od = b.ensure_dir_path(&["Users", "alice", "AppData", "Local", "OneDrive"], old);
        b.add_file(od, "Update.exe", 1024 * 1024, old);
        for ver in ["app-24.100.0", "app-24.200.0"] {
            let vdir = b.ensure_dir_path(
                &["Users", "alice", "AppData", "Local", "OneDrive", ver],
                old,
            );
            b.add_file(vdir, "OneDrive.exe", 30 * 1024 * 1024, old);
        }

        // System component Squirrel-like app MUST be hard excluded!
        let sys_app = b.ensure_dir_path(&["Users", "alice", "AppData", "Local", "SysHelper"], old);
        b.add_file(sys_app, "Update.exe", 1024 * 1024, old);
        for ver in ["app-1.0.0", "app-2.0.0"] {
            let vdir = b.ensure_dir_path(
                &["Users", "alice", "AppData", "Local", "SysHelper", ver],
                old,
            );
            b.add_file(vdir, "SysHelper.exe", 20 * 1024 * 1024, old);
        }

        let tree = b.build();

        let env = test_env();
        let bl = ProtectedBlacklist::from_env(&env);
        let inv = InstalledSoftwareInventory::from_entries(
            vec![UninstallEntry {
                registry_key: "SysHelper".to_string(),
                source: UninstallSource::Hklm64,
                display_name: Some("SysHelper".to_string()),
                publisher: Some("Contoso".to_string()),
                install_location: Some(r"C:\Users\alice\AppData\Local\SysHelper".to_string()),
                uninstall_string: None,
                display_icon: None,
                is_system_component: true,
            }],
            vec![],
        );
        let mut signals = VersionFamilyActiveSignals::default();
        // Currently running 1.0.9162 even though 1.0.9165 is highest! Both must be protected!
        signals
            .running_executable_paths
            .push(r"C:\Users\alice\AppData\Local\Discord\app-1.0.9162\Discord.exe".to_string());

        let cfg = VersionFamilyDiscoveryConfig {
            now_unix_ms: Some(NOW_MS),
            ..Default::default()
        };
        let report = discover_version_families(&tree, &env, &bl, &inv, &signals, &cfg);
        assert_eq!(report.skipped_protected_families, 2);
        assert_eq!(report.families.len(), 1);
        let fam = &report.families[0];
        assert_eq!(fam.family_id, "vf:electron:discord");
        assert_eq!(fam.confidence, VersionConfidence::High);
        assert_eq!(fam.protected_version_count, 2);
        assert_eq!(fam.reclaimable_version_count, 1);

        let by_ver: HashMap<&str, &VersionMember> = fam
            .members
            .iter()
            .map(|m| (m.dir_name.as_str(), m))
            .collect();
        assert_eq!(
            by_ver["app-1.0.9165"].disposition,
            VersionEntryDisposition::ProtectedActive
        );
        assert_eq!(
            by_ver["app-1.0.9162"].disposition,
            VersionEntryDisposition::ProtectedActive
        );
        assert!(by_ver["app-1.0.9162"]
            .protection_signals
            .contains(&VersionProtectionSignal::RunningProcess));
        assert_eq!(
            by_ver["app-1.0.9160"].disposition,
            VersionEntryDisposition::OldCandidate
        );
        assert!(by_ver["app-1.0.9160"].default_selected);
    }

    #[test]
    fn im_browser_excludes_edgecore_protects_manifest_and_forces_default_unchecked() {
        let mut b = TestTreeBuilder::new();
        let old = NOW_MS - 60 * DAY_MS;

        // Chrome Application with 3 versions
        let chrome_app =
            b.ensure_dir_path(&["Program Files", "Google", "Chrome", "Application"], old);
        b.add_file(chrome_app, "chrome.exe", 3 * 1024 * 1024, old);
        for ver in ["129.0.6668.90", "130.0.6723.58", "131.0.6778.205"] {
            let vd = b.ensure_dir_path(
                &["Program Files", "Google", "Chrome", "Application", ver],
                old,
            );
            b.add_file(vd, "chrome.dll", 120 * 1024 * 1024, old);
        }

        // EdgeCore MUST be hard excluded!
        for ver in ["130.0.2849.46", "131.0.2903.51"] {
            let vd = b.ensure_dir_path(&["Program Files (x86)", "Microsoft", "EdgeCore", ver], old);
            b.add_file(vd, "msedge.dll", 140 * 1024 * 1024, old);
        }

        // WeChat 3.x with 2 bracketed versions
        let wx = b.ensure_dir_path(&["Program Files", "Tencent", "WeChat"], old);
        b.add_file(wx, "WeChat.exe", 5 * 1024 * 1024, old);
        for ver in ["[3.9.10.27]", "[3.9.12.15]"] {
            let vd = b.ensure_dir_path(&["Program Files", "Tencent", "WeChat", ver], old);
            b.add_file(vd, "WeChatWin.dll", 90 * 1024 * 1024, old);
        }

        let tree = b.build();

        let env = test_env();
        let bl = ProtectedBlacklist::from_env(&env);
        let inv = InstalledSoftwareInventory::default();
        let mut signals = VersionFamilyActiveSignals::default();
        signals.manifest_active_versions.insert(
            normalize_path_for_hash(r"C:\Program Files\Google\Chrome\Application"),
            vec!["130.0.6723.58".to_string()],
        );

        let cfg = VersionFamilyDiscoveryConfig {
            now_unix_ms: Some(NOW_MS),
            ..Default::default()
        };
        let report = discover_version_families(&tree, &env, &bl, &inv, &signals, &cfg);
        assert_eq!(report.skipped_protected_families, 1); // EdgeCore excluded
        assert_eq!(report.families.len(), 2);

        let chrome = report
            .families
            .iter()
            .find(|f| f.family_id == "vf:im_browser:chrome")
            .unwrap();
        assert_eq!(chrome.protected_version_count, 2); // 131 (highest) + 130 (manifest)
        assert_eq!(chrome.reclaimable_version_count, 1); // 129
        assert_eq!(chrome.default_selected_allocated_bytes, 0);
        assert!(chrome.members.iter().all(|m| !m.default_selected));

        let wechat = report
            .families
            .iter()
            .find(|f| f.family_id == "vf:im_browser:wechat")
            .unwrap();
        assert_eq!(wechat.protected_version_count, 1); // 3.9.12.15
        assert_eq!(wechat.reclaimable_version_count, 1); // 3.9.10.27
        assert!(wechat.members.iter().all(|m| !m.default_selected));
    }

    #[test]
    fn sdk_runtime_protects_rustup_settings_path_recent_and_forces_default_unchecked() {
        let mut b = TestTreeBuilder::new();
        let old_100d = NOW_MS - 100 * DAY_MS;
        let recent_20d = NOW_MS - 20 * DAY_MS;

        // Rustup toolchains: stable (rolling), 1.78 (override), 1.75 (recent 20d), 1.70 (old 100d)
        for (name, mtime) in [
            ("stable-x86_64-pc-windows-msvc", old_100d),
            ("1.78.0-x86_64-pc-windows-msvc", old_100d),
            ("1.75.0-x86_64-pc-windows-msvc", recent_20d),
            ("1.70.0-x86_64-pc-windows-msvc", old_100d),
        ] {
            let td = b.ensure_dir_path(&["Users", "alice", ".rustup", "toolchains", name], mtime);
            b.add_file(td, "rustc.exe", 200 * 1024 * 1024, mtime);
        }

        // nvm: v22.9.0 (highest), v20.11.1 (in PATH), v18.19.0 (old 100d)
        for name in ["v22.9.0", "v20.11.1", "v18.19.0"] {
            let vd = b.ensure_dir_path(
                &["Users", "alice", "AppData", "Roaming", "nvm", name],
                old_100d,
            );
            b.add_file(vd, "node.exe", 80 * 1024 * 1024, old_100d);
        }

        // Android SDK NDK + Gradle Wrapper dists
        for name in ["25.2.9519653", "26.1.10909125"] {
            let vd = b.ensure_dir_path(
                &[
                    "Users", "alice", "AppData", "Local", "Android", "Sdk", "ndk", name,
                ],
                old_100d,
            );
            b.add_file(vd, "clang.exe", 500 * 1024 * 1024, old_100d);
        }
        for name in ["gradle-8.5-bin", "gradle-8.10.2-bin"] {
            let vd = b.ensure_dir_path(
                &["Users", "alice", ".gradle", "wrapper", "dists", name],
                old_100d,
            );
            b.add_file(vd, "gradle.zip", 130 * 1024 * 1024, old_100d);
        }

        let tree = b.build();

        let env = test_env();
        let bl = ProtectedBlacklist::from_env(&env);
        let inv = InstalledSoftwareInventory::default();
        let signals = VersionFamilyActiveSignals {
            rustup_active_toolchains: parse_rustup_settings_toml(
                r#"
default_toolchain = "stable-x86_64-pc-windows-msvc"
[overrides]
"D:\\work\\legacy" = "1.78.0-x86_64-pc-windows-msvc"
"#,
            ),
            path_env_entries: vec![r"C:\Users\alice\AppData\Roaming\nvm\v20.11.1".to_string()],
            ..Default::default()
        };

        let cfg = VersionFamilyDiscoveryConfig {
            now_unix_ms: Some(NOW_MS),
            ..Default::default()
        };
        let report = discover_version_families(&tree, &env, &bl, &inv, &signals, &cfg);
        assert_eq!(report.families.len(), 4);

        let rustup = report
            .families
            .iter()
            .find(|f| f.family_id == "vf:sdk:rustup")
            .unwrap();
        assert_eq!(rustup.protected_version_count, 3); // stable + 1.78 (override) + 1.75 (recent <= 60d)
        assert_eq!(rustup.reclaimable_version_count, 1); // 1.70
        assert!(rustup.members.iter().all(|m| !m.default_selected));

        let nvm = report
            .families
            .iter()
            .find(|f| f.family_id == "vf:sdk:nvm")
            .unwrap();
        assert_eq!(nvm.protected_version_count, 2); // v22.9.0 (highest) + v20.11.1 (PATH)
        assert_eq!(nvm.reclaimable_version_count, 1); // v18.19.0
        assert!(nvm.members.iter().all(|m| !m.default_selected));

        let ndk = report
            .families
            .iter()
            .find(|f| f.family_id == "vf:sdk:android_ndk")
            .unwrap();
        assert_eq!(ndk.protected_version_count, 1);
        assert_eq!(ndk.reclaimable_version_count, 1);
        assert!(ndk.members.iter().all(|m| !m.default_selected));

        let gradle = report
            .families
            .iter()
            .find(|f| f.family_id == "vf:sdk:gradle_wrapper")
            .unwrap();
        assert_eq!(gradle.protected_version_count, 1);
        assert_eq!(gradle.reclaimable_version_count, 1);
        assert!(gradle.members.iter().all(|m| !m.default_selected));
    }

    #[test]
    fn parsers_handle_rustup_toml_toolbox_json_and_visual_elements_xml() {
        let toml = r#"
# rustup settings
default_toolchain = "stable-x86_64-pc-windows-msvc" # trailing comment
profile = "default"

[overrides]
"C:\\repo\\a" = "1.79.0-x86_64-pc-windows-msvc"
"C:\\repo\\b" = 'nightly-2024-08-01-x86_64-pc-windows-msvc'
"#;
        let tcs = parse_rustup_settings_toml(toml);
        assert!(tcs.contains(&"stable-x86_64-pc-windows-msvc".to_string()));
        assert!(tcs.contains(&"1.79.0-x86_64-pc-windows-msvc".to_string()));
        assert!(tcs.contains(&"nightly-2024-08-01-x86_64-pc-windows-msvc".to_string()));

        let tb = r#"{
            "history": [
                { "item": { "name": "PyCharm", "version": "2024.1.2", "majorVersion": "2024.1" } },
                { "item": { "name": "PyCharm", "version": "2024.3.1", "majorVersion": "2024.3" } }
            ]
        }"#;
        let tb_sigs = parse_jetbrains_toolbox_history(tb);
        assert_eq!(tb_sigs.len(), 1);
        assert_eq!(tb_sigs[0].version_label, "2024.3");

        let xml = r#"<Application>
            <VisualElements Square150x150Logo="131.0.6778.205\VisualElements\Logo.png"
                            Square70x70Logo="131.0.6778.205\VisualElements\SmallLogo.png" />
        </Application>"#;
        let vers = parse_visual_elements_manifest(xml);
        assert_eq!(vers, vec!["131.0.6778.205".to_string()]);
    }
}
