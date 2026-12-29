use std::collections::HashMap;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use core_mft::{DirectoryTree, NodeId, TreeNode};
use serde::{Deserialize, Serialize};

use crate::blacklist::ProtectedBlacklist;
use crate::signature::{
    AuthenticodeInfo, SignatureStatus, SignatureVerifier, WinAuthenticodeVerifier,
};

/// Default number of top file extensions included in a [`DirectoryProfile`].
pub const DEFAULT_PROFILE_TOP_EXTENSIONS: usize = 3;
/// Default maximum depth-2 subdirectories included in a [`DirectoryProfile`].
pub const DEFAULT_PROFILE_MAX_DEPTH2_SUBDIRS: usize = 16;
/// Default maximum associated executables inspected for Authenticode signatures.
pub const DEFAULT_PROFILE_MAX_EXECUTABLES_TO_PROBE: usize = 3;
/// Default search depth inside the profiled directory when locating associated PE executables.
pub const DEFAULT_PROFILE_MAX_EXE_SEARCH_DEPTH: usize = 2;

const MS_PER_DAY: i64 = 86_400_000;

/// Single extension share entry inside a Layer 2 [`DirectoryProfile`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExtensionShare {
    /// Canonical lowercase extension with leading dot (e.g. `".tar.zst"`, `".log"`) or `"(no ext)"`.
    pub extension: String,
    /// Effective bytes contributed by files carrying this extension in the profiled subtree.
    pub bytes: u64,
    /// Number of unique primary files carrying this extension.
    pub file_count: u64,
    /// Byte share expressed in basis points (`0..=10_000`, e.g. `6200` == `62.00%`).
    pub share_bps: u16,
}

impl ExtensionShare {
    /// Rounded integer percentage (`0..=100`).
    #[inline]
    pub const fn share_pct_rounded(&self) -> u8 {
        let pct = (self.share_bps as u32 + 50) / 100;
        if pct > 100 {
            100
        } else {
            pct as u8
        }
    }

    /// Formats the share for UI chips and Spec 02 §3.1 payloads (e.g. `".tar.zst (62%)"`).
    pub fn format_label(&self) -> String {
        format!("{} ({}%)", self.extension, self.share_pct_rounded())
    }
}

/// Configuration knobs for Layer 2 local directory structural profiling.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProfileConfig {
    /// Maximum number of top extensions to retain (default `3`).
    pub top_extensions_limit: usize,
    /// Maximum number of depth-2 relative subdirectory names to retain (default `16`).
    pub max_depth2_subdirs: usize,
    /// Whether to inspect associated PE executables for offline Authenticode signatures.
    pub probe_authenticode: bool,
    /// Maximum number of candidate executables to verify per directory profile (default `3`).
    pub max_executables_to_probe: usize,
    /// Maximum directory depth inside the target directory when searching for PE binaries (default `2`).
    pub max_executable_search_depth: usize,
    /// Optional reference wall-clock timestamp (Unix epoch ms) for deterministic `last_modified_days_ago`.
    pub now_unix_ms: Option<i64>,
}

impl Default for ProfileConfig {
    fn default() -> Self {
        Self {
            top_extensions_limit: DEFAULT_PROFILE_TOP_EXTENSIONS,
            max_depth2_subdirs: DEFAULT_PROFILE_MAX_DEPTH2_SUBDIRS,
            probe_authenticode: true,
            max_executables_to_probe: DEFAULT_PROFILE_MAX_EXECUTABLES_TO_PROBE,
            max_executable_search_depth: DEFAULT_PROFILE_MAX_EXE_SEARCH_DEPTH,
            now_unix_ms: None,
        }
    }
}

/// Layer 2 offline local structural profile for an unclassified (or inspected) directory node.
///
/// Computed purely from in-memory [`DirectoryTree`] metadata plus optional offline Authenticode
/// signature inspection on associated PE executables — **never** reads user file contents.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DirectoryProfile {
    pub node_id: NodeId,
    pub path: String,
    pub allocated_bytes: u64,
    pub logical_bytes: u64,
    pub file_count: u64,
    pub dir_count: u64,
    /// Representative subdirectories up to depth 2 (ordered by allocated bytes DESC).
    pub depth2_subdirs: Vec<String>,
    /// Top N extensions by effective byte share (default Top 3).
    pub extensions_top: Vec<ExtensionShare>,
    /// Effective bytes contributed by extensions outside `extensions_top`.
    pub other_extensions_bytes: u64,
    /// Maximum `modified_time_ms` observed across this directory and its entire subtree (`0` if unknown).
    pub latest_modified_ms: i64,
    /// Whole days elapsed since `latest_modified_ms` (`None` if timestamp unavailable).
    pub last_modified_days_ago: Option<u32>,
    /// Full Windows path of the representative associated executable probed (if any).
    pub associated_executable: Option<String>,
    /// Offline Authenticode verification result for `associated_executable` (if probed).
    pub authenticode: Option<AuthenticodeInfo>,
    /// Compact signer summary string (`"Microsoft Corporation"`, `"unsigned"`, `"no_executable"`, etc.).
    pub signer_summary: String,
    /// Structural privacy guarantee: Layer 2 profiling never reads file contents (`always false`).
    pub file_contents_read: bool,
}

impl DirectoryProfile {
    /// Formats `extensions_top` as concise labels matching Spec 02 §3.1
    /// (e.g. `[".tar.zst (62%)", ".log (24%)", ".sqlite (14%)"]`).
    pub fn formatted_extensions_top(&self) -> Vec<String> {
        self.extensions_top
            .iter()
            .map(ExtensionShare::format_label)
            .collect()
    }
}

/// Computes a Layer 2 local structural profile for directory `node_id` using the default offline
/// Windows Authenticode verifier.
pub fn profile_directory(
    tree: &DirectoryTree,
    node_id: NodeId,
    blacklist: Option<&ProtectedBlacklist>,
    config: &ProfileConfig,
) -> Option<DirectoryProfile> {
    let verifier = WinAuthenticodeVerifier;
    profile_directory_with_verifier(tree, node_id, blacklist, config, &verifier)
}

/// Computes a Layer 2 local structural profile for directory `node_id` using an explicit
/// [`SignatureVerifier`] (ideal for deterministic unit tests and offline pipelines).
pub fn profile_directory_with_verifier(
    tree: &DirectoryTree,
    node_id: NodeId,
    blacklist: Option<&ProtectedBlacklist>,
    config: &ProfileConfig,
    verifier: &dyn SignatureVerifier,
) -> Option<DirectoryProfile> {
    let root_node = tree.get(node_id)?;
    if !root_node.is_dir {
        return None;
    }

    let full_path = tree.full_path(node_id);
    let now_ms = config.now_unix_ms.unwrap_or_else(current_unix_ms);

    // 1. Iterative subtree walk: accumulate extension byte/count stats and latest modified timestamp.
    let mut ext_stats: HashMap<String, (u64, u64)> = HashMap::new();
    let mut total_effective_bytes: u64 = 0;
    let mut latest_modified_ms: i64 = root_node.modified_time_ms;

    // Collect depth-1 and depth-2 subdirectories with their allocated bytes.
    let mut depth_subdirs: Vec<(String, u64)> = Vec::new();

    // Stack items: `(id, depth, rel_path_prefix_for_depth2)`
    let mut stack: Vec<(NodeId, usize, Option<String>)> = vec![(node_id, 0, None)];
    while let Some((cur_id, depth, rel_prefix)) = stack.pop() {
        let Some(node) = tree.get(cur_id) else {
            continue;
        };
        if node.modified_time_ms > latest_modified_ms {
            latest_modified_ms = node.modified_time_ms;
        }

        if node.is_dir {
            if depth == 1 {
                depth_subdirs.push((node.name.clone(), node.allocated_bytes));
            } else if depth == 2 {
                if let Some(prefix) = &rel_prefix {
                    depth_subdirs.push((format!(r"{prefix}\{}", node.name), node.allocated_bytes));
                }
            }

            if cur_id == node_id || !node.is_name_surrogate_reparse() {
                let next_prefix = if depth == 1 {
                    Some(node.name.clone())
                } else {
                    None
                };
                for child_id in tree.children(cur_id) {
                    stack.push((child_id, depth + 1, next_prefix.clone()));
                }
            }
        } else if !node.is_hardlink_duplicate && !node.is_cloud_placeholder {
            let bytes = effective_file_bytes(node);
            let ext = extract_canonical_extension(&node.name);
            let entry = ext_stats.entry(ext).or_insert((0, 0));
            entry.0 = entry.0.saturating_add(bytes);
            entry.1 = entry.1.saturating_add(1);
            total_effective_bytes = total_effective_bytes.saturating_add(bytes);
        }
    }

    // 2. Sort and truncate depth-2 subdirectories deterministically.
    depth_subdirs.sort_by(|a, b| {
        b.1.cmp(&a.1)
            .then_with(|| a.0.to_lowercase().cmp(&b.0.to_lowercase()))
    });
    depth_subdirs.truncate(config.max_depth2_subdirs);
    let depth2_subdirs: Vec<String> = depth_subdirs.into_iter().map(|(name, _)| name).collect();

    // 3. Rank extensions by bytes DESC, file_count DESC, extension ASC and take Top N.
    let mut ranked_exts: Vec<(String, u64, u64)> = ext_stats
        .into_iter()
        .map(|(ext, (bytes, count))| (ext, bytes, count))
        .collect();
    ranked_exts.sort_by(|a, b| {
        b.1.cmp(&a.1)
            .then_with(|| b.2.cmp(&a.2))
            .then_with(|| a.0.cmp(&b.0))
    });

    let limit = config.top_extensions_limit;
    let mut extensions_top = Vec::with_capacity(limit.min(ranked_exts.len()));
    let mut top_bytes_sum: u64 = 0;

    for (ext, bytes, file_count) in ranked_exts.into_iter().take(limit) {
        top_bytes_sum = top_bytes_sum.saturating_add(bytes);
        let share_bps = compute_ratio_bps(bytes, total_effective_bytes);
        extensions_top.push(ExtensionShare {
            extension: ext,
            bytes,
            file_count,
            share_bps,
        });
    }
    let other_extensions_bytes = total_effective_bytes.saturating_sub(top_bytes_sum);

    // 4. Compute last_modified_days_ago.
    let last_modified_days_ago = compute_days_since(latest_modified_ms, now_ms);

    // 5. Locate associated PE executable(s) and optionally verify Authenticode signature offline.
    let candidates = find_associated_executables(
        tree,
        node_id,
        blacklist,
        config.max_executable_search_depth,
        config.max_executables_to_probe,
    );

    let (associated_executable, authenticode, signer_summary) = if !config.probe_authenticode {
        (
            candidates.first().cloned(),
            None,
            if candidates.is_empty() {
                "no_executable".to_string()
            } else {
                "not_probed".to_string()
            },
        )
    } else if candidates.is_empty() {
        (None, None, "no_executable".to_string())
    } else {
        let mut best: Option<AuthenticodeInfo> = None;
        for exe_path in &candidates {
            let info = verifier.verify_file(Path::new(exe_path));
            let is_verified = info.status == SignatureStatus::Verified;
            let should_replace = match &best {
                None => true,
                Some(prev) => signature_rank(info.status) > signature_rank(prev.status),
            };
            if should_replace {
                best = Some(info);
            }
            if is_verified {
                break;
            }
        }
        match best {
            Some(info) => {
                let summary = info.signer_label();
                let exe = info.target_path.clone();
                (Some(exe), Some(info), summary)
            }
            None => (None, None, "no_executable".to_string()),
        }
    };

    Some(DirectoryProfile {
        node_id,
        path: full_path,
        allocated_bytes: root_node.allocated_bytes,
        logical_bytes: root_node.logical_bytes,
        file_count: root_node.file_count,
        dir_count: root_node.dir_count,
        depth2_subdirs,
        extensions_top,
        other_extensions_bytes,
        latest_modified_ms,
        last_modified_days_ago,
        associated_executable,
        authenticode,
        signer_summary,
        file_contents_read: false,
    })
}

/// Extracts a canonical lowercase extension with leading `.` (preserving well-known compound
/// archive extensions such as `.tar.zst`, `.tar.gz`, `.tar.xz`, `.tar.bz2`, `.tar.lz4`),
/// or `"(no ext)"` when no meaningful extension is present.
pub fn extract_canonical_extension(filename: &str) -> String {
    let trimmed = filename.trim();
    if trimmed.is_empty() {
        return "(no ext)".to_string();
    }

    let Some((stem, ext)) = trimmed.rsplit_once('.') else {
        return "(no ext)".to_string();
    };
    // Hidden dotfiles like `.gitignore` or `.env` have empty stem before the only dot.
    if stem.is_empty() || ext.is_empty() {
        return "(no ext)".to_string();
    }

    let ext_lower = ext.to_lowercase();
    // Guard against absurdly long non-extension fragments after a dot (e.g. GUIDs or sentences).
    if ext_lower.chars().count() > 16 || ext_lower.contains(' ') {
        return "(no ext)".to_string();
    }

    // Recognize common compound `.tar.<compression>` extensions (matches Spec 02 §3.1 `.tar.zst`).
    if matches!(
        ext_lower.as_str(),
        "gz" | "zst" | "xz" | "bz2" | "lz4" | "br" | "lz"
    ) {
        if let Some((inner_stem, inner_ext)) = stem.rsplit_once('.') {
            if !inner_stem.is_empty() && inner_ext.eq_ignore_ascii_case("tar") {
                return format!(".tar.{ext_lower}");
            }
        }
    }

    format!(".{ext_lower}")
}

#[derive(Debug, Clone)]
struct ExeCandidate {
    path: String,
    priority_tier: u8, // 3 = primary .exe, 2 = uninstaller .exe, 1 = .dll / .msi
    depth: usize,
    is_from_parent: bool,
    size_bytes: u64,
}

fn find_associated_executables(
    tree: &DirectoryTree,
    node_id: NodeId,
    blacklist: Option<&ProtectedBlacklist>,
    max_depth: usize,
    max_candidates: usize,
) -> Vec<String> {
    if max_candidates == 0 {
        return Vec::new();
    }

    let mut candidates: Vec<ExeCandidate> = Vec::new();
    let mut stack: Vec<(NodeId, usize)> = vec![(node_id, 0)];

    while let Some((cur_id, depth)) = stack.pop() {
        let Some(node) = tree.get(cur_id) else {
            continue;
        };
        if node.is_dir {
            if depth < max_depth && (cur_id == node_id || !node.is_name_surrogate_reparse()) {
                for child_id in tree.children(cur_id) {
                    stack.push((child_id, depth + 1));
                }
            }
        } else if let Some(tier) = classify_pe_candidate_tier(&node.name) {
            candidates.push(ExeCandidate {
                path: tree.full_path(cur_id),
                priority_tier: tier,
                depth,
                is_from_parent: false,
                size_bytes: effective_file_bytes(node),
            });
        }
    }

    // If no executable was found inside `node_id` (common for `App\Cache` or `App\blobs`), check
    // direct sibling executables in the parent app folder — ONLY if parent is NOT a structural
    // container root (e.g. never scan `%LOCALAPPDATA%` or `C:\Program Files` directly).
    if candidates.is_empty() {
        if let Some(parent_id) = tree.get(node_id).and_then(|n| n.parent) {
            let parent_is_root = tree.get(parent_id).is_none_or(|p| p.parent.is_none());
            if !parent_is_root {
                let parent_path = tree.full_path(parent_id);
                let parent_is_excluded =
                    blacklist.is_some_and(|bl| bl.is_fingerprint_excluded(&parent_path));
                if !parent_is_excluded {
                    for sibling_id in tree.children(parent_id) {
                        let Some(sib) = tree.get(sibling_id) else {
                            continue;
                        };
                        if !sib.is_dir {
                            if let Some(tier) = classify_pe_candidate_tier(&sib.name) {
                                // Only inherit `.exe` from parent (avoid random shared DLLs).
                                if tier >= 2 {
                                    candidates.push(ExeCandidate {
                                        path: tree.full_path(sibling_id),
                                        priority_tier: tier,
                                        depth: 1,
                                        is_from_parent: true,
                                        size_bytes: effective_file_bytes(sib),
                                    });
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    candidates.sort_by(|a, b| {
        a.is_from_parent
            .cmp(&b.is_from_parent)
            .then_with(|| b.priority_tier.cmp(&a.priority_tier))
            .then_with(|| a.depth.cmp(&b.depth))
            .then_with(|| b.size_bytes.cmp(&a.size_bytes))
            .then_with(|| a.path.to_lowercase().cmp(&b.path.to_lowercase()))
    });

    candidates
        .into_iter()
        .take(max_candidates)
        .map(|c| c.path)
        .collect()
}

fn classify_pe_candidate_tier(filename: &str) -> Option<u8> {
    let (_, ext) = filename.rsplit_once('.')?;
    if ext.eq_ignore_ascii_case("exe") {
        let lower = filename.to_ascii_lowercase();
        if lower.contains("unins") || lower.contains("crashpad") || lower.contains("helper") {
            Some(2)
        } else {
            Some(3)
        }
    } else if ext.eq_ignore_ascii_case("dll") || ext.eq_ignore_ascii_case("msi") {
        Some(1)
    } else {
        None
    }
}

#[inline]
fn signature_rank(status: SignatureStatus) -> u8 {
    match status {
        SignatureStatus::Verified => 3,
        SignatureStatus::SignedUntrusted => 2,
        SignatureStatus::Unsigned => 1,
        SignatureStatus::Error => 0,
    }
}

#[inline]
fn effective_file_bytes(node: &TreeNode) -> u64 {
    if node.is_hardlink_duplicate || node.is_cloud_placeholder {
        return 0;
    }
    if node.allocated_bytes > 0 {
        node.allocated_bytes
    } else {
        node.logical_bytes
    }
}

#[inline]
fn compute_ratio_bps(part: u64, total: u64) -> u16 {
    if total == 0 {
        return 0;
    }
    let bps = (u128::from(part) * 10_000) / u128::from(total);
    u16::try_from(bps.min(10_000)).unwrap_or(10_000)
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extracts_canonical_and_compound_extensions() {
        assert_eq!(extract_canonical_extension("archive.TAR.ZST"), ".tar.zst");
        assert_eq!(extract_canonical_extension("backup.tar.gz"), ".tar.gz");
        assert_eq!(extract_canonical_extension("model.GGUF"), ".gguf");
        assert_eq!(extract_canonical_extension("笔记.log"), ".log");
        assert_eq!(extract_canonical_extension(".gitignore"), "(no ext)");
        assert_eq!(extract_canonical_extension("README"), "(no ext)");
    }

    #[test]
    fn extension_share_formats_spec02_style_labels() {
        let share = ExtensionShare {
            extension: ".tar.zst".to_string(),
            bytes: 620,
            file_count: 3,
            share_bps: 6200,
        };
        assert_eq!(share.share_pct_rounded(), 62);
        assert_eq!(share.format_label(), ".tar.zst (62%)");
    }
}
