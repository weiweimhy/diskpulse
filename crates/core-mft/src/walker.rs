use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};

use core_protocol::{CancelToken, ScanMode};
use jwalk::{Parallelism, WalkDirGeneric};
use serde::{Deserialize, Serialize};

use crate::attributes::{
    is_cloud_placeholder_attributes, is_name_surrogate_reparse_tag, FILE_ATTR_COMPRESSED,
    FILE_ATTR_DIRECTORY, FILE_ATTR_REPARSE_POINT, FILE_ATTR_SPARSE_FILE,
};
use crate::error::MftError;
use crate::tree::{
    normalize_root_label, system_time_to_unix_ms, ArenaBuilder, DirectoryTree, NodeId, TreeNode,
};
use crate::win32::{self, FileIdentity};

/// Configuration for the parallel non-NTFS / restricted-handle fallback directory walker.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WalkOptions {
    /// Optional worker thread count for `jwalk`. `None` uses `jwalk`'s default Rayon pool.
    pub parallelism: Option<usize>,
    /// Deduplicate hard-linked files via Windows `(volume_serial, file_index)` when `link_count > 1`.
    pub dedup_hardlinks: bool,
    /// Sort each directory's children descending by `allocated_bytes` after aggregation.
    pub sort_by_allocated_desc: bool,
}

impl Default for WalkOptions {
    fn default() -> Self {
        Self {
            parallelism: None,
            dedup_hardlinks: true,
            sort_by_allocated_desc: false,
        }
    }
}

/// Per-entry metadata computed in parallel inside `jwalk` worker threads.
#[derive(Debug, Clone)]
struct WalkEntryMeta {
    is_dir: bool,
    is_reparse_point: bool,
    reparse_tag: Option<u32>,
    skipped_reparse_dir: bool,
    is_cloud_placeholder: bool,
    is_compressed_or_sparse: bool,
    file_attributes: u32,
    modified_time_ms: i64,
    allocated_bytes: u64,
    logical_bytes: u64,
    identity: Option<FileIdentity>,
}

/// Progress snapshot emitted while walking directories in [`walk_directory_tree_with_progress_and_cancel`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WalkProgress {
    pub entries_done: u64,
    pub files_done: u64,
    pub bytes_done: u64,
    pub current_item: Option<String>,
}

/// Number of entries between cooperative cancel checks and progress updates during filesystem walk.
const WALK_CANCEL_CHECK_INTERVAL: u64 = 500;

/// Walks `root_path` in parallel using `jwalk` + Win32 `GetCompressedFileSizeW` and builds a
/// flat Arena [`DirectoryTree`] with identical accounting invariants to `$MFT` parsing:
///
/// - Never descends into NTFS Junctions, Volume Mount Points, or Symlinks (`IsReparseTagNameSurrogate`).
/// - Still traverses non-surrogate Cloud Filter folders (e.g. OneDrive) while zeroing cloud-only
///   placeholders (`FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS` / `FILE_ATTRIBUTE_OFFLINE`) without
///   triggering hydration.
/// - Queries actual compressed/sparse physical bytes via `GetCompressedFileSizeW` (with graceful
///   fallback to logical size on restricted entries).
/// - Deduplicates hard-linked files by `(volume_serial, file_index)` when `options.dedup_hardlinks`
///   is enabled.
pub fn walk_directory_tree(
    root_path: &Path,
    root_label: &str,
    options: &WalkOptions,
) -> Result<DirectoryTree, MftError> {
    walk_directory_tree_with_progress_and_cancel(root_path, root_label, options, None, &mut |_| {})
}

/// Variant of [`walk_directory_tree`] supporting cooperative [`CancelToken`] (checked every 500
/// entries and inside `jwalk` directory readers) and streaming progress callbacks.
pub fn walk_directory_tree_with_progress_and_cancel<F>(
    root_path: &Path,
    root_label: &str,
    options: &WalkOptions,
    cancel: Option<&CancelToken>,
    on_progress: &mut F,
) -> Result<DirectoryTree, MftError>
where
    F: FnMut(WalkProgress),
{
    if cancel.is_some_and(CancelToken::is_cancelled) {
        return Err(MftError::Cancelled);
    }
    // Verify the root path exists and is accessible before launching parallel workers.
    let root_fs_meta = std::fs::metadata(root_path)?;
    let root_display = normalize_root_label(root_label);

    let mut builder = ArenaBuilder::new(root_display, ScanMode::WalkFallback, None, 1024);
    builder.root_mut().file_attributes = extract_file_attributes(&root_fs_meta);
    builder.root_mut().modified_time_ms = root_fs_meta
        .modified()
        .map(system_time_to_unix_ms)
        .unwrap_or(0);

    let dedup_hardlinks = options.dedup_hardlinks;
    let worker_cancel = cancel.cloned();
    let mut walk = WalkDirGeneric::<((), Option<WalkEntryMeta>)>::new(root_path)
        .follow_links(false)
        .skip_hidden(false)
        .sort(false);

    if let Some(threads) = options.parallelism {
        walk = walk.parallelism(Parallelism::RayonNewPool(threads.max(1)));
    }

    walk = walk.process_read_dir(move |_depth, _parent_path, _state, children| {
        if worker_cancel
            .as_ref()
            .is_some_and(CancelToken::is_cancelled)
        {
            for entry in children.iter_mut().flatten() {
                entry.read_children_path = None;
            }
            return;
        }
        for child_res in children.iter_mut() {
            if worker_cancel
                .as_ref()
                .is_some_and(CancelToken::is_cancelled)
            {
                if let Ok(entry) = child_res {
                    entry.read_children_path = None;
                }
                continue;
            }
            let Ok(entry) = child_res else {
                continue;
            };

            let path = entry.path();
            let file_type = entry.file_type();
            let is_symlink = file_type.is_symlink();

            let Ok(meta) = entry.metadata() else {
                // Fail-closed: if metadata cannot be read, never descend into an unknown directory
                // (it could be an inaccessible Junction / mount point).
                entry.read_children_path = None;
                continue;
            };

            let file_attributes = extract_file_attributes(&meta);
            let is_dir = file_type.is_dir() || (file_attributes & FILE_ATTR_DIRECTORY) != 0;
            let has_reparse_attr = (file_attributes & FILE_ATTR_REPARSE_POINT) != 0 || is_symlink;

            let reparse_tag = if has_reparse_attr {
                win32::query_reparse_tag(&path).ok().flatten()
            } else {
                None
            };

            let is_surrogate = is_symlink || reparse_tag.is_some_and(is_name_surrogate_reparse_tag);

            let mut skipped_reparse_dir = false;
            if should_skip_reparse_dir(is_dir, is_symlink, has_reparse_attr, reparse_tag) {
                // Hard anti-cycle / anti-cross-volume guard (fail-closed): never traverse
                // Junctions, Symlinks, or reparse directories whose tag could not be queried.
                entry.read_children_path = None;
                skipped_reparse_dir = true;
            }

            let modified_time_ms = meta.modified().map(system_time_to_unix_ms).unwrap_or(0);

            if is_dir {
                entry.client_state = Some(WalkEntryMeta {
                    is_dir: true,
                    is_reparse_point: has_reparse_attr,
                    reparse_tag,
                    skipped_reparse_dir,
                    is_cloud_placeholder: false,
                    is_compressed_or_sparse: false,
                    file_attributes,
                    modified_time_ms,
                    allocated_bytes: 0,
                    logical_bytes: 0,
                    identity: None,
                });
                continue;
            }

            let logical_bytes = meta.len();
            let is_cloud_placeholder = is_cloud_placeholder_attributes(file_attributes);

            let (allocated_bytes, identity) = if is_cloud_placeholder || is_surrogate {
                // Cloud placeholders occupy 0 physical bytes (never touch/hydrate!);
                // file symlinks themselves carry 0 data bytes (do not count target twice).
                (0u64, None)
            } else {
                let phys = win32::physical_size_or_fallback(&path, logical_bytes);
                let ident = if dedup_hardlinks {
                    win32::query_file_identity(&path).ok()
                } else {
                    None
                };
                (phys, ident)
            };

            let is_compressed_or_sparse =
                (file_attributes & (FILE_ATTR_COMPRESSED | FILE_ATTR_SPARSE_FILE)) != 0
                    || (!is_cloud_placeholder && !is_surrogate && allocated_bytes < logical_bytes);

            entry.client_state = Some(WalkEntryMeta {
                is_dir: false,
                is_reparse_point: has_reparse_attr,
                reparse_tag,
                skipped_reparse_dir: false,
                is_cloud_placeholder,
                is_compressed_or_sparse,
                file_attributes,
                modified_time_ms,
                allocated_bytes,
                logical_bytes,
                identity,
            });
        }
    });

    let mut dir_path_to_node: HashMap<PathBuf, NodeId> = HashMap::with_capacity(256);
    dir_path_to_node.insert(root_path.to_path_buf(), NodeId::ROOT);

    // Tracks `(volume_serial, file_index)` for multi-link files to deduplicate hard links.
    let mut seen_hardlinks: HashSet<(u32, u64)> = HashSet::new();
    let mut entries_seen = 0u64;
    let mut files_seen = 0u64;
    let mut bytes_seen = 0u64;

    for entry_res in walk {
        entries_seen = entries_seen.saturating_add(1);
        if entries_seen == 1 || entries_seen.is_multiple_of(WALK_CANCEL_CHECK_INTERVAL) {
            if cancel.is_some_and(CancelToken::is_cancelled) {
                return Err(MftError::Cancelled);
            }
            if entries_seen > 1 {
                on_progress(WalkProgress {
                    entries_done: entries_seen,
                    files_done: files_seen,
                    bytes_done: bytes_seen,
                    current_item: entry_res
                        .as_ref()
                        .ok()
                        .map(|e| e.path().to_string_lossy().into_owned()),
                });
            }
        }
        let entry = match entry_res {
            Ok(e) => e,
            Err(_) => {
                builder.stats.walk_errors += 1;
                continue;
            }
        };

        if entry.depth == 0 {
            dir_path_to_node.insert(entry.path(), NodeId::ROOT);
            continue;
        }

        let path = entry.path();
        let name = entry.file_name.to_string_lossy().into_owned();
        let Some(meta) = entry.client_state else {
            builder.stats.walk_errors += 1;
            continue;
        };

        let parent_id = path
            .parent()
            .and_then(|p| dir_path_to_node.get(p).copied())
            .unwrap_or_else(|| {
                builder.stats.orphan_nodes += 1;
                NodeId::ROOT
            });

        if meta.is_reparse_point {
            builder.stats.reparse_point_nodes += 1;
            if meta.skipped_reparse_dir {
                builder.stats.skipped_reparse_dirs += 1;
            }
        }

        if meta.is_dir {
            let dir_id = builder.push_child(
                parent_id,
                TreeNode {
                    parent: Some(parent_id),
                    first_child: None,
                    next_sibling: None,
                    frn: None,
                    name,
                    is_dir: true,
                    is_meta: false,
                    is_reparse_point: meta.is_reparse_point,
                    reparse_tag: meta.reparse_tag,
                    is_cloud_placeholder: false,
                    is_compressed_or_sparse: false,
                    is_hardlink_duplicate: false,
                    hard_link_count: 1,
                    file_attributes: meta.file_attributes,
                    modified_time_ms: meta.modified_time_ms,
                    own_allocated_bytes: 0,
                    allocated_bytes: 0,
                    logical_bytes: 0,
                    file_count: 0,
                    dir_count: 0,
                },
            )?;
            if !meta.skipped_reparse_dir {
                dir_path_to_node.insert(path, dir_id);
            }
            continue;
        }

        let (frn, hard_link_count, is_duplicate) = match meta.identity {
            Some(ident) => {
                let links = u16::try_from(ident.link_count).unwrap_or(u16::MAX).max(1);
                let dup = if ident.link_count > 1 {
                    !seen_hardlinks.insert((ident.volume_serial, ident.file_index))
                } else {
                    false
                };
                (Some(ident.file_index), links, dup)
            }
            None => (None, 1, false),
        };

        let (own_alloc, alloc, logical, files) = if is_duplicate {
            builder.stats.hardlink_duplicate_entries += 1;
            builder.stats.hardlink_deduped_bytes = builder
                .stats
                .hardlink_deduped_bytes
                .saturating_add(meta.allocated_bytes);
            (0, 0, 0, 0)
        } else {
            if meta.is_cloud_placeholder {
                builder.stats.cloud_placeholder_files += 1;
                builder.stats.cloud_placeholder_logical_bytes = builder
                    .stats
                    .cloud_placeholder_logical_bytes
                    .saturating_add(meta.logical_bytes);
            }
            (
                meta.allocated_bytes,
                meta.allocated_bytes,
                meta.logical_bytes,
                1,
            )
        };

        builder.push_child(
            parent_id,
            TreeNode {
                parent: Some(parent_id),
                first_child: None,
                next_sibling: None,
                frn,
                name,
                is_dir: false,
                is_meta: false,
                is_reparse_point: meta.is_reparse_point,
                reparse_tag: meta.reparse_tag,
                is_cloud_placeholder: meta.is_cloud_placeholder,
                is_compressed_or_sparse: meta.is_compressed_or_sparse,
                is_hardlink_duplicate: is_duplicate,
                hard_link_count,
                file_attributes: meta.file_attributes,
                modified_time_ms: meta.modified_time_ms,
                own_allocated_bytes: own_alloc,
                allocated_bytes: alloc,
                logical_bytes: logical,
                file_count: files,
                dir_count: 0,
            },
        )?;
        files_seen = files_seen.saturating_add(files);
        bytes_seen = bytes_seen.saturating_add(alloc);
    }

    if cancel.is_some_and(CancelToken::is_cancelled) {
        return Err(MftError::Cancelled);
    }
    on_progress(WalkProgress {
        entries_done: entries_seen,
        files_done: files_seen,
        bytes_done: bytes_seen,
        current_item: None,
    });

    let mut tree = builder.finalize();
    if options.sort_by_allocated_desc {
        tree.sort_children_by_allocated_desc();
    }
    Ok(tree)
}

#[inline]
pub(crate) fn should_skip_reparse_dir(
    is_dir: bool,
    is_symlink: bool,
    has_reparse_attr: bool,
    reparse_tag: Option<u32>,
) -> bool {
    if !is_dir {
        return false;
    }
    if is_symlink {
        return true;
    }
    if !has_reparse_attr {
        return false;
    }
    match reparse_tag {
        Some(tag) => is_name_surrogate_reparse_tag(tag),
        // Fail-closed: when a directory has FILE_ATTRIBUTE_REPARSE_POINT but its tag cannot be
        // queried (e.g. ACCESS_DENIED / transient error), refuse to descend.
        None => true,
    }
}

#[cfg(windows)]
#[inline]
fn extract_file_attributes(meta: &std::fs::Metadata) -> u32 {
    use std::os::windows::fs::MetadataExt;
    meta.file_attributes()
}

#[cfg(not(windows))]
#[inline]
fn extract_file_attributes(meta: &std::fs::Metadata) -> u32 {
    if meta.is_dir() {
        FILE_ATTR_DIRECTORY
    } else {
        0
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::attributes::{IO_REPARSE_TAG_MOUNT_POINT, IO_REPARSE_TAG_SYMLINK};

    #[test]
    fn fail_closed_skips_reparse_dir_when_tag_query_fails() {
        // REV-R1-001: reparse directory with unqueryable tag (`None`) must be skipped (fail-closed).
        assert!(should_skip_reparse_dir(true, false, true, None));
        assert!(should_skip_reparse_dir(
            true,
            false,
            true,
            Some(IO_REPARSE_TAG_MOUNT_POINT)
        ));
        assert!(should_skip_reparse_dir(
            true,
            false,
            true,
            Some(IO_REPARSE_TAG_SYMLINK)
        ));
        assert!(should_skip_reparse_dir(true, true, false, None));

        // Non-surrogate reparse tag (e.g. OneDrive cloud placeholder dir 0x9000_001A, bit 29 = 0)
        // is allowed to descend so normal subdirectories remain visible.
        assert!(!should_skip_reparse_dir(
            true,
            false,
            true,
            Some(0x9000_001A)
        ));
        // Ordinary directory or non-directory must not be skipped as a reparse dir.
        assert!(!should_skip_reparse_dir(true, false, false, None));
        assert!(!should_skip_reparse_dir(false, true, true, None));
    }

    #[test]
    fn walk_directory_tree_honors_cancel_token_and_emits_progress() {
        let base = std::env::temp_dir().join(format!(
            "diskpulse_mft_walk_cancel_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&base).unwrap();
        for i in 0..520 {
            let f = base.join(format!("file_{i:04}.txt"));
            std::fs::write(&f, b"hello").unwrap();
        }

        // 1. Pre-cancelled token returns MftError::Cancelled immediately.
        let pre_cancel = CancelToken::new();
        pre_cancel.cancel();
        let err = walk_directory_tree_with_progress_and_cancel(
            &base,
            "C:",
            &WalkOptions::default(),
            Some(&pre_cancel),
            &mut |_| {},
        )
        .unwrap_err();
        assert!(matches!(err, MftError::Cancelled));

        // 2. Normal walk emits progress and cancelling inside callback aborts cleanly.
        let mid_cancel = CancelToken::new();
        let mid_cancel_clone = mid_cancel.clone();
        let mut seen_events = 0usize;
        let res = walk_directory_tree_with_progress_and_cancel(
            &base,
            "C:",
            &WalkOptions {
                parallelism: Some(1),
                ..WalkOptions::default()
            },
            Some(&mid_cancel),
            &mut |p| {
                seen_events += 1;
                if p.entries_done >= 500 {
                    mid_cancel_clone.cancel();
                }
            },
        );
        assert!(seen_events >= 1);
        assert!(matches!(res, Err(MftError::Cancelled)));

        let _ = std::fs::remove_dir_all(&base);
    }
}
