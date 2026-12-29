use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Instant;

use core_mft::{
    reconcile_scan_result_with_space, walk_directory_tree, ReconcileOptions, ReconciledVolumeScan,
    VolumeScanResult, VolumeSpaceInfo, WalkOptions,
};
use core_protocol::{
    compute_path_hash, hash_u64_to_i64, resolve_data_dir_with, DiffKind, ScanMode, SnapshotMeta,
    SnapshotNode, SnapshotTrigger, VolumeSummary, DEFAULT_DIFF_NOISE_THRESHOLD_BYTES,
    ROOT_PARENT_HASH,
};
use core_snapshot::{
    diff_snapshots_data, prune_directory_tree, CollisionResolution, CreateSnapshotOptions,
    DiffOptions, DiffSortMode, HashCollisionKind, PreparedSnapshotNode, PruneOptions,
    SnapshotError, SnapshotListFilter, SnapshotStore,
};

static SANDBOX_COUNTER: AtomicU64 = AtomicU64::new(0);

struct TempSandbox {
    root: PathBuf,
}

impl TempSandbox {
    fn new(name: &str) -> Self {
        let seq = SANDBOX_COUNTER.fetch_add(1, Ordering::Relaxed);
        let root = std::env::temp_dir().join(format!(
            "diskpulse_core_snapshot_{name}_{}_{}",
            std::process::id(),
            seq
        ));
        fs::create_dir_all(&root).expect("failed to create temp sandbox");
        Self { root }
    }

    fn path(&self) -> &Path {
        &self.root
    }
}

impl Drop for TempSandbox {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

fn write_sized_file(path: &Path, size: usize) {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).expect("create parent dirs");
    }
    let data = vec![0x5A_u8; size];
    fs::write(path, data).expect("write test file");
}

fn scan_sandbox_as_volume(
    sandbox_dir: &Path,
    volume: &str,
    total_capacity: u64,
    extra_ghost_bytes: u64,
    scanned_at: i64,
) -> ReconciledVolumeScan {
    let tree = walk_directory_tree(sandbox_dir, volume, &WalkOptions::default())
        .expect("walk sandbox tree");
    let file_allocated = tree.stats().file_allocated;
    let total_used = file_allocated + extra_ghost_bytes;
    let free_bytes = total_capacity.saturating_sub(total_used);

    let scan = VolumeScanResult {
        volume: volume.to_string(),
        volume_label: Some("Sandbox".to_string()),
        filesystem: Some("NTFS".to_string()),
        scan_mode: ScanMode::WalkFallback,
        tree,
        mft_stats: None,
        fallback_reason: Some("test sandbox".to_string()),
        scan_duration_ms: 5,
    };

    let space = VolumeSpaceInfo {
        total_capacity,
        free_bytes,
        available_to_caller: free_bytes,
    };
    let summary = reconcile_scan_result_with_space(
        &scan,
        space,
        None,
        scanned_at,
        &ReconcileOptions {
            query_vss: false,
            ..ReconcileOptions::default()
        },
    );

    ReconciledVolumeScan { scan, summary }
}

#[test]
fn sqlite_schema_matches_v1_spec_exactly() {
    let store = SnapshotStore::open_in_memory().unwrap();
    let conn = store.connection();

    let snapshot_cols: Vec<String> = conn
        .prepare("PRAGMA table_info(snapshots)")
        .unwrap()
        .query_map([], |row| row.get::<_, String>(1))
        .unwrap()
        .map(Result::unwrap)
        .collect();
    assert_eq!(
        snapshot_cols,
        vec![
            "id",
            "volume",
            "created_at",
            "trigger_type",
            "label",
            "total_used",
            "file_allocated",
            "ghost_bytes",
            "is_pinned",
        ]
    );

    let node_cols: Vec<String> = conn
        .prepare("PRAGMA table_info(snapshot_nodes)")
        .unwrap()
        .query_map([], |row| row.get::<_, String>(1))
        .unwrap()
        .map(Result::unwrap)
        .collect();
    assert_eq!(
        node_cols,
        vec![
            "snapshot_id",
            "path_hash",
            "parent_hash",
            "name",
            "is_dir",
            "allocated_bytes",
            "logical_bytes",
            "file_count",
        ]
    );

    let index_names: Vec<String> = conn
        .prepare(
            "SELECT name FROM sqlite_master WHERE type = 'index' AND tbl_name = 'snapshot_nodes'",
        )
        .unwrap()
        .query_map([], |row| row.get::<_, String>(0))
        .unwrap()
        .map(Result::unwrap)
        .collect();
    assert!(
        index_names.iter().any(|name| name == "idx_snap_parent"),
        "expected idx_snap_parent index, got {index_names:?}"
    );
}

#[test]
fn end_to_end_core_mft_pruning_persistence_and_live_vs_stored_diff() {
    let sandbox = TempSandbox::new("e2e");
    let exe_dir = sandbox.path().join("bin");
    let local_app_data = sandbox.path().join("localappdata");
    let vol_dir = sandbox.path().join("volume_c");
    fs::create_dir_all(&exe_dir).unwrap();
    fs::create_dir_all(&local_app_data).unwrap();
    fs::create_dir_all(vol_dir.join("EmptyDir")).unwrap();

    // Baseline layout:
    // - Small file (64 KiB) -> pruned under 2 MiB threshold, but its parent dir is kept
    // - Large file (3 MiB)  -> persisted
    // - Removed dir (2 MiB) -> will be deleted before T2
    let mib = 1024 * 1024;
    let prune_threshold = 2 * mib as u64;
    write_sized_file(&vol_dir.join("Users/Dev/small.txt"), 64 * 1024);
    write_sized_file(&vol_dir.join("Users/Dev/model.bin"), 3 * mib);
    write_sized_file(&vol_dir.join("OldCache/chunk.dat"), 2 * mib);

    let data_dir = resolve_data_dir_with(&exe_dir, Some(&local_app_data)).unwrap();
    let mut store = SnapshotStore::open_in_data_dir(&data_dir).unwrap();

    let scan1 = scan_sandbox_as_volume(
        &vol_dir,
        "C:",
        100 * mib as u64,
        4 * mib as u64,
        1_700_000_000_000,
    );

    // Verify every pruned node's path_hash agrees 100% with DirectoryTree::path_hash
    let prune_opts = PruneOptions {
        min_file_bytes: prune_threshold,
    };
    let pruned1 = prune_directory_tree(&scan1.scan.tree, &prune_opts);
    assert!(pruned1.collisions.is_empty());
    assert_eq!(
        pruned1.pruned_file_count, 1,
        "only small.txt should be pruned"
    );

    let mut expected_hashes: HashSet<u64> = HashSet::new();
    for (node_id, node) in scan1.scan.tree.iter_preorder() {
        if node.is_dir || node.allocated_bytes >= prune_threshold {
            expected_hashes.insert(scan1.scan.tree.path_hash(node_id));
        }
    }
    let actual_hashes: HashSet<u64> = pruned1.nodes.iter().map(|n| n.path_hash).collect();
    assert_eq!(actual_hashes, expected_hashes);

    let report1 = store
        .save_reconciled_scan(
            &scan1,
            &CreateSnapshotOptions {
                id: Some("snap-base".to_string()),
                trigger_type: SnapshotTrigger::Manual,
                label: "Baseline before AI install".to_string(),
                is_pinned: true,
                prune: prune_opts,
            },
        )
        .unwrap();
    assert_eq!(report1.meta.id, "snap-base");
    assert_eq!(report1.meta.volume, "C:");
    assert!(report1.meta.is_pinned);
    assert_eq!(report1.pruned_file_count, 1);
    assert!(report1.collisions.is_empty());

    // Verify root sentinel and path reconstruction directly from SQLite
    let root_children = store.load_children("snap-base", ROOT_PARENT_HASH).unwrap();
    assert_eq!(root_children.len(), 1);
    assert_eq!(root_children[0].name, "C:");
    assert_eq!(root_children[0].parent_hash, ROOT_PARENT_HASH);

    let model_hash = compute_path_hash(r"C:\Users\Dev\model.bin");
    let small_hash = compute_path_hash(r"C:\Users\Dev\small.txt");
    assert!(store.get_node("snap-base", model_hash).unwrap().is_some());
    assert!(store.get_node("snap-base", small_hash).unwrap().is_none());
    assert_eq!(
        store
            .reconstruct_node_path("snap-base", model_hash)
            .unwrap()
            .as_deref(),
        Some(r"C:\Users\Dev\model.bin")
    );
    assert_eq!(
        store
            .reconstruct_node_path("snap-base", compute_path_hash(r"C:\EmptyDir"))
            .unwrap()
            .as_deref(),
        Some(r"C:\EmptyDir")
    );

    // Mutate sandbox for T2:
    // - Add 4 MiB file inside Users/Dev/cache/pack.bin (Grown Users/Dev, Added cache + pack.bin)
    // - Add another tiny 128 KiB file inside EmptyDir/note.txt (below 2 MiB prune threshold AND below 1 MiB diff threshold)
    // - Remove OldCache completely (Removed OldCache + chunk.dat)
    write_sized_file(&vol_dir.join("Users/Dev/cache/pack.bin"), 4 * mib);
    write_sized_file(&vol_dir.join("EmptyDir/note.txt"), 128 * 1024);
    fs::remove_dir_all(vol_dir.join("OldCache")).unwrap();

    let scan2 = scan_sandbox_as_volume(
        &vol_dir,
        "C:",
        100 * mib as u64,
        6 * mib as u64,
        1_700_000_060_000,
    );

    // 1) Diff stored baseline against unsaved live scan
    let diff_opts = DiffOptions {
        noise_threshold_bytes: DEFAULT_DIFF_NOISE_THRESHOLD_BYTES,
        ..DiffOptions::default()
    };
    let live_diff = store
        .diff_snapshot_with_live("snap-base", &scan2, &prune_opts, &diff_opts)
        .unwrap();
    assert_eq!(live_diff.base_snapshot_id, "snap-base");
    assert_eq!(live_diff.target_snapshot_id, None);
    assert_eq!(live_diff.delta_ghost_bytes, (2 * mib) as i64);

    let live_paths: HashMap<&str, DiffKind> = live_diff
        .nodes
        .iter()
        .filter_map(|n| n.full_path.as_deref().map(|p| (p, n.kind)))
        .collect();
    assert_eq!(live_paths.get(r"C:\Users\Dev"), Some(&DiffKind::Grown));
    assert_eq!(
        live_paths.get(r"C:\Users\Dev\cache"),
        Some(&DiffKind::Added)
    );
    assert_eq!(
        live_paths.get(r"C:\Users\Dev\cache\pack.bin"),
        Some(&DiffKind::Added)
    );
    assert_eq!(live_paths.get(r"C:\OldCache"), Some(&DiffKind::Removed));
    assert_eq!(
        live_paths.get(r"C:\OldCache\chunk.dat"),
        Some(&DiffKind::Removed)
    );
    // Tiny files below prune threshold and noise threshold must NOT appear as false positives
    assert!(!live_paths.contains_key(r"C:\EmptyDir\note.txt"));
    assert!(!live_paths.contains_key(r"C:\Users\Dev\small.txt"));
    assert!(!live_paths.contains_key(r"C:\EmptyDir"));

    // 2) Persist T2 and confirm stored-to-stored diff matches live diff identically
    let report2 = store
        .save_reconciled_scan(
            &scan2,
            &CreateSnapshotOptions {
                id: Some("snap-after".to_string()),
                trigger_type: SnapshotTrigger::AutoScan,
                label: "After install".to_string(),
                is_pinned: false,
                prune: prune_opts,
            },
        )
        .unwrap();
    assert_eq!(report2.meta.id, "snap-after");

    let stored_diff = store
        .diff_snapshots("snap-base", "snap-after", &diff_opts)
        .unwrap();
    assert_eq!(
        stored_diff.target_snapshot_id.as_deref(),
        Some("snap-after")
    );
    assert_eq!(stored_diff.delta_total_used, live_diff.delta_total_used);
    assert_eq!(
        stored_diff.delta_file_allocated,
        live_diff.delta_file_allocated
    );
    assert_eq!(stored_diff.delta_ghost_bytes, live_diff.delta_ghost_bytes);
    assert_eq!(stored_diff.nodes, live_diff.nodes);

    // Reopen from disk to prove SQLite persistence survives process restart
    drop(store);
    let reopened = SnapshotStore::open(data_dir.db_path()).unwrap();
    let listed = reopened.list_snapshots(Some("c:\\")).unwrap();
    assert_eq!(listed.len(), 2);
    assert_eq!(listed[0].id, "snap-after");
    assert_eq!(listed[1].id, "snap-base");
}

#[test]
fn high_bit_u64_hashes_roundtrip_sqlite_and_sort_linearly() {
    let mut store = SnapshotStore::open_in_memory().unwrap();

    // Force hashes above i64::MAX (stored as negative INTEGER in SQLite) alongside positive hashes
    let root_hash: u64 = 0xFFFF_FFFF_FFFF_FF00;
    let high_child: u64 = 0x8000_0000_0000_0005;
    let low_child: u64 = 0x0000_0000_0000_0042;
    let leaf_high: u64 = 0xFFFF_FFFF_FFFF_FFFE;

    let base_meta = SnapshotMeta {
        id: "high-1".into(),
        volume: "C:".into(),
        created_at: 1000,
        trigger_type: SnapshotTrigger::Manual,
        label: "High bit base".into(),
        total_used: 30_000_000,
        file_allocated: 25_000_000,
        ghost_bytes: 5_000_000,
        is_pinned: false,
    };
    let target_meta = SnapshotMeta {
        id: "high-2".into(),
        volume: "C:".into(),
        created_at: 2000,
        trigger_type: SnapshotTrigger::Scheduled,
        label: "High bit target".into(),
        total_used: 45_000_000,
        file_allocated: 40_000_000,
        ghost_bytes: 5_000_000,
        is_pinned: false,
    };

    let base_nodes = vec![
        SnapshotNode {
            path_hash: root_hash,
            parent_hash: ROOT_PARENT_HASH,
            name: "C:".into(),
            is_dir: true,
            allocated_bytes: 25_000_000,
            logical_bytes: 25_000_000,
            file_count: 2,
        },
        SnapshotNode {
            path_hash: high_child,
            parent_hash: root_hash,
            name: "Models".into(),
            is_dir: true,
            allocated_bytes: 20_000_000,
            logical_bytes: 20_000_000,
            file_count: 1,
        },
        SnapshotNode {
            path_hash: low_child,
            parent_hash: root_hash,
            name: "Logs".into(),
            is_dir: true,
            allocated_bytes: 5_000_000,
            logical_bytes: 5_000_000,
            file_count: 1,
        },
    ];

    let target_nodes = vec![
        SnapshotNode {
            path_hash: root_hash,
            parent_hash: ROOT_PARENT_HASH,
            name: "C:".into(),
            is_dir: true,
            allocated_bytes: 40_000_000,
            logical_bytes: 40_000_000,
            file_count: 3,
        },
        SnapshotNode {
            path_hash: high_child,
            parent_hash: root_hash,
            name: "Models".into(),
            is_dir: true,
            allocated_bytes: 35_000_000,
            logical_bytes: 35_000_000,
            file_count: 2,
        },
        SnapshotNode {
            path_hash: leaf_high,
            parent_hash: high_child,
            name: "qwen.gguf".into(),
            is_dir: false,
            allocated_bytes: 15_000_000,
            logical_bytes: 15_000_000,
            file_count: 1,
        },
        SnapshotNode {
            path_hash: low_child,
            parent_hash: root_hash,
            name: "Logs".into(),
            is_dir: true,
            allocated_bytes: 5_000_000,
            logical_bytes: 5_000_000,
            file_count: 1,
        },
    ];

    store.save_snapshot_nodes(base_meta, &base_nodes).unwrap();
    store
        .save_snapshot_nodes(target_meta, &target_nodes)
        .unwrap();

    // Loaded nodes must preserve exact u64 bit patterns and arrive sorted by SQLite i64 key
    let loaded = store.load_snapshot_nodes("high-2").unwrap();
    assert_eq!(loaded.len(), 4);
    assert!(loaded
        .windows(2)
        .all(|pair| hash_u64_to_i64(pair[0].path_hash) < hash_u64_to_i64(pair[1].path_hash)));
    assert_eq!(
        store
            .reconstruct_node_path("high-2", leaf_high)
            .unwrap()
            .as_deref(),
        Some(r"C:\Models\qwen.gguf")
    );

    let children = store.load_children("high-2", high_child).unwrap();
    assert_eq!(children.len(), 1);
    assert_eq!(children[0].path_hash, leaf_high);

    let diff = store
        .diff_snapshots("high-1", "high-2", &DiffOptions::default())
        .unwrap();
    assert_eq!(diff.delta_file_allocated, 15_000_000);
    assert!(diff.nodes.iter().any(|n| n.path_hash == leaf_high
        && n.full_path.as_deref() == Some(r"C:\Models\qwen.gguf")
        && n.kind == DiffKind::Added));
}

#[test]
fn collision_warnings_are_recorded_and_do_not_crash_sqlite_insert() {
    let mut store = SnapshotStore::open_in_memory().unwrap();
    let root_hash = compute_path_hash("C:");
    let colliding_hash = compute_path_hash(r"C:\Users\CaseDir");

    let meta = SnapshotMeta {
        id: "snap-collide".into(),
        volume: "C:".into(),
        created_at: 5000,
        trigger_type: SnapshotTrigger::Manual,
        label: "Collision test".into(),
        total_used: 100,
        file_allocated: 100,
        ghost_bytes: 0,
        is_pinned: false,
    };

    let prepared = vec![
        PreparedSnapshotNode {
            node: SnapshotNode {
                path_hash: root_hash,
                parent_hash: ROOT_PARENT_HASH,
                name: "C:".into(),
                is_dir: true,
                allocated_bytes: 100,
                logical_bytes: 100,
                file_count: 2,
            },
            full_path: "C:".into(),
        },
        PreparedSnapshotNode {
            node: SnapshotNode {
                path_hash: colliding_hash,
                parent_hash: root_hash,
                name: "CaseDir".into(),
                is_dir: false,
                allocated_bytes: 40,
                logical_bytes: 40,
                file_count: 1,
            },
            full_path: r"C:\Users\CaseDir".into(),
        },
        // Duplicate normalized path where incoming is a dir (replaces file)
        PreparedSnapshotNode {
            node: SnapshotNode {
                path_hash: colliding_hash,
                parent_hash: root_hash,
                name: "casedir".into(),
                is_dir: true,
                allocated_bytes: 60,
                logical_bytes: 60,
                file_count: 1,
            },
            full_path: r"C:\Users\casedir".into(),
        },
        // True hash collision: distinct normalized path, forced identical path_hash
        PreparedSnapshotNode {
            node: SnapshotNode {
                path_hash: colliding_hash,
                parent_hash: root_hash,
                name: "CompletelyDifferent".into(),
                is_dir: true,
                allocated_bytes: 10,
                logical_bytes: 10,
                file_count: 1,
            },
            full_path: r"C:\Users\CompletelyDifferent".into(),
        },
    ];

    let report = store.save_prepared_snapshot(meta, prepared, None).unwrap();
    assert_eq!(report.stored_node_count, 2);
    assert_eq!(report.collisions.len(), 2);
    assert_eq!(
        report.collisions[0].kind,
        HashCollisionKind::DuplicateNormalizedPath
    );
    assert_eq!(
        report.collisions[0].resolution,
        CollisionResolution::ReplacedWithIncoming
    );
    assert_eq!(
        report.collisions[1].kind,
        HashCollisionKind::TrueHashCollision
    );
    assert_eq!(
        report.collisions[1].resolution,
        CollisionResolution::KeptExisting
    );

    let persisted = store
        .get_node("snap-collide", colliding_hash)
        .unwrap()
        .unwrap();
    assert!(persisted.is_dir);
    assert_eq!(persisted.name, "casedir");
}

#[test]
fn custom_label_pinning_delete_guard_and_retention_cleanup() {
    let mut store = SnapshotStore::open_in_memory().unwrap();
    let root = vec![SnapshotNode {
        path_hash: compute_path_hash("C:"),
        parent_hash: ROOT_PARENT_HASH,
        name: "C:".into(),
        is_dir: true,
        allocated_bytes: 1_000,
        logical_bytes: 1_000,
        file_count: 1,
    }];

    for (idx, (id, ts, pinned)) in [
        ("s1", 1000_i64, true),
        ("s2", 2000_i64, false),
        ("s3", 3000_i64, false),
        ("s4", 4000_i64, true),
        ("s5", 5000_i64, false),
    ]
    .into_iter()
    .enumerate()
    {
        let meta = SnapshotMeta {
            id: id.into(),
            volume: "C:".into(),
            created_at: ts,
            trigger_type: SnapshotTrigger::AutoScan,
            label: format!("Auto #{idx}"),
            total_used: 1_500,
            file_allocated: 1_000,
            ghost_bytes: 500,
            is_pinned: pinned,
        };
        store.save_snapshot_nodes(meta, &root).unwrap();
    }

    // Rename custom label & toggle pin
    let renamed = store.rename_label("s2", "Before CUDA Upgrade").unwrap();
    assert_eq!(renamed.label, "Before CUDA Upgrade");

    let pinned_only = store
        .list_snapshots_filtered(&SnapshotListFilter {
            volume: Some("c:".into()),
            pinned_only: true,
            limit: None,
        })
        .unwrap();
    let pinned_ids: Vec<&str> = pinned_only.iter().map(|s| s.id.as_str()).collect();
    assert_eq!(pinned_ids, vec!["s4", "s1"]);

    // Pinned snapshot refuses non-forced deletion
    let err = store.delete_snapshot("s1", false).unwrap_err();
    assert!(matches!(err, SnapshotError::SnapshotPinned { .. }));
    assert!(store.get_snapshot("s1").unwrap().is_some());

    // Retention keeps newest 1 unpinned (s5) and preserves ALL pinned (s1, s4); deletes s2 & s3
    let retention = store.prune_old_snapshots("C:", 1).unwrap();
    assert_eq!(retention.skipped_pinned_count, 2);
    assert_eq!(retention.deleted_snapshot_ids, vec!["s3", "s2"]);

    let remaining: Vec<String> = store
        .list_snapshots(Some("C:"))
        .unwrap()
        .into_iter()
        .map(|s| s.id)
        .collect();
    assert_eq!(remaining, vec!["s5", "s4", "s1"]);
    assert!(store.load_snapshot_nodes("s2").is_err());

    // Unpin s4 and delete cleanly; force-delete s1
    let unpinned = store.set_pinned("s4", false).unwrap();
    assert!(!unpinned.is_pinned);
    assert!(store.delete_snapshot("s4", false).unwrap());
    assert!(store.delete_snapshot("s1", true).unwrap());
    assert_eq!(store.latest_snapshot("C:").unwrap().unwrap().id, "s5");
}

#[test]
fn validation_guards_reject_inconsistent_accounting_and_volume_mismatch() {
    let mut store = SnapshotStore::open_in_memory().unwrap();
    let c_root = SnapshotNode {
        path_hash: compute_path_hash("C:"),
        parent_hash: ROOT_PARENT_HASH,
        name: "C:".into(),
        is_dir: true,
        allocated_bytes: 100,
        logical_bytes: 100,
        file_count: 1,
    };
    let d_root = SnapshotNode {
        path_hash: compute_path_hash("D:"),
        parent_hash: ROOT_PARENT_HASH,
        name: "D:".into(),
        is_dir: true,
        allocated_bytes: 100,
        logical_bytes: 100,
        file_count: 1,
    };

    // Accounting violation: total_used=200, file_allocated=100, ghost_bytes=999
    let bad_meta = SnapshotMeta {
        id: "bad-acct".into(),
        volume: "C:".into(),
        created_at: 100,
        trigger_type: SnapshotTrigger::Manual,
        label: "Bad".into(),
        total_used: 200,
        file_allocated: 100,
        ghost_bytes: 999,
        is_pinned: false,
    };
    assert!(matches!(
        store.save_snapshot_nodes(bad_meta, std::slice::from_ref(&c_root)),
        Err(SnapshotError::InvalidAccounting { .. })
    ));

    let c_meta = SnapshotMeta {
        id: "vol-c".into(),
        volume: "C:".into(),
        created_at: 100,
        trigger_type: SnapshotTrigger::Manual,
        label: "C".into(),
        total_used: 150,
        file_allocated: 100,
        ghost_bytes: 50,
        is_pinned: false,
    };
    let d_meta = SnapshotMeta {
        id: "vol-d".into(),
        volume: "D:".into(),
        created_at: 200,
        trigger_type: SnapshotTrigger::Manual,
        label: "D".into(),
        total_used: 150,
        file_allocated: 100,
        ghost_bytes: 50,
        is_pinned: false,
    };

    store
        .save_snapshot_nodes(c_meta.clone(), std::slice::from_ref(&c_root))
        .unwrap();
    assert!(matches!(
        store.save_snapshot_nodes(c_meta, &[c_root]),
        Err(SnapshotError::SnapshotAlreadyExists { .. })
    ));
    store.save_snapshot_nodes(d_meta, &[d_root]).unwrap();

    assert!(matches!(
        store.diff_snapshots("vol-c", "vol-d", &DiffOptions::default()),
        Err(SnapshotError::VolumeMismatch { .. })
    ));

    // Also test diff_snapshots_data directly with unsorted inputs
    let m1 = SnapshotMeta::from_volume_summary(
        "m1",
        SnapshotTrigger::Manual,
        "M1",
        &VolumeSummary {
            volume: "C:".into(),
            label: None,
            filesystem: Some("NTFS".into()),
            scan_mode: ScanMode::MftRaw,
            total_capacity: 1000,
            free_bytes: 500,
            total_used: 500,
            file_allocated: 400,
            ghost_bytes: 100,
            meta_file_bytes: 0,
            total_files: 1,
            total_dirs: 1,
            scanned_at: 10,
            scan_duration_ms: 1,
            ghost_breakdown: core_protocol::GhostBreakdown::from_ghost_and_vss(100, None),
            system_highlights: Vec::new(),
        },
    );
    let m2 = SnapshotMeta {
        id: "m2".into(),
        volume: "D:".into(),
        ..m1.clone()
    };
    assert!(matches!(
        diff_snapshots_data(&m1, &[], &m2, &[], &DiffOptions::default()),
        Err(SnapshotError::VolumeMismatch { .. })
    ));
}

#[test]
fn large_pruned_snapshot_write_and_linear_diff_performance_sanity() {
    let sandbox = TempSandbox::new("perf");
    let db_path = sandbox.path().join("perf.db");
    let mut store = SnapshotStore::open(&db_path).unwrap();

    // Generate 20,000 pruned nodes (typical medium-large C: pruned tree)
    let root_hash = compute_path_hash("C:");
    let mut base_nodes = Vec::with_capacity(20_001);
    let mut target_nodes = Vec::with_capacity(20_001);

    let total_base: u64 = 20_000 * 100_000;
    let total_target: u64 = total_base + 50 * 2_000_000;

    base_nodes.push(SnapshotNode {
        path_hash: root_hash,
        parent_hash: ROOT_PARENT_HASH,
        name: "C:".into(),
        is_dir: true,
        allocated_bytes: total_base,
        logical_bytes: total_base,
        file_count: 20_000,
    });
    target_nodes.push(SnapshotNode {
        path_hash: root_hash,
        parent_hash: ROOT_PARENT_HASH,
        name: "C:".into(),
        is_dir: true,
        allocated_bytes: total_target,
        logical_bytes: total_target,
        file_count: 20_050,
    });

    for group in 0..200u32 {
        let g_path = format!(r"C:\Group_{group:03}");
        let g_hash = compute_path_hash(&g_path);
        let g_base_bytes = 99 * 100_000_u64;
        let g_extra = if group < 50 { 2_000_000_u64 } else { 0 };
        base_nodes.push(SnapshotNode {
            path_hash: g_hash,
            parent_hash: root_hash,
            name: format!("Group_{group:03}"),
            is_dir: true,
            allocated_bytes: g_base_bytes,
            logical_bytes: g_base_bytes,
            file_count: 99,
        });
        target_nodes.push(SnapshotNode {
            path_hash: g_hash,
            parent_hash: root_hash,
            name: format!("Group_{group:03}"),
            is_dir: true,
            allocated_bytes: g_base_bytes + g_extra,
            logical_bytes: g_base_bytes + g_extra,
            file_count: 99 + u64::from(group < 50),
        });

        for sub in 0..99u32 {
            let s_path = format!(r"{g_path}\Sub_{sub:02}");
            let s_hash = compute_path_hash(&s_path);
            let s_extra = if group < 50 && sub == 0 {
                2_000_000_u64
            } else {
                0
            };
            base_nodes.push(SnapshotNode {
                path_hash: s_hash,
                parent_hash: g_hash,
                name: format!("Sub_{sub:02}"),
                is_dir: true,
                allocated_bytes: 100_000,
                logical_bytes: 100_000,
                file_count: 1,
            });
            target_nodes.push(SnapshotNode {
                path_hash: s_hash,
                parent_hash: g_hash,
                name: format!("Sub_{sub:02}"),
                is_dir: true,
                allocated_bytes: 100_000 + s_extra,
                logical_bytes: 100_000 + s_extra,
                file_count: 1 + u64::from(s_extra > 0),
            });
        }
    }

    let base_meta = SnapshotMeta {
        id: "perf-1".into(),
        volume: "C:".into(),
        created_at: 10_000,
        trigger_type: SnapshotTrigger::AutoScan,
        label: "Perf 1".into(),
        total_used: total_base,
        file_allocated: total_base,
        ghost_bytes: 0,
        is_pinned: false,
    };
    let target_meta = SnapshotMeta {
        id: "perf-2".into(),
        volume: "C:".into(),
        created_at: 20_000,
        trigger_type: SnapshotTrigger::AutoScan,
        label: "Perf 2".into(),
        total_used: total_target,
        file_allocated: total_target,
        ghost_bytes: 0,
        is_pinned: false,
    };

    let rep1 = store.save_snapshot_nodes(base_meta, &base_nodes).unwrap();
    let rep2 = store
        .save_snapshot_nodes(target_meta, &target_nodes)
        .unwrap();
    assert_eq!(rep1.stored_node_count, 20_001);
    assert_eq!(rep2.stored_node_count, 20_001);
    assert_eq!(store.count_snapshot_nodes("perf-1").unwrap(), 20_001);

    let diff_started = Instant::now();
    let diff = store
        .diff_snapshots(
            "perf-1",
            "perf-2",
            &DiffOptions {
                sort_mode: DiffSortMode::DeltaDesc,
                ..DiffOptions::default()
            },
        )
        .unwrap();
    let diff_elapsed = diff_started.elapsed();

    // 1 root + 50 grown groups + 50 grown subdirs = 101 surviving nodes
    assert_eq!(diff.nodes.len(), 101);
    assert_eq!(diff.nodes[0].full_path.as_deref(), Some("C:"));
    assert_eq!(diff.nodes[0].delta_bytes, (50 * 2_000_000) as i64);
    // Even in debug builds this should finish well within a couple seconds
    assert!(
        diff_elapsed.as_secs() < 5,
        "20k linear diff took unexpectedly long: {diff_elapsed:?}"
    );
}

#[test]
fn p1_07_save_directory_tree_and_prune_is_atomic() {
    let sandbox = TempSandbox::new("p1_07_atomic");
    write_sized_file(&sandbox.path().join("cache.bin"), 4096);
    let tree = walk_directory_tree(sandbox.path(), "C:", &WalkOptions::default()).unwrap();
    let alloc = tree.stats().file_allocated;

    let mut store = SnapshotStore::open_in_memory().unwrap();

    let make_meta = |id: &str, ts: i64, pinned: bool| SnapshotMeta {
        id: id.into(),
        volume: "C:".into(),
        created_at: ts,
        trigger_type: SnapshotTrigger::AutoScan,
        label: id.into(),
        total_used: alloc,
        file_allocated: alloc,
        ghost_bytes: 0,
        is_pinned: pinned,
    };

    // Seed 1 pinned + 2 unpinned snapshots
    store
        .save_directory_tree(
            make_meta("p-pin", 1000, true),
            &tree,
            &PruneOptions::default(),
        )
        .unwrap();
    store
        .save_directory_tree(
            make_meta("u-1", 2000, false),
            &tree,
            &PruneOptions::default(),
        )
        .unwrap();
    store
        .save_directory_tree(
            make_meta("u-2", 3000, false),
            &tree,
            &PruneOptions::default(),
        )
        .unwrap();

    // Atomic save + prune (keep_unpinned = 2) adds u-3 and deletes u-1 in one transaction
    let (save_rep, retention) = store
        .save_directory_tree_and_prune(
            make_meta("u-3", 4000, false),
            &tree,
            &PruneOptions::default(),
            Some(2),
        )
        .unwrap();
    assert_eq!(save_rep.meta.id, "u-3");
    assert_eq!(retention.deleted_snapshot_ids, vec!["u-1"]);
    assert_eq!(retention.skipped_pinned_count, 1);

    // Duplicate ID failure rolls back transaction and leaves existing snapshots untouched
    let dup_err = store
        .save_directory_tree_and_prune(
            make_meta("u-3", 5000, false),
            &tree,
            &PruneOptions::default(),
            Some(1),
        )
        .unwrap_err();
    assert!(matches!(
        dup_err,
        SnapshotError::SnapshotAlreadyExists { .. }
    ));
    let ids: Vec<String> = store
        .list_snapshots(Some("C:"))
        .unwrap()
        .into_iter()
        .map(|s| s.id)
        .collect();
    assert_eq!(ids, vec!["u-3", "u-2", "p-pin"]);
}
