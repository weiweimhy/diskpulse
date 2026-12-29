use std::collections::HashSet;
use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use core_actions::{
    collect_wof_compress_targets, compute_undo_required_space_bytes, run_wof_compression_session,
    run_wof_undo_session, split_wof_target_batches, undo_entry_to_target_entry, AuditActionType,
    AuditLogFilter, AuditLogStore, CommandExecutor, CommandTemplate, NewWofBatch, PathGuard,
    ReparsePointKind, WindowsWofBatchBackend, WofAlgorithm, WofBatchBackend,
    WofBatchExecutionReport, WofBatchFilter, WofBatchStatus, WofCompactBatchRequest,
    WofCompactMode, WofEntryRecord, WofEntryStatus, WofExecutionEngine, WofExpectedBeforeState,
    WofFileOutcome, WofFileOutcomeStatus, WofLedgerStore, WofTargetEntry, WOF_MAX_BATCH_FILES,
    WOF_PROVIDER_FILE, WOF_UNDONE_RETENTION_MS, WOF_UNDO_SPACE_HEADROOM_BYTES,
};
use core_protocol::{CancelToken, UserContext};

struct TempDir(PathBuf);

impl TempDir {
    fn new(label: &str) -> Self {
        static SEQ: AtomicU64 = AtomicU64::new(1);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "dp-wof-ledger-{label}-{}-{nanos:x}-{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn synthetic_compress_report(req: &WofCompactBatchRequest) -> WofBatchExecutionReport {
    let mut entries = Vec::with_capacity(req.relative_paths.len());
    let mut before_total = 0u64;
    let mut after_total = 0u64;
    for t in &req.relative_paths {
        let logical = match t.expected_before_state {
            WofExpectedBeforeState::Uncompressed { logical_bytes } => {
                logical_bytes.unwrap_or(65_536)
            }
            WofExpectedBeforeState::WofFileCompressed { logical_bytes, .. } => {
                logical_bytes.unwrap_or(65_536)
            }
        };
        let after = logical / 2;
        before_total += logical;
        after_total += after;
        entries.push(WofFileOutcome {
            rel_path: t.rel_path.clone(),
            status: WofFileOutcomeStatus::Compressed,
            engine: Some(WofExecutionEngine::NativeHandleIoctl),
            file_id: t.file_id,
            volume_serial: t.volume_serial,
            logical_bytes: Some(logical),
            before_provider: Some(0),
            before_physical_bytes: Some(logical),
            before_mtime_ms: Some(1_700_000_000_000),
            after_provider: Some(WOF_PROVIDER_FILE),
            after_algorithm: Some(req.algorithm),
            after_physical_bytes: Some(after),
            note: None,
        });
    }
    WofBatchExecutionReport {
        mode: WofCompactMode::Compress,
        algorithm: req.algorithm,
        target_root: req.target_root.clone(),
        volume_serial: req
            .relative_paths
            .first()
            .map(|e| e.volume_serial)
            .unwrap_or(0),
        total_entries: entries.len(),
        succeeded_count: entries.len(),
        skipped_count: 0,
        failed_count: 0,
        before_physical_bytes: before_total,
        after_physical_bytes: after_total,
        used_compact_fallback: false,
        entries,
        warnings: Vec::new(),
    }
}

fn synthetic_decompress_report(req: &WofCompactBatchRequest) -> WofBatchExecutionReport {
    let mut entries = Vec::with_capacity(req.relative_paths.len());
    let mut before_total = 0u64;
    let mut after_total = 0u64;
    for t in &req.relative_paths {
        let logical = match t.expected_before_state {
            WofExpectedBeforeState::WofFileCompressed { logical_bytes, .. } => {
                logical_bytes.unwrap_or(65_536)
            }
            WofExpectedBeforeState::Uncompressed { logical_bytes } => {
                logical_bytes.unwrap_or(65_536)
            }
        };
        let before = logical / 2;
        before_total += before;
        after_total += logical;
        entries.push(WofFileOutcome {
            rel_path: t.rel_path.clone(),
            status: WofFileOutcomeStatus::Decompressed,
            engine: Some(WofExecutionEngine::NativeHandleIoctl),
            file_id: t.file_id,
            volume_serial: t.volume_serial,
            logical_bytes: Some(logical),
            before_provider: Some(WOF_PROVIDER_FILE),
            before_physical_bytes: Some(before),
            before_mtime_ms: Some(1_700_000_000_000),
            after_provider: Some(0),
            after_algorithm: None,
            after_physical_bytes: Some(logical),
            note: None,
        });
    }
    WofBatchExecutionReport {
        mode: WofCompactMode::Decompress,
        algorithm: req.algorithm,
        target_root: req.target_root.clone(),
        volume_serial: req
            .relative_paths
            .first()
            .map(|e| e.volume_serial)
            .unwrap_or(0),
        total_entries: entries.len(),
        succeeded_count: entries.len(),
        skipped_count: 0,
        failed_count: 0,
        before_physical_bytes: before_total,
        after_physical_bytes: after_total,
        used_compact_fallback: false,
        entries,
        warnings: Vec::new(),
    }
}

#[test]
fn wof_ledger_schema_high_bit_frn_roundtrip_and_same_tx_audit() {
    let dir = TempDir::new("schema");
    let db_path = dir.0.join("diskpulse.db");
    let mut store = WofLedgerStore::open(&db_path).expect("open wof ledger");

    // Verify exact Spec 08 §6.4 columns exist on both tables.
    let batch_cols: Vec<String> = {
        let mut stmt = store
            .connection()
            .prepare("PRAGMA table_info(wof_compression_batches)")
            .unwrap();
        stmt.query_map([], |r| r.get::<_, String>(1))
            .unwrap()
            .map(|r| r.unwrap())
            .collect()
    };
    assert_eq!(
        batch_cols,
        vec![
            "batch_id",
            "volume",
            "volume_serial",
            "root_path",
            "algorithm",
            "created_at_ms",
            "updated_at_ms",
            "status",
            "total_candidates",
            "files_compressed",
            "files_skipped",
            "files_failed",
            "before_physical_bytes",
            "after_physical_bytes",
            "undone_at_ms",
        ]
    );

    let entry_cols: Vec<String> = {
        let mut stmt = store
            .connection()
            .prepare("PRAGMA table_info(wof_compression_entries)")
            .unwrap();
        stmt.query_map([], |r| r.get::<_, String>(1))
            .unwrap()
            .map(|r| r.unwrap())
            .collect()
    };
    assert_eq!(
        entry_cols,
        vec![
            "batch_id",
            "rel_path",
            "file_id",
            "before_provider",
            "before_logical_bytes",
            "before_physical_bytes",
            "before_mtime_ms",
            "after_provider",
            "after_algorithm",
            "after_physical_bytes",
            "status",
            "error_note",
        ]
    );

    // Persist `running` intent + same-tx `audit_logs`.
    let high_bit_frn: u64 = 0x8001_0000_0000_0042;
    let (batch, start_audit) = store
        .begin_batch(&NewWofBatch {
            batch_id: "wof-test-1".to_string(),
            volume: "c:".to_string(),
            volume_serial: 0xDEAD_BEEF,
            root_path: r"C:\Apps\Demo".to_string(),
            algorithm: WofAlgorithm::Xpress8k,
            total_candidates: 2,
            created_at_ms: Some(1_700_000_000_000),
        })
        .expect("begin_batch");
    assert_eq!(batch.status, WofBatchStatus::Running);
    assert_eq!(batch.volume, "C:");
    assert_eq!(batch.volume_serial, 0xDEAD_BEEF);
    assert_eq!(start_audit.action_type, AuditActionType::WofCompress);
    assert_eq!(start_audit.reclaimed, 0);

    // Commit sub-batch with high-bit FRN and one skipped pre-existing WOF file.
    let updated = store
        .commit_compress_sub_batch(
            "wof-test-1",
            &[
                WofEntryRecord {
                    batch_id: "wof-test-1".to_string(),
                    rel_path: r"bin\app.dll".to_string(),
                    file_id: high_bit_frn,
                    before_provider: 0,
                    before_logical_bytes: 102_400,
                    before_physical_bytes: 102_400,
                    before_mtime_ms: 1_699_000_000_000,
                    after_provider: Some(WOF_PROVIDER_FILE),
                    after_algorithm: Some(WofAlgorithm::Xpress8k),
                    after_physical_bytes: Some(32_768),
                    status: WofEntryStatus::Compressed,
                    error_note: None,
                },
                WofEntryRecord {
                    batch_id: "wof-test-1".to_string(),
                    rel_path: r"bin\already_wof.dll".to_string(),
                    file_id: 99,
                    before_provider: WOF_PROVIDER_FILE,
                    before_logical_bytes: 50_000,
                    before_physical_bytes: 20_000,
                    before_mtime_ms: 1_699_000_000_000,
                    after_provider: Some(WOF_PROVIDER_FILE),
                    after_algorithm: Some(WofAlgorithm::Lzx),
                    after_physical_bytes: Some(20_000),
                    status: WofEntryStatus::Compressed, // even if marked compressed, before_provider != 0!
                    error_note: None,
                },
            ],
            Some(1_700_000_005_000),
        )
        .expect("commit_compress_sub_batch");
    assert_eq!(updated.files_compressed, 2);

    let (finished, finish_audit) = store
        .finish_batch("wof-test-1", false, Some(1_700_000_010_000))
        .expect("finish_batch");
    assert_eq!(finished.status, WofBatchStatus::Completed);
    assert_eq!(finish_audit.action_type, AuditActionType::WofCompress);
    assert_eq!(finish_audit.reclaimed, 69_632);

    // High-bit FRN round-trips bit-for-bit, and `list_undoable_entries` strictly filters `before_provider = 0`.
    let undoable = store.list_undoable_entries("wof-test-1").unwrap();
    assert_eq!(undoable.len(), 1);
    assert_eq!(undoable[0].rel_path, r"bin\app.dll");
    assert_eq!(undoable[0].file_id, high_bit_frn);

    let audit_store = AuditLogStore::open(&db_path).unwrap();
    let logs = audit_store
        .list(&AuditLogFilter {
            action_type: Some(AuditActionType::WofCompress),
            ..Default::default()
        })
        .unwrap();
    assert_eq!(
        logs.len(),
        2,
        "both start intent and finish must be audited"
    );
}

#[test]
fn crash_recovery_marks_stale_running_interrupted_preserves_active_and_allows_undo() {
    let mut store = WofLedgerStore::open_in_memory().unwrap();

    // Batch A: crashed after committing 1 sub-batch (still `running` in DB).
    store
        .begin_batch(&NewWofBatch {
            batch_id: "stale-crash".to_string(),
            volume: "C:".to_string(),
            volume_serial: 0x1111_2222,
            root_path: r"C:\Apps\CrashedApp".to_string(),
            algorithm: WofAlgorithm::Xpress8k,
            total_candidates: 10,
            created_at_ms: Some(1_000),
        })
        .unwrap();
    store
        .commit_compress_sub_batch(
            "stale-crash",
            &[WofEntryRecord {
                batch_id: "stale-crash".to_string(),
                rel_path: r"a.dll".to_string(),
                file_id: 101,
                before_provider: 0,
                before_logical_bytes: 80_000,
                before_physical_bytes: 80_000,
                before_mtime_ms: 900,
                after_provider: Some(WOF_PROVIDER_FILE),
                after_algorithm: Some(WofAlgorithm::Xpress8k),
                after_physical_bytes: Some(30_000),
                status: WofEntryStatus::Compressed,
                error_note: None,
            }],
            Some(1_500),
        )
        .unwrap();

    // Batch B: genuinely active right now.
    store
        .begin_batch(&NewWofBatch {
            batch_id: "live-running".to_string(),
            volume: "C:".to_string(),
            volume_serial: 0x1111_2222,
            root_path: r"C:\Apps\LiveApp".to_string(),
            algorithm: WofAlgorithm::Xpress16k,
            total_candidates: 5,
            created_at_ms: Some(2_000),
        })
        .unwrap();

    let mut active = HashSet::new();
    active.insert("live-running".to_string());

    let recovered = store
        .mark_stale_running_as_interrupted(&active, Some(3_000))
        .unwrap();
    assert_eq!(recovered.len(), 1);
    assert_eq!(recovered[0].batch_id, "stale-crash");
    assert_eq!(recovered[0].status, WofBatchStatus::Interrupted);
    assert_eq!(recovered[0].files_compressed, 1);

    // Live batch remains `running` and cannot be undone while active.
    let (live, _) = store.get_batch("live-running").unwrap().unwrap();
    assert_eq!(live.status, WofBatchStatus::Running);
    let err = run_wof_undo_session(
        &mut store,
        "live-running",
        true,
        None,
        |_| Some(10 * 1024 * 1024 * 1024),
        |req, _, _| Ok(synthetic_decompress_report(req)),
        |_| {},
    )
    .expect_err("running batch must not be undoable");
    assert_eq!(err.code(), "invalid_wof_batch_state");

    // Interrupted batch's already-committed entry IS fully undoable.
    let undo_report = run_wof_undo_session(
        &mut store,
        "stale-crash",
        true,
        None,
        |_| Some(10 * 1024 * 1024 * 1024),
        |req, _, _| Ok(synthetic_decompress_report(req)),
        |_| {},
    )
    .expect("interrupted batch must be undoable");
    assert_eq!(undo_report.decompressed_count, 1);
    assert_eq!(undo_report.batch.status, WofBatchStatus::Undone);
    assert!(undo_report.batch.undone_at_ms.is_some());
}

#[test]
fn retention_policy_prunes_only_undone_older_than_90_days_and_cascades() {
    let mut store = WofLedgerStore::open_in_memory().unwrap();
    let now_ms = 2_000_000_000_000i64;
    let old_ms = now_ms - WOF_UNDONE_RETENTION_MS - 1_000;
    let recent_ms = now_ms - (10 * 86_400_000);

    // 1. Old undone batch -> MUST be pruned (and entries cascaded).
    store
        .begin_batch(&NewWofBatch {
            batch_id: "old-undone".to_string(),
            volume: "C:".to_string(),
            volume_serial: 1,
            root_path: r"C:\Apps\OldUndone".to_string(),
            algorithm: WofAlgorithm::Xpress8k,
            total_candidates: 1,
            created_at_ms: Some(old_ms - 10_000),
        })
        .unwrap();
    store
        .commit_compress_sub_batch(
            "old-undone",
            &[WofEntryRecord {
                batch_id: "old-undone".to_string(),
                rel_path: "x.dll".to_string(),
                file_id: 1,
                before_provider: 0,
                before_logical_bytes: 16_384,
                before_physical_bytes: 16_384,
                before_mtime_ms: 0,
                after_provider: Some(WOF_PROVIDER_FILE),
                after_algorithm: Some(WofAlgorithm::Xpress8k),
                after_physical_bytes: Some(8_192),
                status: WofEntryStatus::Compressed,
                error_note: None,
            }],
            Some(old_ms - 5_000),
        )
        .unwrap();
    store
        .finish_batch("old-undone", false, Some(old_ms - 2_000))
        .unwrap();
    store
        .commit_undo_sub_batch(
            "old-undone",
            &[core_actions::WofUndoUpdate {
                rel_path: "x.dll".to_string(),
                status: WofEntryStatus::Undone,
                error_note: None,
            }],
            Some(old_ms),
        )
        .unwrap();
    store
        .finalize_undo_batch("old-undone", false, 1, 0, 0, 8_192, 16_384, Some(old_ms))
        .unwrap();

    // 2. Recent undone batch -> MUST be kept.
    store
        .begin_batch(&NewWofBatch {
            batch_id: "recent-undone".to_string(),
            volume: "C:".to_string(),
            volume_serial: 1,
            root_path: r"C:\Apps\RecentUndone".to_string(),
            algorithm: WofAlgorithm::Xpress8k,
            total_candidates: 1,
            created_at_ms: Some(recent_ms - 5_000),
        })
        .unwrap();
    store
        .finish_batch("recent-undone", false, Some(recent_ms - 1_000))
        .unwrap();
    store
        .finalize_undo_batch("recent-undone", false, 0, 0, 0, 0, 0, Some(recent_ms))
        .unwrap();

    // 3. Old completed (still undoable) batch -> MUST be protected!
    store
        .begin_batch(&NewWofBatch {
            batch_id: "old-completed".to_string(),
            volume: "C:".to_string(),
            volume_serial: 1,
            root_path: r"C:\Apps\OldCompleted".to_string(),
            algorithm: WofAlgorithm::Lzx,
            total_candidates: 1,
            created_at_ms: Some(old_ms - 10_000),
        })
        .unwrap();
    store
        .commit_compress_sub_batch(
            "old-completed",
            &[WofEntryRecord {
                batch_id: "old-completed".to_string(),
                rel_path: "y.dll".to_string(),
                file_id: 2,
                before_provider: 0,
                before_logical_bytes: 32_768,
                before_physical_bytes: 32_768,
                before_mtime_ms: 0,
                after_provider: Some(WOF_PROVIDER_FILE),
                after_algorithm: Some(WofAlgorithm::Lzx),
                after_physical_bytes: Some(12_288),
                status: WofEntryStatus::Compressed,
                error_note: None,
            }],
            Some(old_ms - 5_000),
        )
        .unwrap();
    store
        .finish_batch("old-completed", false, Some(old_ms))
        .unwrap();

    let deleted = store
        .prune_expired_undone_batches(Some(now_ms), None)
        .unwrap();
    assert_eq!(deleted, 1);
    assert!(store.get_batch("old-undone").unwrap().is_none());
    assert!(store
        .list_batch_entries("old-undone", None, None, None)
        .unwrap()
        .is_empty());
    assert!(store.get_batch("recent-undone").unwrap().is_some());
    assert!(store.get_batch("old-completed").unwrap().is_some());
}

#[test]
fn undo_space_precheck_changed_skip_and_idempotency() {
    let mut store = WofLedgerStore::open_in_memory().unwrap();
    let targets = vec![
        WofTargetEntry {
            rel_path: r"unchanged.dll".to_string(),
            file_id: 1001,
            volume_serial: 0xABCD_1234,
            expected_before_state: WofExpectedBeforeState::Uncompressed {
                logical_bytes: Some(10 * 1024 * 1024),
            },
        },
        WofTargetEntry {
            rel_path: r"upgraded.dll".to_string(),
            file_id: 1002,
            volume_serial: 0xABCD_1234,
            expected_before_state: WofExpectedBeforeState::Uncompressed {
                logical_bytes: Some(10 * 1024 * 1024),
            },
        },
    ];

    let run = run_wof_compression_session(
        &mut store,
        "undo-edge".to_string(),
        "C:",
        0xABCD_1234,
        r"C:\Apps\EdgeApp",
        WofAlgorithm::Xpress8k,
        &targets,
        true,
        None,
        |req, _, _| Ok(synthetic_compress_report(req)),
        |_| {},
    )
    .unwrap();
    assert_eq!(run.batch.files_compressed, 2);

    // Expansion = (10 MiB - 5 MiB) * 2 = 10 MiB; required = 10 MiB + 64 MiB = 74 MiB.
    let undoable = store.list_undoable_entries("undo-edge").unwrap();
    let req_space = compute_undo_required_space_bytes(&undoable);
    assert_eq!(req_space, 10 * 1024 * 1024 + WOF_UNDO_SPACE_HEADROOM_BYTES);

    // 1. Insufficient space -> rejected BEFORE dispatching backend or mutating entries.
    let dispatches = AtomicUsize::new(0);
    let space_err = run_wof_undo_session(
        &mut store,
        "undo-edge",
        true,
        None,
        |_| Some(req_space - 1),
        |req, _, _| {
            dispatches.fetch_add(1, Ordering::SeqCst);
            Ok(synthetic_decompress_report(req))
        },
        |_| {},
    )
    .expect_err("tight space must fail closed");
    assert_eq!(space_err.code(), "insufficient_space");
    assert_eq!(dispatches.load(Ordering::SeqCst), 0);
    assert_eq!(store.list_undoable_entries("undo-edge").unwrap().len(), 2);

    // 2. Undo with 1 file upgraded (identity mismatch) and 1 unchanged -> `partial_undone`,
    //    `upgraded.dll` marked `undo_skipped_changed`, `unchanged.dll` marked `undone`.
    let undo_rep = run_wof_undo_session(
        &mut store,
        "undo-edge",
        true,
        None,
        |_| Some(req_space + 1024),
        |req, _, _| {
            dispatches.fetch_add(1, Ordering::SeqCst);
            let mut entries = Vec::new();
            for t in &req.relative_paths {
                // Verify expected_before_state carries exact algorithm + before_logical_bytes.
                assert_eq!(
                    t.expected_before_state,
                    WofExpectedBeforeState::WofFileCompressed {
                        algorithm: Some(WofAlgorithm::Xpress8k),
                        logical_bytes: Some(10 * 1024 * 1024),
                    }
                );
                if t.rel_path == "upgraded.dll" {
                    entries.push(WofFileOutcome {
                        rel_path: t.rel_path.clone(),
                        status: WofFileOutcomeStatus::SkippedIdentityMismatch,
                        engine: Some(WofExecutionEngine::NativeHandleIoctl),
                        file_id: 9999,
                        volume_serial: t.volume_serial,
                        logical_bytes: Some(12 * 1024 * 1024),
                        before_provider: Some(0),
                        before_physical_bytes: Some(12 * 1024 * 1024),
                        before_mtime_ms: None,
                        after_provider: None,
                        after_algorithm: None,
                        after_physical_bytes: None,
                        note: Some("file_id mismatch after app upgrade".to_string()),
                    });
                } else {
                    entries.push(WofFileOutcome {
                        rel_path: t.rel_path.clone(),
                        status: WofFileOutcomeStatus::Decompressed,
                        engine: Some(WofExecutionEngine::NativeHandleIoctl),
                        file_id: t.file_id,
                        volume_serial: t.volume_serial,
                        logical_bytes: Some(10 * 1024 * 1024),
                        before_provider: Some(WOF_PROVIDER_FILE),
                        before_physical_bytes: Some(5 * 1024 * 1024),
                        before_mtime_ms: None,
                        after_provider: Some(0),
                        after_algorithm: None,
                        after_physical_bytes: Some(10 * 1024 * 1024),
                        note: None,
                    });
                }
            }
            Ok(WofBatchExecutionReport {
                mode: WofCompactMode::Decompress,
                algorithm: req.algorithm,
                target_root: req.target_root.clone(),
                volume_serial: 0xABCD_1234,
                total_entries: entries.len(),
                succeeded_count: 1,
                skipped_count: 1,
                failed_count: 0,
                before_physical_bytes: 5 * 1024 * 1024,
                after_physical_bytes: 10 * 1024 * 1024,
                used_compact_fallback: false,
                entries,
                warnings: Vec::new(),
            })
        },
        |_| {},
    )
    .expect("undo should succeed");
    assert_eq!(dispatches.load(Ordering::SeqCst), 1);
    assert_eq!(undo_rep.decompressed_count, 1);
    assert_eq!(undo_rep.skipped_changed_count, 1);
    assert_eq!(undo_rep.remaining_undoable_count, 0);
    assert_eq!(undo_rep.batch.status, WofBatchStatus::PartialUndone);

    let skipped_rows = store
        .list_batch_entries(
            "undo-edge",
            Some(WofEntryStatus::UndoSkippedChanged),
            None,
            None,
        )
        .unwrap();
    assert_eq!(skipped_rows.len(), 1);
    assert_eq!(skipped_rows[0].rel_path, "upgraded.dll");

    // 3. Re-calling `undo_wof_batch` is strictly idempotent: 0 further dispatches.
    let second = run_wof_undo_session(
        &mut store,
        "undo-edge",
        true,
        None,
        |_| Some(0), // no space needed when 0 undoable remain!
        |req, _, _| {
            dispatches.fetch_add(1, Ordering::SeqCst);
            Ok(synthetic_decompress_report(req))
        },
        |_| {},
    )
    .expect("idempotent second undo");
    assert!(second.already_undone);
    assert_eq!(dispatches.load(Ordering::SeqCst), 1);
}

#[test]
fn ten_thousand_file_fixture_subbatch_commit_cancel_and_recovery_undo() {
    let dir = TempDir::new("10k");
    let db_path = dir.0.join("diskpulse.db");
    let mut store = WofLedgerStore::open(&db_path).unwrap();

    const TOTAL_FILES: usize = 10_000;
    let targets: Vec<WofTargetEntry> = (0..TOTAL_FILES)
        .map(|i| WofTargetEntry {
            rel_path: format!(
                r"pkg_{:02}\mod_{:02}\file_{i:05}.dll",
                i / 500,
                (i / 50) % 10
            ),
            file_id: 10_000 + i as u64,
            volume_serial: 0x5566_7788,
            expected_before_state: WofExpectedBeforeState::Uncompressed {
                logical_bytes: Some(16_384),
            },
        })
        .collect();

    // Verify 10,000 files split into 40 bounded sub-batches (39*256 + 16 = 10,000).
    let expected_batches = split_wof_target_batches(
        WofCompactMode::Compress,
        WofAlgorithm::Xpress8k,
        r"C:\Apps\BigGame",
        &targets,
        None,
    )
    .unwrap();
    assert_eq!(
        expected_batches.len(),
        TOTAL_FILES.div_ceil(WOF_MAX_BATCH_FILES)
    );
    assert!(expected_batches
        .iter()
        .all(|b| b.len() <= WOF_MAX_BATCH_FILES));

    // Scenario A: Full 10,000-file compression + full 10,000-file undo.
    let compress_report = run_wof_compression_session(
        &mut store,
        "wof-10k-full".to_string(),
        "C:",
        0x5566_7788,
        r"C:\Apps\BigGame",
        WofAlgorithm::Xpress8k,
        &targets,
        true,
        None,
        |req, _, _| Ok(synthetic_compress_report(req)),
        |_| {},
    )
    .expect("10k compress");
    assert_eq!(compress_report.sub_batches_executed, 40);
    assert_eq!(compress_report.batch.status, WofBatchStatus::Completed);
    assert_eq!(compress_report.batch.files_compressed, TOTAL_FILES as u64);
    assert_eq!(
        compress_report.batch.before_physical_bytes,
        (TOTAL_FILES as u64) * 16_384
    );
    assert_eq!(
        compress_report.batch.after_physical_bytes,
        (TOTAL_FILES as u64) * 8_192
    );

    // Partial undo cancelled after 10 sub-batches (2,560 files), then resumed to completion.
    let undo_cancel = CancelToken::new();
    let undo_batches_seen = AtomicUsize::new(0);
    let partial_undo = run_wof_undo_session(
        &mut store,
        "wof-10k-full",
        true,
        Some(&undo_cancel),
        |_| Some(2 * 1024 * 1024 * 1024),
        |req, _, _| {
            let n = undo_batches_seen.fetch_add(1, Ordering::SeqCst) + 1;
            if n == 10 {
                undo_cancel.cancel();
            }
            Ok(synthetic_decompress_report(req))
        },
        |_| {},
    )
    .expect("partial undo");
    assert!(partial_undo.cancelled);
    assert_eq!(
        partial_undo.decompressed_count,
        10 * WOF_MAX_BATCH_FILES as u64
    );
    assert_eq!(
        partial_undo.remaining_undoable_count,
        (TOTAL_FILES - 10 * WOF_MAX_BATCH_FILES) as u64
    );
    assert_eq!(partial_undo.batch.status, WofBatchStatus::PartialUndone);

    // Resume undo: only remaining 7,440 files (30 sub-batches) are dispatched.
    let resume_batches = AtomicUsize::new(0);
    let resumed_undo = run_wof_undo_session(
        &mut store,
        "wof-10k-full",
        true,
        None,
        |_| Some(2 * 1024 * 1024 * 1024),
        |req, _, _| {
            resume_batches.fetch_add(1, Ordering::SeqCst);
            Ok(synthetic_decompress_report(req))
        },
        |_| {},
    )
    .expect("resumed undo");
    assert!(!resumed_undo.cancelled);
    assert_eq!(resume_batches.load(Ordering::SeqCst), 30);
    assert_eq!(resumed_undo.decompressed_count, 7_440);
    assert_eq!(resumed_undo.remaining_undoable_count, 0);
    assert_eq!(resumed_undo.batch.status, WofBatchStatus::Undone);

    // Scenario B: Mid-compression cancellation at sub-batch 15 (3,840 committed), then full undo.
    let cancel_tok = CancelToken::new();
    let seen = AtomicUsize::new(0);
    let cancelled_compress = run_wof_compression_session(
        &mut store,
        "wof-10k-cancel".to_string(),
        "C:",
        0x5566_7788,
        r"C:\Apps\BigGame",
        WofAlgorithm::Xpress8k,
        &targets,
        true,
        Some(&cancel_tok),
        |req, _, _| {
            let n = seen.fetch_add(1, Ordering::SeqCst) + 1;
            if n == 15 {
                cancel_tok.cancel();
            }
            Ok(synthetic_compress_report(req))
        },
        |_| {},
    )
    .expect("cancelled 10k compress");
    assert!(cancelled_compress.cancelled);
    assert_eq!(cancelled_compress.sub_batches_executed, 15);
    assert_eq!(cancelled_compress.batch.status, WofBatchStatus::Cancelled);
    assert_eq!(cancelled_compress.batch.files_compressed, 15 * 256);

    let undo_cancelled = run_wof_undo_session(
        &mut store,
        "wof-10k-cancel",
        true,
        None,
        |_| Some(2 * 1024 * 1024 * 1024),
        |req, _, _| Ok(synthetic_decompress_report(req)),
        |_| {},
    )
    .expect("undo cancelled batch");
    assert_eq!(undo_cancelled.decompressed_count, 15 * 256);
    assert_eq!(undo_cancelled.batch.status, WofBatchStatus::Undone);

    // Pagination over batches.
    let page1 = store
        .list_batches(&WofBatchFilter {
            limit: Some(1),
            offset: Some(0),
            ..Default::default()
        })
        .unwrap();
    let page2 = store
        .list_batches(&WofBatchFilter {
            limit: Some(1),
            offset: Some(1),
            ..Default::default()
        })
        .unwrap();
    assert_eq!(page1.len(), 1);
    assert_eq!(page2.len(), 1);
    assert_ne!(page1[0].0.batch_id, page2[0].0.batch_id);
}

#[cfg(windows)]
#[test]
fn real_ntfs_compress_app_upgrade_replace_and_idempotent_undo() {
    let dir = TempDir::new("real-ntfs-undo");
    let app_root = dir.0.join("DemoApp");
    fs::create_dir_all(app_root.join("bin")).unwrap();

    let unchanged_path = app_root.join("bin").join("unchanged.dll");
    let upgraded_path = app_root.join("bin").join("upgraded.dll");
    let payload: Vec<u8> = b"DiskPulse-WOF-Compressible-Block-0123456789abcdef"
        .iter()
        .copied()
        .cycle()
        .take(256 * 1024)
        .collect();
    fs::write(&unchanged_path, &payload).unwrap();
    fs::write(&upgraded_path, &payload).unwrap();

    let user_ctx = UserContext {
        user_sid: "S-1-5-21-1-2-3-1001".to_string(),
        user_profile: dir
            .0
            .join("Users")
            .join("Alice")
            .to_string_lossy()
            .to_string(),
        local_app_data: dir
            .0
            .join("Users")
            .join("Alice")
            .join("AppData")
            .join("Local")
            .to_string_lossy()
            .to_string(),
        username: Some("Alice".to_string()),
        user_env_overrides: Default::default(),
    };
    let guard = PathGuard::from_user_context(&user_ctx);

    let collected = collect_wof_compress_targets(&app_root, &guard, &[], None)
        .expect("collect real NTFS targets");
    assert_eq!(collected.targets.len(), 2);

    let mut store = WofLedgerStore::open(dir.0.join("diskpulse.db")).unwrap();
    let executor = CommandExecutor::new_windows(guard.clone());

    let run = run_wof_compression_session(
        &mut store,
        "real-ntfs-1".to_string(),
        &collected.volume,
        collected.volume_serial,
        &app_root.to_string_lossy(),
        WofAlgorithm::Xpress8k,
        &collected.targets,
        true,
        None,
        |req, cancel, on_prog| {
            let tpl = CommandTemplate::WofCompactUser(req.clone());
            let rep = executor
                .execute_with_progress_and_cancel(&tpl, None, cancel, &mut |ev| on_prog(ev))?;
            Ok(rep.wof_report.expect("wof_report"))
        },
        |_| {},
    )
    .expect("real NTFS compress");

    assert_eq!(run.batch.status, WofBatchStatus::Completed);
    assert_eq!(run.batch.files_compressed, 2);
    assert!(
        run.batch.after_physical_bytes < run.batch.before_physical_bytes,
        "real WOF compression must shrink physical bytes: before={}, after={}",
        run.batch.before_physical_bytes,
        run.batch.after_physical_bytes
    );

    // Simulate application upgrade replacing `upgraded.dll` via delete + new file (new file_id & new bytes).
    let upgraded_new_bytes = b"NEW-APP-VERSION-V2-PAYLOAD-DO-NOT-TOUCH".repeat(400);
    fs::remove_file(&upgraded_path).unwrap();
    fs::write(&upgraded_path, &upgraded_new_bytes).unwrap();

    // Run real NTFS undo.
    let undo_rep = run_wof_undo_session(
        &mut store,
        "real-ntfs-1",
        true,
        None,
        |_| Some(10 * 1024 * 1024 * 1024),
        |req, cancel, on_prog| {
            let tpl = CommandTemplate::WofCompactUser(req.clone());
            let rep = executor
                .execute_with_progress_and_cancel(&tpl, None, cancel, &mut |ev| on_prog(ev))?;
            Ok(rep.wof_report.expect("wof_report"))
        },
        |_| {},
    )
    .expect("real NTFS undo");

    assert_eq!(undo_rep.decompressed_count, 1);
    assert_eq!(undo_rep.skipped_changed_count, 1);
    assert_eq!(undo_rep.failed_count, 0);
    assert_eq!(undo_rep.batch.status, WofBatchStatus::PartialUndone);

    // Unchanged file is restored to uncompressed non-WOF state with identical contents.
    let unchanged_snap = WindowsWofBatchBackend
        .inspect_file_identity(&unchanged_path)
        .unwrap();
    assert_eq!(unchanged_snap.reparse_kind, ReparsePointKind::None);
    assert_eq!(unchanged_snap.backing_provider, 0);
    assert_eq!(fs::read(&unchanged_path).unwrap(), payload);

    // Upgraded file was skipped (`undo_skipped_changed`) and remains completely intact.
    assert_eq!(fs::read(&upgraded_path).unwrap(), upgraded_new_bytes);
    let skipped = store
        .list_batch_entries(
            "real-ntfs-1",
            Some(WofEntryStatus::UndoSkippedChanged),
            None,
            None,
        )
        .unwrap();
    assert_eq!(skipped.len(), 1);
    assert_eq!(skipped[0].rel_path, r"bin\upgraded.dll");

    // Helper sanity check: `undo_entry_to_target_entry` preserves exact fields.
    let entries = store
        .list_batch_entries("real-ntfs-1", Some(WofEntryStatus::Undone), None, None)
        .unwrap();
    assert_eq!(entries.len(), 1);
    let target = undo_entry_to_target_entry(&entries[0], collected.volume_serial);
    assert_eq!(target.rel_path, r"bin\unchanged.dll");
    assert_eq!(target.file_id, entries[0].file_id);

    // Second undo call is an idempotent no-op.
    let dispatches = AtomicUsize::new(0);
    let second = run_wof_undo_session(
        &mut store,
        "real-ntfs-1",
        true,
        None,
        |_| Some(10 * 1024 * 1024 * 1024),
        |_, _, _| {
            dispatches.fetch_add(1, Ordering::SeqCst);
            unreachable!("idempotent undo must not dispatch any sub-batch")
        },
        |_| {},
    )
    .expect("idempotent second undo");
    assert!(second.already_undone);
    assert_eq!(dispatches.load(Ordering::SeqCst), 0);
}

#[test]
fn p1_3_undo_failed_transient_lock_remains_retryable_and_never_false_already_undone() {
    let mut store = WofLedgerStore::open_in_memory().unwrap();
    let targets = vec![
        WofTargetEntry {
            rel_path: r"bin\a.dll".to_string(),
            file_id: 101,
            volume_serial: 0x1234,
            expected_before_state: WofExpectedBeforeState::Uncompressed {
                logical_bytes: Some(2_000_000),
            },
        },
        WofTargetEntry {
            rel_path: r"bin\app.exe".to_string(),
            file_id: 102,
            volume_serial: 0x1234,
            expected_before_state: WofExpectedBeforeState::Uncompressed {
                logical_bytes: Some(5_000_000),
            },
        },
    ];
    let run = run_wof_compression_session(
        &mut store,
        "batch-lock-retry".to_string(),
        "C:",
        0x1234,
        r"C:\Program Files\DemoApp",
        WofAlgorithm::Xpress8k,
        &targets,
        true,
        None,
        |req, _, _| {
            let entries = req
                .relative_paths
                .iter()
                .map(|t| {
                    let logical = match t.expected_before_state {
                        WofExpectedBeforeState::Uncompressed { logical_bytes } => {
                            logical_bytes.unwrap_or(1_000_000)
                        }
                        _ => 1_000_000,
                    };
                    WofFileOutcome {
                        rel_path: t.rel_path.clone(),
                        status: WofFileOutcomeStatus::Compressed,
                        engine: Some(WofExecutionEngine::NativeHandleIoctl),
                        file_id: t.file_id,
                        volume_serial: t.volume_serial,
                        logical_bytes: Some(logical),
                        before_provider: Some(0),
                        before_physical_bytes: Some(logical),
                        before_mtime_ms: Some(1_700_000_000_000),
                        after_provider: Some(WOF_PROVIDER_FILE),
                        after_algorithm: Some(WofAlgorithm::Xpress8k),
                        after_physical_bytes: Some(logical / 2),
                        note: None,
                    }
                })
                .collect();
            Ok(WofBatchExecutionReport {
                mode: req.mode,
                algorithm: req.algorithm,
                target_root: req.target_root.clone(),
                volume_serial: 0x1234,
                total_entries: req.relative_paths.len(),
                succeeded_count: req.relative_paths.len(),
                skipped_count: 0,
                failed_count: 0,
                before_physical_bytes: 7_000_000,
                after_physical_bytes: 3_500_000,
                used_compact_fallback: false,
                entries,
                warnings: Vec::new(),
            })
        },
        |_| {},
    )
    .expect("compress batch");
    assert_eq!(run.batch.status, WofBatchStatus::Completed);

    // Pass 1: `bin\a.dll` succeeds, `bin\app.exe` hits transient lock (`SkippedLocked` -> `undo_failed`).
    let first_undo = run_wof_undo_session(
        &mut store,
        "batch-lock-retry",
        true,
        None,
        |_| Some(100_000_000),
        |req, _, _| {
            let entries = req
                .relative_paths
                .iter()
                .map(|t| {
                    let is_locked = t.rel_path.eq_ignore_ascii_case(r"bin\app.exe");
                    WofFileOutcome {
                        rel_path: t.rel_path.clone(),
                        status: if is_locked {
                            WofFileOutcomeStatus::SkippedLocked
                        } else {
                            WofFileOutcomeStatus::Decompressed
                        },
                        engine: Some(WofExecutionEngine::NativeHandleIoctl),
                        file_id: t.file_id,
                        volume_serial: t.volume_serial,
                        logical_bytes: None,
                        before_provider: Some(WOF_PROVIDER_FILE),
                        before_physical_bytes: Some(1_000_000),
                        before_mtime_ms: None,
                        after_provider: if is_locked {
                            Some(WOF_PROVIDER_FILE)
                        } else {
                            Some(0)
                        },
                        after_algorithm: if is_locked {
                            Some(WofAlgorithm::Xpress8k)
                        } else {
                            None
                        },
                        after_physical_bytes: Some(2_000_000),
                        note: is_locked.then(|| "file is currently locked".to_string()),
                    }
                })
                .collect();
            Ok(WofBatchExecutionReport {
                mode: req.mode,
                algorithm: req.algorithm,
                target_root: req.target_root.clone(),
                volume_serial: 0x1234,
                total_entries: req.relative_paths.len(),
                succeeded_count: 1,
                skipped_count: 1,
                failed_count: 0,
                before_physical_bytes: 3_500_000,
                after_physical_bytes: 4_500_000,
                used_compact_fallback: false,
                entries,
                warnings: Vec::new(),
            })
        },
        |_| {},
    )
    .expect("first undo pass");

    assert!(!first_undo.already_undone);
    assert_eq!(first_undo.batch.status, WofBatchStatus::PartialUndone);
    assert_eq!(first_undo.decompressed_count, 1);
    assert_eq!(first_undo.failed_count, 1);
    assert_eq!(first_undo.remaining_undoable_count, 1);
    assert_eq!(first_undo.counts.undoable_compressed, 1);
    assert_eq!(first_undo.counts.undo_failed, 1);
    assert!(first_undo.counts.undo_expansion_bytes >= 2_500_000);
    assert_eq!(store.summary().unwrap().active_undoable_batches, 1);

    let retryable = store.list_undoable_entries("batch-lock-retry").unwrap();
    assert_eq!(retryable.len(), 1);
    assert_eq!(retryable[0].rel_path, r"bin\app.exe");
    assert_eq!(retryable[0].status, WofEntryStatus::UndoFailed);

    // Space precheck MUST still guard retrying the `undo_failed` entry.
    let low_space_err = run_wof_undo_session(
        &mut store,
        "batch-lock-retry",
        true,
        None,
        |_| Some(1024),
        |_, _, _| unreachable!("insufficient space must block before dispatching retry"),
        |_| {},
    )
    .unwrap_err();
    assert_eq!(low_space_err.code(), "insufficient_space");

    // Pass 2: User closes the app and retries undo -> succeeds cleanly, NEVER false `already_undone`.
    let mut retried_paths = Vec::new();
    let second_undo = run_wof_undo_session(
        &mut store,
        "batch-lock-retry",
        true,
        None,
        |_| Some(100_000_000),
        |req, _, _| {
            for t in &req.relative_paths {
                retried_paths.push(t.rel_path.clone());
            }
            let entries = req
                .relative_paths
                .iter()
                .map(|t| WofFileOutcome {
                    rel_path: t.rel_path.clone(),
                    status: WofFileOutcomeStatus::Decompressed,
                    engine: Some(WofExecutionEngine::NativeHandleIoctl),
                    file_id: t.file_id,
                    volume_serial: t.volume_serial,
                    logical_bytes: Some(5_000_000),
                    before_provider: Some(WOF_PROVIDER_FILE),
                    before_physical_bytes: Some(2_500_000),
                    before_mtime_ms: None,
                    after_provider: Some(0),
                    after_algorithm: None,
                    after_physical_bytes: Some(5_000_000),
                    note: None,
                })
                .collect();
            Ok(WofBatchExecutionReport {
                mode: req.mode,
                algorithm: req.algorithm,
                target_root: req.target_root.clone(),
                volume_serial: 0x1234,
                total_entries: req.relative_paths.len(),
                succeeded_count: req.relative_paths.len(),
                skipped_count: 0,
                failed_count: 0,
                before_physical_bytes: 2_500_000,
                after_physical_bytes: 5_000_000,
                used_compact_fallback: false,
                entries,
                warnings: Vec::new(),
            })
        },
        |_| {},
    )
    .expect("retry undo pass");

    assert_eq!(retried_paths, vec![r"bin\app.exe".to_string()]);
    assert!(!second_undo.already_undone);
    assert_eq!(second_undo.decompressed_count, 1);
    assert_eq!(second_undo.failed_count, 0);
    assert_eq!(second_undo.remaining_undoable_count, 0);
    assert_eq!(second_undo.counts.undoable_compressed, 0);
    assert_eq!(second_undo.counts.undo_failed, 0);
    assert_eq!(second_undo.counts.undone, 2);
    assert_eq!(second_undo.batch.status, WofBatchStatus::Undone);
    assert!(second_undo.batch.undone_at_ms.is_some());
    assert_eq!(store.summary().unwrap().active_undoable_batches, 0);

    // Pass 3: Now that all entries are `undone`, subsequent undo is an idempotent no-op.
    let third_undo = run_wof_undo_session(
        &mut store,
        "batch-lock-retry",
        true,
        None,
        |_| Some(100_000_000),
        |_, _, _| unreachable!("already undone batch must not dispatch"),
        |_| {},
    )
    .expect("idempotent third undo");
    assert!(third_undo.already_undone);
    assert_eq!(third_undo.decompressed_count, 0);
}
