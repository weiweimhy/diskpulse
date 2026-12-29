use std::collections::HashSet;
use std::str::FromStr;

use core_actions::{
    generate_im_archive_batch_id, generate_relocation_record_id, init_junction_schema,
    init_wof_ledger_schema, ActionError, AuditActionType, AuditLogFilter, AuditLogStore,
    ImArchiveAppKind, ImArchiveBatchFilter, ImArchiveBatchStatus, ImArchiveEntryRecord,
    ImArchiveEntryStatus, ImArchiveLedgerStore, ImArchiveMediaCategory, ImArchiveRestoreUpdate,
    NewAuditLog, NewImArchiveBatch, NewRelocationRecord, RelocationCompletion, RelocationFilter,
    RelocationKind, RelocationLedgerStore, RelocationStatus,
};

fn temp_db_path(label: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "diskpulse-e51a-{label}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    dir.join("diskpulse.db")
}

#[test]
fn audit_action_type_v17_variants_roundtrip_str_json_and_sqlite() {
    let cases = [
        (AuditActionType::OneDriveDehydrate, "onedrive_dehydrate"),
        (
            AuditActionType::KnownFolderRedirect,
            "known_folder_redirect",
        ),
        (AuditActionType::ConfigRelocate, "config_relocate"),
        (AuditActionType::ImColdArchive, "im_cold_archive"),
        (AuditActionType::ImColdRestore, "im_cold_restore"),
        (
            AuditActionType::VersionFamilyQuarantine,
            "version_family_quarantine",
        ),
        (AuditActionType::MsixNativeMove, "msix_native_move"),
        (AuditActionType::RelocationRollback, "relocation_rollback"),
    ];

    let mut store = AuditLogStore::open_in_memory().unwrap();
    for (idx, (variant, expected_str)) in cases.iter().enumerate() {
        assert_eq!(variant.as_str(), *expected_str);
        assert_eq!(AuditActionType::from_str(expected_str).unwrap(), *variant);

        let serialized = serde_json::to_string(variant).unwrap();
        assert_eq!(serialized, format!("\"{expected_str}\""));
        let deserialized: AuditActionType = serde_json::from_str(&serialized).unwrap();
        assert_eq!(deserialized, *variant);

        let appended = store
            .append(
                &NewAuditLog::success(
                    variant.clone(),
                    format!(r"C:\Target\{idx}"),
                    format!("detail-{expected_str}"),
                    0,
                )
                .with_created_at(1_700_000_000_000 + idx as i64),
            )
            .unwrap();
        assert_eq!(appended.action_type, *variant);
    }

    // Legacy alias tolerance for OneDriveDehydrate
    assert_eq!(
        AuditActionType::from_str("one_drive_dehydrate").unwrap(),
        AuditActionType::OneDriveDehydrate
    );
    let aliased: AuditActionType = serde_json::from_str("\"one_drive_dehydrate\"").unwrap();
    assert_eq!(aliased, AuditActionType::OneDriveDehydrate);

    assert_eq!(store.count().unwrap(), cases.len() as u64);
    let filtered = store
        .list(&AuditLogFilter {
            action_type: Some(AuditActionType::OneDriveDehydrate),
            ..Default::default()
        })
        .unwrap();
    assert_eq!(filtered.len(), 1);
    assert_eq!(filtered[0].action_type, AuditActionType::OneDriveDehydrate);
}

#[test]
fn v17_ledgers_coexist_with_existing_schemas_in_shared_diskpulse_db() {
    let db_path = temp_db_path("shared-db");
    let reloc_store = RelocationLedgerStore::open(&db_path).unwrap();
    init_junction_schema(reloc_store.connection()).unwrap();
    init_wof_ledger_schema(reloc_store.connection()).unwrap();
    let im_store = ImArchiveLedgerStore::open(&db_path).unwrap();

    // Verify all 3 new tables and their indexes exist in sqlite_master.
    let tables: HashSet<String> = im_store
        .connection()
        .prepare("SELECT name FROM sqlite_master WHERE type = 'table'")
        .unwrap()
        .query_map([], |r| r.get::<_, String>(0))
        .unwrap()
        .map(|r| r.unwrap())
        .collect();
    for expected in [
        "audit_logs",
        "junction_ledger",
        "wof_compression_batches",
        "wof_compression_entries",
        "relocation_records",
        "im_archive_batches",
        "im_archive_entries",
    ] {
        assert!(
            tables.contains(expected),
            "missing table '{expected}' in shared diskpulse.db"
        );
    }

    let indexes: HashSet<String> = im_store
        .connection()
        .prepare("SELECT name FROM sqlite_master WHERE type = 'index'")
        .unwrap()
        .query_map([], |r| r.get::<_, String>(0))
        .unwrap()
        .map(|r| r.unwrap())
        .collect();
    for expected_idx in [
        "idx_relocation_records_kind_updated",
        "idx_im_archive_batches_created",
        "idx_im_archive_entries_status",
    ] {
        assert!(
            indexes.contains(expected_idx),
            "missing index '{expected_idx}' in shared diskpulse.db"
        );
    }

    let _ = std::fs::remove_dir_all(db_path.parent().unwrap());
}

#[test]
fn relocation_ledger_lifecycle_same_tx_audit_rollback_and_crash_recovery() {
    let db_path = temp_db_path("reloc-lifecycle");
    let mut store = RelocationLedgerStore::open(&db_path).unwrap();

    // Invalid before_state_json must fail closed before mutating DB or audit_logs.
    let bad_err = store
        .begin_record(&NewRelocationRecord {
            record_id: "reloc-bad-json".to_string(),
            relocation_kind: RelocationKind::ConfigRelocate,
            adapter_id: "cfg:pnpm".to_string(),
            display_name: "pnpm store".to_string(),
            source_path: r"C:\Users\Dev\AppData\Local\pnpm\store".to_string(),
            target_path: r"D:\DevCache\pnpm-store".to_string(),
            reversible: true,
            before_state_json: "{not valid json".to_string(),
            config_backup_path: None,
            note: None,
            created_at_ms: Some(1_700_000_001_000),
        })
        .unwrap_err();
    assert!(matches!(bad_err, ActionError::CorruptedData { .. }));
    assert_eq!(store.summary().unwrap().total_records, 0);

    // 1. Begin KnownFolder record -> running + same-tx audit_logs row.
    let kf_id = generate_relocation_record_id();
    let (kf_rec, kf_start_audit) = store
        .begin_record(&NewRelocationRecord {
            record_id: kf_id.clone(),
            relocation_kind: RelocationKind::KnownFolder,
            adapter_id: "kf:downloads".to_string(),
            display_name: "下载 (Downloads)".to_string(),
            source_path: r"C:\Users\Dev\Downloads".to_string(),
            target_path: r"D:\UserData\Downloads".to_string(),
            reversible: true,
            before_state_json:
                r#"{"folder_id":"downloads","previous_path":"C:\\Users\\Dev\\Downloads"}"#
                    .to_string(),
            config_backup_path: None,
            note: None,
            created_at_ms: Some(1_700_000_010_000),
        })
        .unwrap();
    assert_eq!(kf_rec.status, RelocationStatus::Running);
    assert_eq!(
        kf_start_audit.action_type,
        AuditActionType::KnownFolderRedirect
    );
    assert_eq!(kf_start_audit.reclaimed, 0);

    // Progress update while running
    let kf_prog = store
        .update_running_progress(
            &kf_id,
            512 * 1024 * 1024,
            42,
            None,
            Some("copying verified"),
            Some(1_700_000_011_000),
        )
        .unwrap();
    assert_eq!(kf_prog.moved_bytes, 512 * 1024 * 1024);
    assert_eq!(kf_prog.file_count, 42);

    // Settle to active + same-tx audit
    let (kf_done, kf_done_audit) = store
        .finish_record(
            &kf_id,
            &RelocationCompletion {
                status: RelocationStatus::Active,
                moved_bytes: 1024 * 1024 * 1024,
                file_count: 84,
                after_state_json: Some(
                    r#"{"folder_id":"downloads","current_path":"D:\\UserData\\Downloads"}"#
                        .to_string(),
                ),
                config_backup_path: None,
                note: Some("redirected cleanly".to_string()),
                reclaimed_audit_bytes: 1024 * 1024 * 1024,
                updated_at_ms: Some(1_700_000_012_000),
            },
        )
        .unwrap();
    assert_eq!(kf_done.status, RelocationStatus::Active);
    assert!(kf_done.can_rollback());
    assert_eq!(
        kf_done_audit.action_type,
        AuditActionType::KnownFolderRedirect
    );
    assert_eq!(kf_done_audit.reclaimed, 1024 * 1024 * 1024);

    // 2. Begin two more running records to test startup crash recovery with active exclusion.
    let stale_id = "reloc-stale-crashed".to_string();
    store
        .begin_record(&NewRelocationRecord {
            record_id: stale_id.clone(),
            relocation_kind: RelocationKind::ConfigRelocate,
            adapter_id: "cfg:ollama".to_string(),
            display_name: "Ollama Models".to_string(),
            source_path: r"C:\Users\Dev\.ollama\models".to_string(),
            target_path: r"D:\Models\ollama".to_string(),
            reversible: true,
            before_state_json: r#"{"env":{"OLLAMA_MODELS":null}}"#.to_string(),
            config_backup_path: Some("config_backups/reloc-stale-crashed/".to_string()),
            note: None,
            created_at_ms: Some(1_700_000_020_000),
        })
        .unwrap();

    let live_id = "reloc-live-active".to_string();
    store
        .begin_record(&NewRelocationRecord {
            record_id: live_id.clone(),
            relocation_kind: RelocationKind::MsixMove,
            adapter_id: "msix:Contoso.App_1234".to_string(),
            display_name: "Contoso Store App".to_string(),
            source_path: r"C:\Program Files\WindowsApps\Contoso.App".to_string(),
            target_path: r"D:\WindowsApps\Contoso.App".to_string(),
            reversible: true,
            before_state_json: r#"{"volume":"C:"}"#.to_string(),
            config_backup_path: None,
            note: None,
            created_at_ms: Some(1_700_000_030_000),
        })
        .unwrap();

    // Crash recovery with `live_id` protected in active set -> only `stale_id` becomes `interrupted`.
    let active_set: HashSet<String> = [live_id.clone()].into_iter().collect();
    let recovered = store
        .mark_stale_running_as_interrupted(&active_set, Some(1_700_000_040_000))
        .unwrap();
    assert_eq!(recovered.len(), 1);
    assert_eq!(recovered[0].record_id, stale_id);
    assert_eq!(recovered[0].status, RelocationStatus::Interrupted);
    assert!(recovered[0].can_rollback());
    assert_eq!(
        store.get_record(&live_id).unwrap().unwrap().status,
        RelocationStatus::Running
    );

    // Interrupted record can be rolled back cleanly -> rolled_back + RelocationRollback audit.
    let (rolled, rb_audit) = store
        .mark_rolled_back(
            &stale_id,
            Some("restored backup after crash"),
            Some(1_700_000_050_000),
        )
        .unwrap();
    assert_eq!(rolled.status, RelocationStatus::RolledBack);
    assert_eq!(rolled.rolled_back_at_ms, Some(1_700_000_050_000));
    assert!(!rolled.can_rollback());
    assert_eq!(rb_audit.action_type, AuditActionType::RelocationRollback);
    assert_eq!(rb_audit.reclaimed, 0);

    // Double rollback must be rejected with InvalidRelocationState.
    let double_rb = store
        .mark_rolled_back(&stale_id, None, Some(1_700_000_051_000))
        .unwrap_err();
    assert!(matches!(
        double_rb,
        ActionError::InvalidRelocationState { .. }
    ));

    // Running record cannot be rolled back directly.
    let running_rb = store
        .mark_rolled_back(&live_id, None, Some(1_700_000_052_000))
        .unwrap_err();
    assert!(matches!(
        running_rb,
        ActionError::InvalidRelocationState { .. }
    ));

    // Filtering, pagination, and summary verification
    let summary = store.summary().unwrap();
    assert_eq!(summary.total_records, 3);
    assert_eq!(summary.active_records, 1);
    assert_eq!(summary.rolled_back_records, 1);
    assert_eq!(summary.interrupted_records, 0);
    assert_eq!(summary.total_moved_bytes, 1024 * 1024 * 1024);

    let kf_only = store
        .list_records(&RelocationFilter {
            relocation_kind: Some(RelocationKind::KnownFolder),
            ..Default::default()
        })
        .unwrap();
    assert_eq!(kf_only.len(), 1);
    assert_eq!(kf_only[0].record_id, kf_id);
    assert_eq!(
        store
            .count_filtered(&RelocationFilter {
                status: Some(RelocationStatus::RolledBack),
                ..Default::default()
            })
            .unwrap(),
        1
    );

    // Audit log store shares the same DB and has all same-tx rows persisted.
    let audit_store = AuditLogStore::open(&db_path).unwrap();
    let rollback_audits = audit_store
        .list(&AuditLogFilter {
            action_type: Some(AuditActionType::RelocationRollback),
            ..Default::default()
        })
        .unwrap();
    assert_eq!(rollback_audits.len(), 1);

    let _ = std::fs::remove_dir_all(db_path.parent().unwrap());
}

#[test]
fn im_archive_ledger_lifecycle_restore_conflict_guards_and_crash_recovery() {
    let db_path = temp_db_path("im-archive-lifecycle");
    let mut store = ImArchiveLedgerStore::open(&db_path).unwrap();

    // 1. Begin WeChat v3 batch -> running + same-tx im_cold_archive audit.
    let batch_id = generate_im_archive_batch_id();
    let (batch, start_audit) = store
        .begin_batch(&NewImArchiveBatch {
            batch_id: batch_id.clone(),
            app_kind: ImArchiveAppKind::WechatV3,
            account_label: "wxid_a1b2****".to_string(),
            source_root: r"C:\Users\Dev\Documents\WeChat Files\wxid_demo".to_string(),
            archive_root: format!(r"D:\DiskPulseArchive\wechat_v3\a1b2c3d4\{batch_id}"),
            min_age_days: 90,
            total_files: 3,
            manifest_path: format!(
                r"D:\DiskPulseArchive\wechat_v3\a1b2c3d4\{batch_id}\manifest.json"
            ),
            created_at_ms: Some(1_700_001_000_000),
        })
        .unwrap();
    assert_eq!(batch.status, ImArchiveBatchStatus::Running);
    assert_eq!(start_audit.action_type, AuditActionType::ImColdArchive);
    assert_eq!(start_audit.reclaimed, 0);

    // 2. Commit sub-batch with 2 archived + 1 failed entry.
    let after_sub = store
        .commit_archive_sub_batch(
            &batch_id,
            &[
                ImArchiveEntryRecord {
                    batch_id: batch_id.clone(),
                    rel_path: r"FileStorage\Video\2025-01\clip01.mp4".to_string(),
                    media_category: ImArchiveMediaCategory::Video,
                    orig_full_path: r"C:\Users\Dev\Documents\WeChat Files\wxid_demo\FileStorage\Video\2025-01\clip01.mp4".to_string(),
                    archive_full_path: format!(r"D:\DiskPulseArchive\wechat_v3\a1b2c3d4\{batch_id}\FileStorage\Video\2025-01\clip01.mp4"),
                    file_size: 20_000_000,
                    physical_bytes: 20_000_768,
                    mtime_ms: 1_736_000_000_000,
                    sha256: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_string(),
                    status: ImArchiveEntryStatus::Archived,
                    error_note: None,
                },
                ImArchiveEntryRecord {
                    batch_id: batch_id.clone(),
                    rel_path: r"FileStorage\File\2025-01\deck.pptx".to_string(),
                    media_category: ImArchiveMediaCategory::File,
                    orig_full_path: r"C:\Users\Dev\Documents\WeChat Files\wxid_demo\FileStorage\File\2025-01\deck.pptx".to_string(),
                    archive_full_path: format!(r"D:\DiskPulseArchive\wechat_v3\a1b2c3d4\{batch_id}\FileStorage\File\2025-01\deck.pptx"),
                    file_size: 5_000_000,
                    physical_bytes: 5_001_216,
                    mtime_ms: 1_736_100_000_000,
                    sha256: "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb".to_string(),
                    status: ImArchiveEntryStatus::Archived,
                    error_note: None,
                },
                ImArchiveEntryRecord {
                    batch_id: batch_id.clone(),
                    rel_path: r"FileStorage\Video\2025-01\locked.mp4".to_string(),
                    media_category: ImArchiveMediaCategory::Video,
                    orig_full_path: r"C:\Users\Dev\Documents\WeChat Files\wxid_demo\FileStorage\Video\2025-01\locked.mp4".to_string(),
                    archive_full_path: format!(r"D:\DiskPulseArchive\wechat_v3\a1b2c3d4\{batch_id}\FileStorage\Video\2025-01\locked.mp4"),
                    file_size: 10_000_000,
                    physical_bytes: 10_000_000,
                    mtime_ms: 1_736_200_000_000,
                    sha256: String::new(),
                    status: ImArchiveEntryStatus::Failed,
                    error_note: Some("file locked".to_string()),
                },
            ],
            Some(1_700_001_005_000),
        )
        .unwrap();
    assert_eq!(after_sub.archived_files, 2);
    assert_eq!(after_sub.failed_files, 1);
    assert_eq!(after_sub.archived_bytes, 25_001_984);

    // 3. Finish batch -> `partial` because 1 file failed.
    let (finished, finish_audit) = store
        .finish_batch(&batch_id, false, Some(1_700_001_010_000))
        .unwrap();
    assert_eq!(finished.status, ImArchiveBatchStatus::Partial);
    assert_eq!(finish_audit.action_type, AuditActionType::ImColdArchive);
    assert_eq!(finish_audit.reclaimed, 25_001_984);

    // 4. First restore pass: 1 restored, 1 conflict skipped -> `partial_restored`.
    let counts1 = store
        .commit_restore_sub_batch(
            &batch_id,
            &[
                ImArchiveRestoreUpdate {
                    rel_path: r"FileStorage\Video\2025-01\clip01.mp4".to_string(),
                    status: ImArchiveEntryStatus::Restored,
                    error_note: None,
                },
                ImArchiveRestoreUpdate {
                    rel_path: r"FileStorage\File\2025-01\deck.pptx".to_string(),
                    status: ImArchiveEntryStatus::RestoreSkippedConflict,
                    error_note: Some("destination path already exists".to_string()),
                },
                // Attempt to mutate a `failed` archive entry must be ignored by SQL guard.
                ImArchiveRestoreUpdate {
                    rel_path: r"FileStorage\Video\2025-01\locked.mp4".to_string(),
                    status: ImArchiveEntryStatus::Restored,
                    error_note: None,
                },
            ],
            Some(1_700_001_020_000),
        )
        .unwrap();
    assert_eq!(counts1.restored, 1);
    assert_eq!(counts1.restore_skipped_conflict, 1);
    assert_eq!(counts1.failed, 1);
    assert_eq!(counts1.restorable_files, 1);
    assert_eq!(counts1.restorable_bytes, 5_000_000);

    let (partial_restored, _, restore_audit1) = store
        .finalize_restore_batch(&batch_id, false, 1, 1, 0, Some(1_700_001_021_000))
        .unwrap();
    assert_eq!(
        partial_restored.status,
        ImArchiveBatchStatus::PartialRestored
    );
    assert_eq!(restore_audit1.action_type, AuditActionType::ImColdRestore);
    assert_eq!(restore_audit1.reclaimed, 0);

    // 5. Second restore pass after user resolves conflict -> `restored`.
    let counts2 = store
        .commit_restore_sub_batch(
            &batch_id,
            &[ImArchiveRestoreUpdate {
                rel_path: r"FileStorage\File\2025-01\deck.pptx".to_string(),
                status: ImArchiveEntryStatus::Restored,
                error_note: None,
            }],
            Some(1_700_001_030_000),
        )
        .unwrap();
    assert_eq!(counts2.restored, 2);
    assert_eq!(counts2.restorable_files, 0);
    let (fully_restored, _, _) = store
        .finalize_restore_batch(&batch_id, false, 1, 0, 0, Some(1_700_001_031_000))
        .unwrap();
    assert_eq!(fully_restored.status, ImArchiveBatchStatus::Restored);

    // 6. Startup crash recovery on a stale `running` NTQQ batch with 1 committed entry.
    let stale_batch_id = "imarc-crashed-ntqq".to_string();
    store
        .begin_batch(&NewImArchiveBatch {
            batch_id: stale_batch_id.clone(),
            app_kind: ImArchiveAppKind::Ntqq,
            account_label: "1234****89".to_string(),
            source_root: r"C:\Users\Dev\Documents\Tencent Files\123456789".to_string(),
            archive_root: r"D:\DiskPulseArchive\ntqq\deadbeef\imarc-crashed-ntqq".to_string(),
            min_age_days: 180,
            total_files: 5,
            manifest_path: r"D:\DiskPulseArchive\ntqq\deadbeef\imarc-crashed-ntqq\manifest.json"
                .to_string(),
            created_at_ms: Some(1_700_001_040_000),
        })
        .unwrap();
    store
        .commit_archive_sub_batch(
            &stale_batch_id,
            &[ImArchiveEntryRecord {
                batch_id: stale_batch_id.clone(),
                rel_path: r"nt_qq\nt_data\Video\2024-06\v1.mp4".to_string(),
                media_category: ImArchiveMediaCategory::Video,
                orig_full_path: r"C:\Users\Dev\Documents\Tencent Files\123456789\nt_qq\nt_data\Video\2024-06\v1.mp4".to_string(),
                archive_full_path: r"D:\DiskPulseArchive\ntqq\deadbeef\imarc-crashed-ntqq\nt_qq\nt_data\Video\2024-06\v1.mp4".to_string(),
                file_size: 4_000_000,
                physical_bytes: 4_001_792,
                mtime_ms: 1_718_000_000_000,
                sha256: "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc".to_string(),
                status: ImArchiveEntryStatus::Archived,
                error_note: None,
            }],
            Some(1_700_001_041_000),
        )
        .unwrap();

    let recovered = store
        .mark_stale_running_as_interrupted(&HashSet::new(), Some(1_700_001_050_000))
        .unwrap();
    assert_eq!(recovered.len(), 1);
    assert_eq!(recovered[0].batch_id, stale_batch_id);
    assert_eq!(recovered[0].status, ImArchiveBatchStatus::Interrupted);
    assert_eq!(recovered[0].archived_files, 1);
    assert_eq!(recovered[0].archived_bytes, 4_001_792);

    // Already-committed entry in interrupted batch remains restorable.
    let entries = store
        .list_entries(&stale_batch_id, Some(ImArchiveEntryStatus::Archived))
        .unwrap();
    assert_eq!(entries.len(), 1);

    let summary = store.summary().unwrap();
    assert_eq!(summary.total_batches, 2);
    assert_eq!(summary.interrupted_batches, 1);
    assert_eq!(summary.restored_batches, 1);
    assert_eq!(summary.restorable_batches, 1);
    assert_eq!(summary.total_archived_files, 3);
    assert_eq!(summary.total_restored_files, 2);

    let ntqq_only = store
        .list_batches(&ImArchiveBatchFilter {
            app_kind: Some(ImArchiveAppKind::Ntqq),
            ..Default::default()
        })
        .unwrap();
    assert_eq!(ntqq_only.len(), 1);
    assert_eq!(ntqq_only[0].0.batch_id, stale_batch_id);
    assert_eq!(ntqq_only[0].1.restorable_files, 1);

    // Verify FK ON DELETE CASCADE cleans up child entries if a batch row is deleted.
    store
        .connection()
        .execute(
            "DELETE FROM im_archive_batches WHERE batch_id = ?1",
            [&stale_batch_id],
        )
        .unwrap();
    assert!(store
        .list_entries(&stale_batch_id, None)
        .unwrap()
        .is_empty());

    let _ = std::fs::remove_dir_all(db_path.parent().unwrap());
}
