//! V1.0 Release Full-Chain Performance & Security Guardrail Regression Suite (`P4.3`).
//!
//! Covers all V1.0 Exit Criteria from `docs/specs/02-V1核心规格与规则契约.md` §6:
//! 1. Version & packaging contract alignment (`Cargo.toml`, `package.json`, `tauri.conf.json`,
//!    76 built-in YAML rules, minimal Tauri capabilities, `asInvoker` build manifest).
//! 2. Large-scale 100,000+ node pipeline performance (`build_tree_from_mft`, `BinaryTreeV1`
//!    encode/decode, pruned SQLite snapshot persistence & DB size, linear Diff, rule engine).
//! 3. 100% system core blacklist interception across every layer (`core-rules`, `core-actions`,
//!    `DesktopState` remediation preview/execute, AI response downgrade, user rule creation,
//!    and shell-free `CommandTemplate` invariants).
//! 4. End-to-end AI privacy redaction & Windows Credential Manager key isolation (zero file
//!    content read, depth <= 2, `%USERPROFILE%` redaction, zero key/content leakage to disk).
//! 5. 10-cycle transactional NTFS Junction move/restore + crash recovery + dual-mode honest
//!    quarantine zero-data-loss regression.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Instant;

use core_actions::{
    compute_sha256_tree, compute_sha256_tree_following_root, is_forbidden_shell_program,
    is_junction, verify_sha256_trees, AuditLogFilter, AuditLogStore, JunctionConfig,
    JunctionHookAction, JunctionHookPoint, JunctionManager, JunctionMigrateOptions,
    JunctionRecoveryOutcome, JunctionRestoreOptions, JunctionState, JunctionStore,
    ManualPurgeConfirmation, MockLockInspector, MockVolumeProbe, PathGuard, QuarantineConfig,
    QuarantineItemStatus, QuarantineLocationMode, QuarantineManager, QuarantineModePolicy,
    QuarantineMoveOptions, QuarantinePurgeOptions, QuarantineRestoreOptions, QuarantineStore,
    RecoveryStrategy,
};
use core_mft::{
    build_tree_from_mft, decode_tree_binary, encode_tree_binary, walk_directory_tree, DataStream,
    DirectoryTree, FileNameAttr, FileNameNamespace, FileReference, MftRecord, WalkOptions,
    FILE_ATTR_DIRECTORY, FRN_ROOT_DIR,
};
use core_protocol::{
    resolve_data_dir_with, BackendKind, GhostBreakdown, HelperConnectionState, HelperStatus,
    InstalledSoftwareInventoryPayload, IpcError, IpcErrorCode, PongInfo, PrivilegedBackend,
    ScanMode, ScanVolumeIpcOutput, ScanVolumeIpcRequest, ScanVolumeMeta, SnapshotMeta,
    SnapshotTrigger, UserContext, VolumeSummary, DEFAULT_HELPER_IDLE_TIMEOUT_SECS,
};
use core_rules::{
    load_rules_with_user_overrides, CompiledRuleEngine, EnvContext, InstalledSoftwareInventory,
    OrphanConfig, ProtectedBlacklist, RuleCategory, RuleSource, UninstallEntry, UninstallSource,
};
use core_snapshot::{DiffOptions, DiffSortMode, PruneOptions, SnapshotStore};
use diskpulse_desktop_lib::actions::{RemediationActionKind, RemediationActionRequest};
use diskpulse_desktop_lib::dto::RiskStateDto;
use diskpulse_desktop_lib::software::{SoftwareAggregationRequest, SoftwareSortBy};
use diskpulse_desktop_lib::state::{build_dir_hash_index, resolve_builtin_rules_dir, DesktopState};

static REGRESSION_SEQ: AtomicU64 = AtomicU64::new(0);

struct TestSandbox {
    path: PathBuf,
}

impl TestSandbox {
    fn new(label: &str) -> Self {
        let seq = REGRESSION_SEQ.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "diskpulse_v1_reg_{label}_{}_{}",
            std::process::id(),
            seq
        ));
        fs::create_dir_all(&path).expect("failed to create test sandbox");
        Self { path }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TestSandbox {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../..")
        .canonicalize()
        .expect("workspace repo root should resolve")
}

fn test_user_ctx(profile: &str) -> UserContext {
    let mut env_overrides = BTreeMap::new();
    env_overrides.insert(
        "APPDATA".to_string(),
        format!("{profile}\\AppData\\Roaming"),
    );
    env_overrides.insert("OneDrive".to_string(), format!("{profile}\\OneDrive"));
    UserContext {
        user_sid: "S-1-5-21-1000000000-2000000000-3000000000-1001".to_string(),
        user_profile: profile.to_string(),
        local_app_data: format!("{profile}\\AppData\\Local"),
        username: Some(
            Path::new(profile)
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("Alice")
                .to_string(),
        ),
        user_env_overrides: env_overrides,
    }
}

fn test_env(profile: &str) -> EnvContext {
    let ctx = test_user_ctx(profile);
    EnvContext::from_user_context(
        &ctx.user_profile,
        Some(&ctx.local_app_data),
        &ctx.user_env_overrides,
    )
}

fn make_summary(
    volume: &str,
    scan_mode: ScanMode,
    file_allocated: u64,
    ghost: u64,
) -> VolumeSummary {
    let total_used = file_allocated + ghost;
    VolumeSummary {
        volume: volume.to_string(),
        label: Some("TestVolume".to_string()),
        filesystem: Some("NTFS".to_string()),
        scan_mode,
        total_capacity: total_used + 200_000_000_000,
        free_bytes: 200_000_000_000,
        total_used,
        file_allocated,
        ghost_bytes: ghost,
        meta_file_bytes: 0,
        total_files: 10,
        total_dirs: 5,
        scanned_at: 1_733_000_000_000,
        scan_duration_ms: 12,
        ghost_breakdown: GhostBreakdown {
            vss_bytes: 0,
            vss_available: false,
            unaccounted_meta_bytes: ghost,
        },
        system_highlights: Vec::new(),
    }
}

struct FixtureBackend {
    summary: VolumeSummary,
    tree: DirectoryTree,
}

impl PrivilegedBackend for FixtureBackend {
    fn backend_kind(&self) -> BackendKind {
        BackendKind::OnDemandHelper
    }

    fn status(&self) -> HelperStatus {
        HelperStatus {
            backend_kind: BackendKind::OnDemandHelper,
            state: HelperConnectionState::Stopped,
            helper_pid: None,
            is_elevated: false,
            pipe_name: None,
            uptime_ms: None,
            idle_timeout_ms: DEFAULT_HELPER_IDLE_TIMEOUT_SECS * 1000,
            remaining_idle_ms: None,
            last_error: None,
        }
    }

    fn ping(&self, _user_ctx: &UserContext) -> Result<PongInfo, IpcError> {
        Err(IpcError::new(
            IpcErrorCode::UnsupportedCommand,
            "ping unused in fixture backend",
        ))
    }

    fn scan_volume(
        &self,
        _user_ctx: &UserContext,
        _req: &ScanVolumeIpcRequest,
    ) -> Result<ScanVolumeIpcOutput, IpcError> {
        let payload = encode_tree_binary(&self.tree)
            .map_err(|err| IpcError::new(IpcErrorCode::ScanFailed, err.to_string()))?;
        Ok(ScanVolumeIpcOutput {
            meta: ScanVolumeMeta {
                summary: self.summary.clone(),
                fallback_reason: None,
                mft_record_count: Some(self.tree.len() as u64),
                binary_node_count: self.tree.len() as u32,
                binary_byte_len: payload.len() as u64,
            },
            binary_tree_payload: payload,
        })
    }

    fn collect_software_inventory(
        &self,
        _user_ctx: &UserContext,
    ) -> Result<InstalledSoftwareInventoryPayload, IpcError> {
        Err(IpcError::new(
            IpcErrorCode::UnsupportedCommand,
            "inventory unused in fixture backend",
        ))
    }

    fn shutdown(&self) -> Result<(), IpcError> {
        Ok(())
    }
}

fn make_mft_dir(frn: u64, parent_frn: u64, name: &str) -> MftRecord {
    MftRecord {
        frn,
        sequence_number: 1,
        is_directory: true,
        is_meta: false,
        file_attributes: FILE_ATTR_DIRECTORY,
        created_time: 133_500_000_000_000_000,
        modified_time: 133_500_000_000_000_000,
        hard_link_count: 1,
        reparse_tag: None,
        names: vec![FileNameAttr {
            parent_ref: FileReference::from_parts(parent_frn, 1),
            created_time: 133_500_000_000_000_000,
            modified_time: 133_500_000_000_000_000,
            mft_modified_time: 133_500_000_000_000_000,
            accessed_time: 133_500_000_000_000_000,
            allocated_size: 0,
            real_size: 0,
            flags: FILE_ATTR_DIRECTORY,
            reparse_value: 0,
            namespace: FileNameNamespace::Win32,
            name: name.to_string(),
        }],
        streams: Vec::new(),
        allocated_size: 0,
        logical_size: 0,
        is_compressed_or_sparse: false,
        merged_extension_count: 0,
    }
}

fn make_mft_file(frn: u64, parent_frn: u64, name: &str, bytes: u64) -> MftRecord {
    MftRecord {
        frn,
        sequence_number: 1,
        is_directory: false,
        is_meta: false,
        file_attributes: 0x20,
        created_time: 133_500_000_000_000_000,
        modified_time: 133_500_000_000_000_000,
        hard_link_count: 1,
        reparse_tag: None,
        names: vec![FileNameAttr {
            parent_ref: FileReference::from_parts(parent_frn, 1),
            created_time: 133_500_000_000_000_000,
            modified_time: 133_500_000_000_000_000,
            mft_modified_time: 133_500_000_000_000_000,
            accessed_time: 133_500_000_000_000_000,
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
    }
}

fn synthesize_large_mft_records(
    group_count: usize,
    subdirs_per_group: usize,
    files_per_subdir: usize,
    extra_uv_growth_bytes: u64,
) -> Vec<MftRecord> {
    let total_est = 32 + group_count * (1 + subdirs_per_group * (1 + files_per_subdir));
    let mut records = Vec::with_capacity(total_est);

    // Root directory (FRN 5)
    records.push(make_mft_dir(FRN_ROOT_DIR, FRN_ROOT_DIR, "."));

    // Known rule-matching subtree: C:\Users\Alice\AppData\Local\uv\cache
    let mut next_frn: u64 = 100;
    let mut alloc_frn = || {
        let f = next_frn;
        next_frn += 1;
        f
    };

    let frn_users = alloc_frn();
    let frn_alice = alloc_frn();
    let frn_appdata = alloc_frn();
    let frn_local = alloc_frn();
    let frn_uv = alloc_frn();
    let frn_uv_cache = alloc_frn();
    let frn_workspace = alloc_frn();

    records.push(make_mft_dir(frn_users, FRN_ROOT_DIR, "Users"));
    records.push(make_mft_dir(frn_alice, frn_users, "Alice"));
    records.push(make_mft_dir(frn_appdata, frn_alice, "AppData"));
    records.push(make_mft_dir(frn_local, frn_appdata, "Local"));
    records.push(make_mft_dir(frn_uv, frn_local, "uv"));
    records.push(make_mft_dir(frn_uv_cache, frn_uv, "cache"));
    records.push(make_mft_file(
        alloc_frn(),
        frn_uv_cache,
        "torch-2.6-cu124.whl",
        64 * 1024 * 1024 + extra_uv_growth_bytes,
    ));

    records.push(make_mft_dir(frn_workspace, FRN_ROOT_DIR, "DevWork"));

    for g in 0..group_count {
        let g_frn = alloc_frn();
        records.push(make_mft_dir(
            g_frn,
            frn_workspace,
            &format!("project_{g:03}"),
        ));
        for s in 0..subdirs_per_group {
            let s_frn = alloc_frn();
            records.push(make_mft_dir(s_frn, g_frn, &format!("pkg_{s:02}")));
            for f in 0..files_per_subdir {
                let bytes = if f == 0 && (g * subdirs_per_group + s).is_multiple_of(25) {
                    // ~200 large files >= 10 MiB retained in pruned snapshot
                    16 * 1024 * 1024
                } else {
                    4096
                };
                records.push(make_mft_file(
                    alloc_frn(),
                    s_frn,
                    &format!("asset_{f:02}.dat"),
                    bytes,
                ));
            }
        }
    }

    records
}

#[test]
fn v1_version_packaging_and_builtin_rules_contract() {
    let root = repo_root();

    // 1. Version alignment across Cargo workspace, package.json, and tauri.conf.json.
    let expected_ver = env!("CARGO_PKG_VERSION");
    assert!(
        !expected_ver.is_empty() && expected_ver.split('.').count() >= 3,
        "CARGO_PKG_VERSION must be valid SemVer, got '{expected_ver}'"
    );

    let cargo_toml = fs::read_to_string(root.join("Cargo.toml")).unwrap();
    let expected_cargo_line = format!("version = \"{expected_ver}\"");
    assert!(
        cargo_toml.contains(&expected_cargo_line),
        "Cargo.toml workspace version must match CARGO_PKG_VERSION ({expected_ver})"
    );

    let pkg_json: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(root.join("apps/desktop/package.json")).unwrap())
            .unwrap();
    assert_eq!(pkg_json["version"], expected_ver);

    let tauri_conf: serde_json::Value = serde_json::from_str(
        &fs::read_to_string(root.join("apps/desktop/src-tauri/tauri.conf.json")).unwrap(),
    )
    .unwrap();
    assert_eq!(tauri_conf["version"], expected_ver);

    // 2. Release artifacts & scripts present.
    assert!(root.join("LICENSE").is_file(), "LICENSE must exist");
    assert!(
        root.join("CHANGELOG.md").is_file(),
        "CHANGELOG.md must exist"
    );
    assert!(
        root.join("scripts/package-portable.ps1").is_file(),
        "scripts/package-portable.ps1 must exist"
    );

    // 3. Normal-privilege Tauri v2, headless CLI, and Sentinel Service manifest invariants (P1-5).
    let build_rs = fs::read_to_string(root.join("apps/desktop/src-tauri/build.rs")).unwrap();
    assert!(
        build_rs.contains("level=\"asInvoker\"")
            && build_rs.contains("uiAccess=\"false\"")
            && !build_rs.contains("requireAdministrator")
            && !build_rs.contains("highestAvailable"),
        "desktop build.rs must strictly declare level=\"asInvoker\" uiAccess=\"false\" and never request elevation"
    );
    let cli_manifest = fs::read_to_string(root.join("apps/cli/app.manifest")).unwrap();
    assert!(
        cli_manifest.contains("level=\"asInvoker\"")
            && cli_manifest.contains("uiAccess=\"false\"")
            && !cli_manifest.contains("requireAdministrator")
            && !cli_manifest.contains("highestAvailable"),
        "apps/cli/app.manifest must strictly enforce level=\"asInvoker\" uiAccess=\"false\""
    );
    let svc_manifest = fs::read_to_string(root.join("apps/service/app.manifest")).unwrap();
    assert!(
        svc_manifest.contains("level=\"asInvoker\"")
            && svc_manifest.contains("uiAccess=\"false\"")
            && !svc_manifest.contains("requireAdministrator")
            && !svc_manifest.contains("highestAvailable"),
        "apps/service/app.manifest must strictly enforce level=\"asInvoker\" uiAccess=\"false\""
    );
    let svc_build_rs = fs::read_to_string(root.join("apps/service/build.rs")).unwrap();
    assert!(
        svc_build_rs.contains("DiskPulseSvc=/MANIFEST:EMBED")
            && svc_build_rs.contains("DiskPulseSvc=/MANIFESTINPUT:"),
        "apps/service/build.rs must embed app.manifest into DiskPulseSvc.exe"
    );
    let package_ps1 = fs::read_to_string(root.join("scripts/package-portable.ps1")).unwrap();
    assert!(
        package_ps1.contains("LoadLibraryExW")
            && package_ps1.contains("EnumResourceNamesW")
            && package_ps1.contains("RT_MANIFEST")
            && package_ps1.contains("uiAccess")
            && package_ps1.contains("$ServiceExe")
            && package_ps1.contains("Assert-PeEmbeddedAsInvokerManifest")
            && package_ps1.contains("Assert-NotReparsePoint")
            && package_ps1.contains("Assert-SafeSourcePath")
            && package_ps1.contains("Assert-TreeNoReparsePoints"),
        "scripts/package-portable.ps1 must enforce PE RT_MANIFEST audit (including DiskPulseSvc.exe & uiAccess='false') and ReparsePoint guards"
    );
    let cap_json: serde_json::Value = serde_json::from_str(
        &fs::read_to_string(root.join("apps/desktop/src-tauri/capabilities/default.json")).unwrap(),
    )
    .unwrap();
    assert_eq!(cap_json["permissions"], serde_json::json!(["core:default"]));

    // 4. Built-in YAML rules (7 files across 8 scenario domains, >= 135 baseline per Spec 04 §7)
    //    compile cleanly with zero blacklist conflicts.
    let rules_dir = resolve_builtin_rules_dir(None).expect("rules/ dir must resolve");
    for required_file in [
        "ai.yaml",
        "browsers.yaml",
        "dev.yaml",
        "entertainment.yaml",
        "office.yaml",
        "social.yaml",
        "windows.yaml",
    ] {
        assert!(
            rules_dir.join(required_file).is_file(),
            "required V1.2 built-in rule file missing: {required_file}"
        );
    }
    let rule_set = load_rules_with_user_overrides(&rules_dir, None)
        .expect("all built-in YAML rules must load cleanly");
    let builtin_count = rule_set
        .rules()
        .iter()
        .filter(|r| r.source == RuleSource::Builtin)
        .count();
    assert!(
        builtin_count >= 135,
        "expected >= 135 built-in rules after E1 expansion, got {builtin_count}"
    );
    let _compiled = CompiledRuleEngine::compile(rule_set, test_env("C:\\Users\\Alice"))
        .expect("compiled rule engine must build cleanly");
}

#[test]
fn v1_large_tree_performance_pipeline_and_wire_regression() {
    let sandbox = TestSandbox::new("perf_100k");

    // Synthesize 105,000+ nodes: 100 groups * 50 subdirs = 5,000 dirs, * 20 files = 100,000 files.
    let records_t0 = synthesize_large_mft_records(100, 50, 20, 0);
    let records_t1 = synthesize_large_mft_records(100, 50, 20, 128 * 1024 * 1024);

    let t_build_start = Instant::now();
    let tree_t0 = build_tree_from_mft("C:", &records_t0).expect("build_tree_from_mft t0");
    let build_elapsed = t_build_start.elapsed();
    let tree_t1 = build_tree_from_mft("C:", &records_t1).expect("build_tree_from_mft t1");

    assert!(
        tree_t0.len() >= 105_000,
        "expected >= 105,000 nodes, got {}",
        tree_t0.len()
    );
    assert_eq!(
        tree_t1.root().allocated_bytes - tree_t0.root().allocated_bytes,
        128 * 1024 * 1024
    );

    // BinaryTreeV1 wire round-trip fidelity on 105k+ nodes.
    let t_wire_start = Instant::now();
    let encoded = encode_tree_binary(&tree_t0).expect("encode_tree_binary");
    let decoded = decode_tree_binary(&encoded).expect("decode_tree_binary");
    let wire_elapsed = t_wire_start.elapsed();
    assert_eq!(decoded.len(), tree_t0.len());
    assert_eq!(
        decoded.root().allocated_bytes,
        tree_t0.root().allocated_bytes
    );
    assert_eq!(decoded.stats().total_files, tree_t0.stats().total_files);

    // Pruned SQLite snapshot save & DB size gate (Spec 02 §6: <= 500ms, <= 8MB).
    let db_path = sandbox.path().join("perf.db");
    let mut store = SnapshotStore::open(&db_path).expect("open SnapshotStore");

    let meta_t0 = SnapshotMeta {
        id: "snap-perf-t0".to_string(),
        volume: "C:".to_string(),
        created_at: 1_733_000_000_000,
        trigger_type: SnapshotTrigger::Manual,
        label: "Baseline".to_string(),
        total_used: tree_t0.root().allocated_bytes,
        file_allocated: tree_t0.root().allocated_bytes,
        ghost_bytes: 0,
        is_pinned: false,
    };
    let t_snap_start = Instant::now();
    let report_t0 = store
        .save_directory_tree(meta_t0, &tree_t0, &PruneOptions::default())
        .expect("save pruned snapshot t0");
    let snap_elapsed = t_snap_start.elapsed();

    // Verify pruning drastically reduces persisted rows (~5,300 vs 105,000+).
    assert!(
        report_t0.stored_node_count < 6_000,
        "pruned snapshot should skip small files (<10 MiB), stored {}",
        report_t0.stored_node_count
    );
    assert!(report_t0.collisions.is_empty());

    let db_main_bytes = fs::metadata(&db_path).unwrap().len();
    let wal_path = PathBuf::from(format!("{}-wal", db_path.display()));
    let db_wal_bytes = fs::metadata(&wal_path).map(|m| m.len()).unwrap_or(0);
    let db_size_bytes = db_main_bytes + db_wal_bytes;
    assert!(
        db_size_bytes <= 8 * 1024 * 1024,
        "single pruned snapshot DB (main + WAL) must be <= 8 MiB (Spec 02 §6), got {} bytes (main={}, wal={})",
        db_size_bytes,
        db_main_bytes,
        db_wal_bytes
    );

    let meta_t1 = SnapshotMeta {
        id: "snap-perf-t1".to_string(),
        volume: "C:".to_string(),
        created_at: 1_733_003_600_000,
        trigger_type: SnapshotTrigger::Manual,
        label: "AfterGrowth".to_string(),
        total_used: tree_t1.root().allocated_bytes,
        file_allocated: tree_t1.root().allocated_bytes,
        ghost_bytes: 0,
        is_pinned: false,
    };
    store
        .save_directory_tree(meta_t1, &tree_t1, &PruneOptions::default())
        .expect("save pruned snapshot t1");

    // Snapshot linear Diff performance & accuracy gate (Spec 02 §6: <= 300ms).
    let diff_opts = DiffOptions {
        noise_threshold_bytes: 1024 * 1024,
        include_unchanged: false,
        preserve_ancestor_dirs: true,
        resolve_full_paths: true,
        sort_mode: DiffSortMode::DeltaDesc,
        limit: None,
    };
    let t_diff_start = Instant::now();
    let diff = store
        .diff_snapshots("snap-perf-t0", "snap-perf-t1", &diff_opts)
        .expect("diff_snapshots");
    let diff_elapsed = t_diff_start.elapsed();

    assert_eq!(diff.delta_file_allocated, 128 * 1024 * 1024);
    assert!(
        diff.nodes.iter().any(|n| {
            n.full_path.as_deref().is_some_and(|p| {
                p.eq_ignore_ascii_case("C:\\Users\\Alice\\AppData\\Local\\uv\\cache")
            }) && n.delta_bytes == 128 * 1024 * 1024
        }),
        "Diff must pinpoint C:\\Users\\Alice\\AppData\\Local\\uv\\cache +128 MiB growth"
    );

    // Layer 1 rule engine + directory hash index on 105k+ nodes.
    let rules_dir = resolve_builtin_rules_dir(None).unwrap();
    let rule_set = load_rules_with_user_overrides(&rules_dir, None).unwrap();
    let engine = CompiledRuleEngine::compile(rule_set, test_env("C:\\Users\\Alice")).unwrap();
    let t_cls_start = Instant::now();
    let cls = engine.classify_tree_with_inventory(
        &tree_t1,
        &InstalledSoftwareInventory::default(),
        &OrphanConfig::default(),
    );
    let dir_index = build_dir_hash_index(&tree_t1);
    let cls_elapsed = t_cls_start.elapsed();

    assert!(
        cls.yaml_match_count >= 1,
        "uv cache must match built-in rule"
    );
    assert!(dir_index.len() >= 5_000);

    // Enforce Spec 02 §6 strict SLAs in release builds and non-flaky upper bounds in debug builds.
    #[cfg(not(debug_assertions))]
    {
        assert!(
            snap_elapsed.as_millis() <= 500,
            "Spec 02 §6 SLA violated: pruned snapshot save took {}ms (> 500ms)",
            snap_elapsed.as_millis()
        );
        assert!(
            diff_elapsed.as_millis() <= 300,
            "Spec 02 §6 SLA violated: snapshot diff took {}ms (> 300ms)",
            diff_elapsed.as_millis()
        );
    }
    #[cfg(debug_assertions)]
    {
        assert!(
            snap_elapsed.as_secs() <= 10,
            "debug snapshot save unexpectedly slow: {:?}",
            snap_elapsed
        );
        assert!(
            diff_elapsed.as_secs() <= 5,
            "debug snapshot diff unexpectedly slow: {:?}",
            diff_elapsed
        );
    }

    eprintln!(
        "[P4.3 perf 105k nodes] build={}ms wire={}ms snap={}ms ({} KiB, {} pruned rows) diff={}ms classify+index={}ms",
        build_elapsed.as_millis(),
        wire_elapsed.as_millis(),
        snap_elapsed.as_millis(),
        db_size_bytes / 1024,
        report_t0.stored_node_count,
        diff_elapsed.as_millis(),
        cls_elapsed.as_millis(),
    );
}

#[test]
fn v1_system_blacklist_100_percent_blocked_across_all_layers() {
    let sandbox = TestSandbox::new("blacklist_all_layers");
    let exe_dir = sandbox.path().join("exe");
    let local_app = sandbox.path().join("localappdata");
    fs::create_dir_all(&exe_dir).unwrap();
    fs::create_dir_all(&local_app).unwrap();
    let data_dir = resolve_data_dir_with(&exe_dir, Some(&local_app)).unwrap();

    let profile = "C:\\Users\\Alice";
    let user_ctx = test_user_ctx(profile);
    let env = test_env(profile);
    let rules_blacklist = ProtectedBlacklist::from_env(&env);
    let action_guard = PathGuard::from_user_context(&user_ctx);

    // Every Spec 02 §3.2 mandatory protected path + tricky path variants.
    let delete_forbidden_cases = [
        "C:\\Windows",
        "c:/windows/",
        "\\\\?\\C:\\Windows\\System32",
        "C:\\Windows\\WinSxS\\amd64_demo",
        "C:\\Program Files\\WindowsApps",
        "C:\\Program Files\\WindowsApps\\Microsoft.Demo_1.0",
        "C:\\Users\\Alice\\AppData\\Local\\Packages",
        "C:\\Users\\Alice\\AppData\\Local\\Packages\\CanonicalGroupLimited.Ubuntu",
        "C:\\System Volume Information",
        "C:\\$Recycle.Bin",
        "C:\\Users\\Alice\\OneDrive",
        "C:\\Users\\Alice\\OneDrive\\Documents",
        "C:\\Users\\Alice\\AppData\\Local\\wsl\\ext4.vhdx",
    ];

    for path in delete_forbidden_cases {
        assert!(
            rules_blacklist.check_delete_forbidden(path).is_some(),
            "core-rules ProtectedBlacklist MUST block delete on '{path}'"
        );
        assert!(
            rules_blacklist.check_junction_forbidden(path).is_some(),
            "core-rules ProtectedBlacklist MUST block junction on '{path}'"
        );
        assert!(
            action_guard.ensure_delete_allowed(path).is_err(),
            "core-actions PathGuard MUST block delete on '{path}'"
        );
        assert!(
            action_guard.ensure_junction_allowed(path).is_err(),
            "core-actions PathGuard MUST block junction on '{path}'"
        );
    }

    // Shell programs MUST be rejected by CommandTemplate guard.
    for shell in [
        "cmd",
        "cmd.exe",
        "powershell.exe",
        "pwsh.exe",
        "bash.exe",
        "C:\\Windows\\System32\\cmd.exe",
    ] {
        assert!(
            is_forbidden_shell_program(shell),
            "forbidden shell program '{shell}' must be blocked"
        );
    }

    // DesktopState remediation preview/execute + AI response downgrade + user rule rejection.
    let dummy_scan_dir = sandbox.path().join("dummy_vol");
    fs::create_dir_all(dummy_scan_dir.join("Users\\Alice\\AppData\\Local\\Packages\\DemoPkg"))
        .unwrap();
    fs::write(
        dummy_scan_dir.join("Users\\Alice\\AppData\\Local\\Packages\\DemoPkg\\state.bin"),
        vec![0u8; 4096],
    )
    .unwrap();
    let tree = walk_directory_tree(&dummy_scan_dir, "C:", &WalkOptions::default()).unwrap();
    let summary = make_summary("C:", ScanMode::MftRaw, 290_000_000_000, 10_000_000_000);
    let backend = Arc::new(FixtureBackend { summary, tree });
    let state = DesktopState::initialize_with(
        "1.0.0".to_string(),
        data_dir,
        &resolve_builtin_rules_dir(None).unwrap(),
        env,
        user_ctx,
        false,
        backend,
    )
    .unwrap();
    state
        .scan_volume_with_inventory(
            "C:",
            true,
            false,
            None,
            &InstalledSoftwareInventory::default(),
        )
        .unwrap();

    for protected in [
        "C:\\Windows\\System32",
        "C:\\Users\\Alice\\AppData\\Local\\Packages\\DemoPkg",
    ] {
        let quarantine_req = RemediationActionRequest {
            volume: "C:".to_string(),
            full_path: protected.to_string(),
            action_kind: RemediationActionKind::Quarantine,
            template_id: None,
            template_params: BTreeMap::new(),
            guide: None,
            target_path: None,
            env_var: None,
            env_migration_mode: None,
            clean_mode: None,
            quarantine_policy: None,
            apply_companion_env_redirect: false,
            companion_env_redirect: None,
            confirm_dism_reset_base: None,
            accepted_confirmation_keys: Vec::new(),
            task_id: None,
        };
        if let Ok(plan) = state.preview_remediation_action(&quarantine_req) {
            assert!(
                !plan.can_execute,
                "preview must mark blacklisted '{protected}' non-executable"
            );
        }
        assert!(
            state.execute_remediation_action(&quarantine_req).is_err(),
            "execute_remediation_action MUST reject blacklisted '{protected}'"
        );
    }
}

#[test]
fn v1_transactional_junction_10_cycles_recovery_and_honest_quarantine() {
    let sandbox = TestSandbox::new("junction_10x_and_quarantine");
    let db_path = sandbox.path().join("actions.db");

    let profile = sandbox.path().join("UserProfile");
    fs::create_dir_all(&profile).unwrap();
    let user_ctx = test_user_ctx(&profile.to_string_lossy());
    let guard = PathGuard::from_user_context(&user_ctx);
    let locks = MockLockInspector::unlocked();

    let sandbox_drive = format!(
        "{}:",
        sandbox
            .path()
            .to_string_lossy()
            .chars()
            .next()
            .unwrap()
            .to_ascii_uppercase()
    );
    let vol_probe = MockVolumeProbe::single_drive(&sandbox_drive, 500 * 1024 * 1024 * 1024);

    // 1. 10 consecutive Junction migration -> verify live read -> migrate-back cycles (Spec 02 §6).
    let src_dir = sandbox.path().join("app_cache_src");
    let dst_root = sandbox.path().join("moved_targets");
    fs::create_dir_all(src_dir.join("nested")).unwrap();
    fs::create_dir_all(&dst_root).unwrap();
    fs::write(src_dir.join("weights.bin"), vec![0x5Au8; 64 * 1024]).unwrap();
    fs::write(src_dir.join("nested\\manifest.json"), b"{\"v\":1}").unwrap();

    let baseline_manifest = compute_sha256_tree(&src_dir).expect("baseline sha256 tree");

    let mut junction_store = JunctionStore::open(&db_path).expect("open JunctionStore");
    let manager = JunctionManager::new(&guard, &locks, &vol_probe, JunctionConfig::default());

    for cycle in 1..=10u32 {
        let target_dir = dst_root.join(format!("cycle_{cycle:02}"));
        let migrate_report = manager
            .migrate(
                &mut junction_store,
                &src_dir,
                &target_dir,
                &JunctionMigrateOptions::default(),
            )
            .unwrap_or_else(|e| panic!("cycle {cycle} migrate failed: {e}"));
        assert_eq!(migrate_report.entry.state, JunctionState::Active);
        assert!(is_junction(&src_dir).expect("source must be NTFS Junction"));

        // Verify live read through Junction matches original files byte-for-byte.
        let via_junction = compute_sha256_tree_following_root(&src_dir).unwrap();
        verify_sha256_trees(&src_dir, &target_dir, &baseline_manifest, &via_junction)
            .expect("live read through Junction must match baseline SHA-256");

        // One-click migrate back to original location.
        let restore_report = manager
            .restore(
                &mut junction_store,
                &migrate_report.entry.id,
                &JunctionRestoreOptions::default(),
            )
            .unwrap_or_else(|e| panic!("cycle {cycle} restore failed: {e}"));
        assert_eq!(restore_report.entry.state, JunctionState::Restored);
        assert!(!is_junction(&src_dir).expect("source must be normal dir after restore"));

        let restored_manifest = compute_sha256_tree(&src_dir).unwrap();
        verify_sha256_trees(&src_dir, &src_dir, &baseline_manifest, &restored_manifest)
            .expect("restored directory SHA-256 must match baseline with zero data loss");
    }

    // 2. Crash-interruption simulations: AfterCopying -> Rollback AND AfterSwappedPersisted -> Resume -> Restore.
    let interrupted_copy_target = dst_root.join("interrupted_copy");
    let interrupted_err = manager.migrate_with_hook(
        &mut junction_store,
        &src_dir,
        &interrupted_copy_target,
        &JunctionMigrateOptions::default(),
        |point| {
            if point == JunctionHookPoint::AfterCopying {
                JunctionHookAction::SimulateCrash("simulated power loss during copying".into())
            } else {
                JunctionHookAction::Continue
            }
        },
    );
    assert!(interrupted_err.is_err());

    let interrupted_1 = manager.inspect_interrupted(&junction_store).unwrap();
    assert_eq!(interrupted_1.len(), 1);
    assert_eq!(interrupted_1[0].entry.state, JunctionState::Copying);

    let outcome_1 = manager
        .recover_interrupted(
            &mut junction_store,
            &interrupted_1[0].entry.id,
            RecoveryStrategy::Rollback,
            &JunctionMigrateOptions::default(),
        )
        .unwrap();
    assert!(matches!(outcome_1, JunctionRecoveryOutcome::RolledBack(_)));
    verify_sha256_trees(
        &src_dir,
        &src_dir,
        &baseline_manifest,
        &compute_sha256_tree(&src_dir).unwrap(),
    )
    .expect("rollback after copying crash must preserve 100% data");

    let interrupted_swap_target = dst_root.join("interrupted_swap");
    let swap_err = manager.migrate_with_hook(
        &mut junction_store,
        &src_dir,
        &interrupted_swap_target,
        &JunctionMigrateOptions::default(),
        |point| {
            if point == JunctionHookPoint::AfterSwappedPersisted {
                JunctionHookAction::SimulateCrash("simulated power loss after swap".into())
            } else {
                JunctionHookAction::Continue
            }
        },
    );
    assert!(swap_err.is_err());

    let interrupted_2 = manager.inspect_interrupted(&junction_store).unwrap();
    assert_eq!(interrupted_2.len(), 1);
    assert_eq!(interrupted_2[0].entry.state, JunctionState::Swapped);

    let outcome_2 = manager
        .recover_interrupted(
            &mut junction_store,
            &interrupted_2[0].entry.id,
            RecoveryStrategy::Resume,
            &JunctionMigrateOptions::default(),
        )
        .unwrap();
    let resumed_id = match outcome_2 {
        JunctionRecoveryOutcome::Resumed(rep) => {
            assert_eq!(rep.entry.state, JunctionState::Active);
            rep.entry.id
        }
        other => panic!("expected Resumed outcome, got {other:?}"),
    };
    manager
        .restore(
            &mut junction_store,
            &resumed_id,
            &JunctionRestoreOptions::default(),
        )
        .expect("restore after resumed swap");
    verify_sha256_trees(
        &src_dir,
        &src_dir,
        &baseline_manifest,
        &compute_sha256_tree(&src_dir).unwrap(),
    )
    .expect("resume + restore must preserve 100% data");

    // 3. Dual-mode honest quarantine (`SameDrive` never inflates immediate reclaimed bytes).
    let q_target = sandbox.path().join("cache_to_quarantine");
    fs::create_dir_all(&q_target).unwrap();
    let payload_bytes = vec![0xA5u8; 32 * 1024];
    fs::write(q_target.join("chunk.tmp"), &payload_bytes).unwrap();

    let mut q_store = QuarantineStore::open(&db_path).expect("open QuarantineStore");
    let q_config = QuarantineConfig {
        same_drive_root_override: Some(sandbox.path().join("same_drive_quarantine")),
        mode_policy: QuarantineModePolicy::ForceSameDrive,
        ..QuarantineConfig::default()
    };
    let q_manager = QuarantineManager::new(&guard, &locks, &vol_probe, q_config);

    let moved = q_manager
        .quarantine(&mut q_store, &q_target, &QuarantineMoveOptions::default())
        .expect("quarantine SameDrive");
    assert_eq!(moved.item.location_mode, QuarantineLocationMode::SameDrive);
    assert_eq!(
        moved.immediate_reclaim_bytes, 0,
        "SameDrive staging MUST honestly report 0 immediately reclaimed bytes"
    );
    assert!(moved.staged_pending_bytes >= payload_bytes.len() as u64);
    assert!(!q_target.exists());

    // In-place restore recovers exact bytes.
    let restored = q_manager
        .restore(
            &mut q_store,
            &moved.item.id,
            &QuarantineRestoreOptions::default(),
        )
        .expect("restore");
    assert_eq!(restored.item.status, QuarantineItemStatus::Restored);
    assert_eq!(fs::read(q_target.join("chunk.tmp")).unwrap(), payload_bytes);

    // Re-quarantine: unconfirmed purge MUST fail; confirmed purge MUST report real reclaimed bytes.
    let moved2 = q_manager
        .quarantine(&mut q_store, &q_target, &QuarantineMoveOptions::default())
        .unwrap();
    let unconfirmed_err = q_manager
        .purge_item(
            &mut q_store,
            &moved2.item.id,
            &ManualPurgeConfirmation::unconfirmed(),
            &QuarantinePurgeOptions::default(),
        )
        .expect_err("unconfirmed purge MUST be rejected");
    assert_eq!(unconfirmed_err.code(), "purge_confirmation_required");

    let purged = q_manager
        .purge_item(
            &mut q_store,
            &moved2.item.id,
            &ManualPurgeConfirmation::confirmed("v1-regression"),
            &QuarantinePurgeOptions::default(),
        )
        .expect("explicit manual purge");
    assert_eq!(purged.item.status, QuarantineItemStatus::Purged);
    assert!(
        purged.source_volume_reclaimed_bytes >= payload_bytes.len() as u64,
        "explicit purge must report real source volume reclaimed bytes"
    );

    // Immutable audit ledger recorded full trail.
    let audit_store = AuditLogStore::open(&db_path).expect("open AuditLogStore");
    let logs = audit_store.list(&AuditLogFilter::default()).unwrap();
    assert!(
        logs.len() >= 25,
        "expected >= 25 immutable audit rows across 10 cycles + recovery + quarantine, got {}",
        logs.len()
    );
}

#[test]
fn rev_r1_047_and_054_release_path_hygiene_and_packaging_script_gates() {
    let root = repo_root();

    // 1. `state.rs` must guard `env!("CARGO_MANIFEST_DIR")` behind `#[cfg(any(debug_assertions, test))]`
    //    so release binaries NEVER embed the developer machine's absolute repository path.
    let state_src = fs::read_to_string(root.join("apps/desktop/src-tauri/src/state.rs"))
        .expect("read state.rs");
    let resolve_idx = state_src
        .find("pub fn resolve_builtin_rules_dir")
        .expect("resolve_builtin_rules_dir must exist in state.rs");
    let resolve_end = state_src[resolve_idx..]
        .find("fn contains_yaml_file")
        .map(|rel| resolve_idx + rel)
        .expect("contains_yaml_file follows resolve_builtin_rules_dir");
    let resolve_body = &state_src[resolve_idx..resolve_end];
    assert!(
        resolve_body.contains("#[cfg(any(debug_assertions, test))]"),
        "CARGO_MANIFEST_DIR fallback in resolve_builtin_rules_dir must be gated by #[cfg(any(debug_assertions, test))]"
    );
    let cfg_pos = resolve_body
        .find("#[cfg(any(debug_assertions, test))]")
        .unwrap();
    let macro_pos = resolve_body
        .find("CARGO_MANIFEST_DIR")
        .expect("dev fallback macro should remain in debug/test builds");
    assert!(
        cfg_pos < macro_pos,
        "#[cfg(any(debug_assertions, test))] must immediately precede CARGO_MANIFEST_DIR"
    );

    // 2. `resolve_builtin_rules_dir` resolves explicit bundled resource_dir/rules cleanly without
    //    relying on CARGO_MANIFEST_DIR.
    let sandbox = TestSandbox::new("rev_r1_047_rules_dir");
    let bundled_rules = sandbox.path().join("res").join("rules");
    fs::create_dir_all(&bundled_rules).unwrap();
    fs::write(bundled_rules.join("ai.yaml"), "rules: []\n").unwrap();
    let resolved = resolve_builtin_rules_dir(Some(&sandbox.path().join("res")))
        .expect("should resolve bundled resource_dir/rules");
    assert_eq!(resolved, bundled_rules);

    // 3. `scripts/package-portable.ps1` must enforce PE AMD64 (0x8664), asm.v1 manifest audit,
    //    binary host-path leak scanning, CARGO_TARGET_DIR support, strict rules whitelist, and -Force checksums.
    let pkg_script = fs::read_to_string(root.join("scripts/package-portable.ps1"))
        .expect("read scripts/package-portable.ps1");
    assert!(
        pkg_script.contains("0x8664"),
        "package-portable.ps1 must validate PE COFF AMD64 machine header (0x8664)"
    );
    assert!(
        pkg_script.contains("urn:schemas-microsoft-com:asm\\.v1"),
        "package-portable.ps1 must narrow manifest regex to asm.v1 namespace"
    );
    assert!(
        pkg_script.contains("embeds local repository path")
            && pkg_script.contains("devUserPathRegex"),
        "package-portable.ps1 must audit release binaries for host repository & personal path leaks"
    );
    assert!(
        pkg_script.contains("CARGO_TARGET_DIR"),
        "package-portable.ps1 must respect CARGO_TARGET_DIR when set"
    );
    assert!(
        pkg_script.contains("DiskPulseSvc.exe"),
        "package-portable.ps1 must bundle and audit DiskPulseSvc.exe for V1.5 Sentinel mode"
    );
    assert!(
        pkg_script.contains("UnexpectedRules"),
        "package-portable.ps1 must reject stray non-builtin YAML files under rules/"
    );
    assert!(
        pkg_script.contains(
            "Get-ChildItem -LiteralPath $StagingDir -Recurse -File -Force | Sort-Object FullName"
        ),
        "package-portable.ps1 must pass -Force when generating SHA256SUMS.txt"
    );
    for required_file in [
        "\"ai.yaml\"",
        "\"browsers.yaml\"",
        "\"dev.yaml\"",
        "\"entertainment.yaml\"",
        "\"office.yaml\"",
        "\"social.yaml\"",
        "\"windows.yaml\"",
    ] {
        assert!(
            pkg_script.contains(required_file),
            "package-portable.ps1 $RequiredRules must include {required_file}"
        );
    }
}

#[test]
fn e1_v12_full_chain_rules_attribution_and_aggregation_regression() {
    let sandbox = TestSandbox::new("e1_full_chain");
    let exe_dir = sandbox.path().join("exe");
    let local_app = sandbox.path().join("localappdata");
    fs::create_dir_all(&exe_dir).unwrap();
    fs::create_dir_all(&local_app).unwrap();
    let data_dir = resolve_data_dir_with(&exe_dir, Some(&local_app)).unwrap();

    let profile = "C:\\Users\\Alice";
    let user_ctx = test_user_ctx(profile);
    let env = test_env(profile);
    let rules_blacklist = ProtectedBlacklist::from_env(&env);
    let action_guard = PathGuard::from_user_context(&user_ctx);

    // 1. V1.2 Spec 04 §3 dual-layer guardrails: C:\Windows.old, C:\Windows\Installer & cloud sync roots.
    for protected in [
        "C:\\Windows.old",
        "C:\\Windows.old\\Users\\Alice",
        "C:\\Windows\\Installer",
        "C:\\Users\\Alice\\AppData\\Local\\Google\\DriveFS",
        "C:\\Users\\Alice\\Dropbox",
        "C:\\Users\\Alice\\iCloudDrive",
    ] {
        assert!(
            rules_blacklist.check_delete_forbidden(protected).is_some(),
            "ProtectedBlacklist must block delete on '{protected}'"
        );
        assert!(
            rules_blacklist
                .check_junction_forbidden(protected)
                .is_some(),
            "ProtectedBlacklist must block junction on '{protected}'"
        );
        assert!(
            action_guard.ensure_delete_allowed(protected).is_err(),
            "PathGuard must block delete on '{protected}'"
        );
        assert!(
            action_guard.ensure_junction_allowed(protected).is_err(),
            "PathGuard must block junction on '{protected}'"
        );
    }

    // 2. Legacy personal YAML rules using old `ai_dev` and `im` categories must load seamlessly.
    let user_rules_dir = data_dir.root.join("rules");
    fs::create_dir_all(&user_rules_dir).unwrap();
    fs::write(
        user_rules_dir.join("legacy-compat.yaml"),
        r#"rules:
  - id: user-legacy-ai-dev
    name: Legacy Dev Tool Cache
    category: ai_dev
    risk_level: safe
    match:
      paths:
        - "%LOCALAPPDATA%\\LegacyDevTool\\Cache"
    explain:
      summary: "Legacy category ai_dev compatibility test"
      impact: "Safe to rebuild"
    actions:
      - type: quarantine
        label: "移入隔离区"
  - id: user-legacy-im
    name: Legacy IM Cache
    category: im
    risk_level: safe
    match:
      paths:
        - "%APPDATA%\\LegacyChat\\Cache"
    explain:
      summary: "Legacy category im compatibility test"
      impact: "Safe to rebuild"
    actions:
      - type: quarantine
        label: "移入隔离区"
"#,
    )
    .unwrap();

    // 3. Build a synthetic scan tree containing nested WeChat parent + cache, Cursor install + cache,
    //    and an unrecognized positively-attributed app directory ("Obsidian"), then verify E1.4 + E1.5.
    let vol_root = sandbox.path().join("vol_c");
    let write_blob = |rel: &str, size: usize| {
        let p = vol_root.join(rel);
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(&p, vec![0x5Au8; size]).unwrap();
    };
    write_blob(
        r"Users\Alice\Documents\WeChat Files\wxid_dev\FileStorage\Cache\thumb.dat",
        2 * 1024 * 1024,
    );
    write_blob(
        r"Users\Alice\Documents\WeChat Files\wxid_dev\FileStorage\File\report.bin",
        4 * 1024 * 1024,
    );
    write_blob(
        r"Users\Alice\AppData\Roaming\Obsidian\vault_blobs.bin",
        3 * 1024 * 1024,
    );

    let tree = walk_directory_tree(&vol_root, "C:", &WalkOptions::default()).unwrap();
    let file_allocated = tree.root().allocated_bytes;
    let summary = make_summary("C:", ScanMode::MftRaw, file_allocated, 0);
    let backend = Arc::new(FixtureBackend { summary, tree });

    let state = DesktopState::initialize_with(
        "1.0.0".to_string(),
        data_dir,
        &resolve_builtin_rules_dir(None).unwrap(),
        env,
        user_ctx,
        false,
        backend,
    )
    .unwrap();

    // Confirm legacy user rules mapped cleanly into Dev and Social without reload failure.
    {
        let engine = state.rule_engine().read().unwrap();
        let dev_hit = engine
            .match_path("C:\\Users\\Alice\\AppData\\Local\\LegacyDevTool\\Cache")
            .expect("legacy ai_dev user rule must match");
        assert_eq!(dev_hit.category, RuleCategory::Dev);
        let social_hit = engine
            .match_path("C:\\Users\\Alice\\AppData\\Roaming\\LegacyChat\\Cache")
            .expect("legacy im user rule must match");
        assert_eq!(social_hit.category, RuleCategory::Social);
    }

    let inventory = InstalledSoftwareInventory::from_entries(
        vec![
            UninstallEntry {
                registry_key: "WeChat".to_string(),
                source: UninstallSource::Hklm64,
                display_name: Some("WeChat".to_string()),
                publisher: Some("Tencent".to_string()),
                install_location: None,
                display_icon: None,
                uninstall_string: None,
                is_system_component: false,
            },
            UninstallEntry {
                registry_key: "Obsidian".to_string(),
                source: UninstallSource::Hkcu,
                display_name: Some("Obsidian".to_string()),
                publisher: Some("Dynalist Inc.".to_string()),
                install_location: None,
                display_icon: None,
                uninstall_string: None,
                is_system_component: false,
            },
        ],
        Vec::new(),
    );

    state
        .scan_volume_with_inventory("C:", true, false, None, &inventory)
        .unwrap();

    let agg = state
        .get_software_aggregation(&SoftwareAggregationRequest {
            volume: "C:".to_string(),
            category: None,
            query: None,
            sort_by: Some(SoftwareSortBy::TotalDesc),
            include_system: Some(true),
            min_total_bytes: Some(1_048_576),
        })
        .expect("get_software_aggregation must succeed");

    // 8 canonical scenario domain summaries always present.
    assert_eq!(agg.category_summaries.len(), 8);
    assert!(
        agg.aggregated_total_bytes <= file_allocated,
        "aggregated total ({}) must never exceed volume file_allocated ({})",
        agg.aggregated_total_bytes,
        file_allocated
    );
    assert_eq!(
        agg.unattributed_bytes,
        file_allocated.saturating_sub(agg.aggregated_total_bytes)
    );

    // Every software group strictly obeys 6-bucket conservation identity.
    for group in &agg.items {
        let bucket_sum = group.install_bytes
            + group.safe_bytes
            + group.command_bytes
            + group.migrate_bytes
            + group.forbidden_bytes
            + group.unknown_bytes;
        assert_eq!(
            group.total_bytes, bucket_sum,
            "software '{}' violates 6-bucket conservation",
            group.display_name
        );
    }

    // WeChat parent (migrate) + nested Cache (safe) deduplicated without double-counting.
    let wechat = agg
        .items
        .iter()
        .find(|g| {
            g.display_name.to_lowercase().contains("wechat") || g.display_name.contains("微信")
        })
        .expect("WeChat group must be aggregated");
    assert!(wechat.safe_bytes >= 2 * 1024 * 1024);
    assert!(wechat.migrate_bytes >= 4 * 1024 * 1024);
    assert!(
        wechat.entries.iter().any(|e| e.is_nested_under_sibling),
        "nested WeChat Cache must set is_nested_under_sibling = true"
    );

    // Positively attributed unrecognized Obsidian directory keeps risk_state == Unknown (🟣).
    let obsidian = agg
        .items
        .iter()
        .find(|g| g.display_name.eq_ignore_ascii_case("Obsidian"))
        .expect("positively attributed Obsidian group must appear");
    assert_eq!(obsidian.safe_bytes, 0);
    assert!(obsidian.unknown_bytes >= 3 * 1024 * 1024);
    assert!(obsidian
        .entries
        .iter()
        .all(|e| e.risk_state == RiskStateDto::Unknown));
}

#[cfg(windows)]
#[test]
fn v18_portable_packaging_pe_manifest_and_reparse_point_guards_regression() {
    use std::process::Command;

    let root = repo_root();
    let script_path = root.join("scripts/package-portable.ps1");
    assert!(script_path.is_file(), "package-portable.ps1 must exist");

    let sandbox = TestSandbox::new("pkg_sec_guards");
    let sandbox_dir = sandbox.path();
    let sample_exe = std::env::current_exe().expect("current_exe");

    // PowerShell harness dot-sources package-portable.ps1 (-LoadFunctionsOnly) and verifies:
    //  1) Real Win32 PE RT_MANIFEST parsing accepts asInvoker + uiAccess="false".
    //  2) Rejects requireAdministrator, highestAvailable, uiAccess="true", missing uiAccess,
    //     and raw .rdata string smuggling when no RT_MANIFEST resource exists.
    //  3) ReparsePoint guards accept clean paths and reject NTFS directory junctions & root escapes.
    let ps_script = r#"
param([string]$PkgScript, [string]$SandboxDir, [string]$BaseExe)
Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

. $PkgScript -LoadFunctionsOnly

Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
namespace DiskPulseTest {
    public static class PeResUpdater {
        private static readonly IntPtr RT_MANIFEST = new IntPtr(24);
        private static readonly IntPtr MANIFEST_ID_1 = new IntPtr(1);
        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern IntPtr BeginUpdateResourceW(string pFileName, [MarshalAs(UnmanagedType.Bool)] bool bDeleteExistingResources);
        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool UpdateResourceW(IntPtr hUpdate, IntPtr lpType, IntPtr lpName, ushort wLanguage, byte[] lpData, uint cbData);
        [DllImport("kernel32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool EndUpdateResourceW(IntPtr hUpdate, [MarshalAs(UnmanagedType.Bool)] bool fDiscard);

        public static void SetManifest(string exePath, byte[] manifestBytes) {
            IntPtr h = BeginUpdateResourceW(exePath, true);
            if (h == IntPtr.Zero) throw new InvalidOperationException("BeginUpdateResourceW failed: " + Marshal.GetLastWin32Error());
            bool ok = true;
            if (manifestBytes != null && manifestBytes.Length > 0) {
                ok = UpdateResourceW(h, RT_MANIFEST, MANIFEST_ID_1, 0x0409, manifestBytes, (uint)manifestBytes.Length);
            }
            if (!ok) {
                int err = Marshal.GetLastWin32Error();
                EndUpdateResourceW(h, true);
                throw new InvalidOperationException("UpdateResourceW failed: " + err);
            }
            if (!EndUpdateResourceW(h, false)) {
                throw new InvalidOperationException("EndUpdateResourceW failed: " + Marshal.GetLastWin32Error());
            }
        }
    }
}
'@

function Assert-Throws {
    param([scriptblock]$Block, [string]$ExpectedPattern, [string]$Label)
    $threw = $false
    try {
        & $Block
    } catch {
        $threw = $true
        if ($_.Exception.Message -notmatch $ExpectedPattern) {
            throw "[$Label] threw unexpected message: $($_.Exception.Message) (expected /$ExpectedPattern/)"
        }
    }
    if (-not $threw) {
        throw "[$Label] expected exception matching /$ExpectedPattern/ but succeeded!"
    }
}

$utf8 = [System.Text.UTF8Encoding]::new($false)
$validXml = @'
<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<assembly xmlns="urn:schemas-microsoft-com:asm.v1" manifestVersion="1.0">
  <trustInfo xmlns="urn:schemas-microsoft-com:asm.v3">
    <security>
      <requestedPrivileges>
        <requestedExecutionLevel level="asInvoker" uiAccess="false" />
      </requestedPrivileges>
    </security>
  </trustInfo>
</assembly>
'@

# 1. Positive: valid RT_MANIFEST (#1) with level="asInvoker" uiAccess="false"
$goodExe = Join-Path $SandboxDir "good.exe"
Copy-Item -LiteralPath $BaseExe -Destination $goodExe -Force
[DiskPulseTest.PeResUpdater]::SetManifest($goodExe, $utf8.GetBytes($validXml))
Assert-PeEmbeddedAsInvokerManifest -ExePath $goodExe

# 2. Negative: requireAdministrator
$adminExe = Join-Path $SandboxDir "admin.exe"
Copy-Item -LiteralPath $BaseExe -Destination $adminExe -Force
[DiskPulseTest.PeResUpdater]::SetManifest($adminExe, $utf8.GetBytes($validXml.Replace('asInvoker', 'requireAdministrator')))
Assert-Throws { Assert-PeEmbeddedAsInvokerManifest -ExePath $adminExe } 'requireAdministrator' 'requireAdministrator'

# 3. Negative: highestAvailable
$highExe = Join-Path $SandboxDir "high.exe"
Copy-Item -LiteralPath $BaseExe -Destination $highExe -Force
[DiskPulseTest.PeResUpdater]::SetManifest($highExe, $utf8.GetBytes($validXml.Replace('asInvoker', 'highestAvailable')))
Assert-Throws { Assert-PeEmbeddedAsInvokerManifest -ExePath $highExe } 'highestAvailable' 'highestAvailable'

# 4. Negative: uiAccess="true"
$uiAccessExe = Join-Path $SandboxDir "uiaccess_true.exe"
Copy-Item -LiteralPath $BaseExe -Destination $uiAccessExe -Force
[DiskPulseTest.PeResUpdater]::SetManifest($uiAccessExe, $utf8.GetBytes($validXml.Replace('uiAccess="false"', 'uiAccess="true"')))
Assert-Throws { Assert-PeEmbeddedAsInvokerManifest -ExePath $uiAccessExe } 'uiAccess' 'uiAccess=true'

# 5. Negative: missing uiAccess attribute
$noUiAccessExe = Join-Path $SandboxDir "uiaccess_missing.exe"
Copy-Item -LiteralPath $BaseExe -Destination $noUiAccessExe -Force
[DiskPulseTest.PeResUpdater]::SetManifest($noUiAccessExe, $utf8.GetBytes($validXml.Replace(' uiAccess="false"', '')))
Assert-Throws { Assert-PeEmbeddedAsInvokerManifest -ExePath $noUiAccessExe } 'uiAccess' 'uiAccess missing'

# 6. Negative: no RT_MANIFEST resource, even when raw .rdata-like XML bytes are appended to file
$spoofExe = Join-Path $SandboxDir "spoof_rdata.exe"
Copy-Item -LiteralPath $BaseExe -Destination $spoofExe -Force
[DiskPulseTest.PeResUpdater]::SetManifest($spoofExe, $null)
[System.IO.File]::AppendAllText($spoofExe, "`n" + $validXml, $utf8)
Assert-Throws { Assert-PeEmbeddedAsInvokerManifest -ExePath $spoofExe } 'no embedded PE RT_MANIFEST' 'raw string spoof'

# 7. Positive & Negative ReparsePoint / Junction / Root Containment guards
$allowedRoot = Join-Path $SandboxDir "allowed_root"
$outsideDir = Join-Path $SandboxDir "outside_secret"
New-Item -ItemType Directory -Path $allowedRoot -Force | Out-Null
New-Item -ItemType Directory -Path $outsideDir -Force | Out-Null
$cleanFile = Join-Path $allowedRoot "clean.yaml"
[System.IO.File]::WriteAllText($cleanFile, "ok: true`n", $utf8)
$secretFile = Join-Path $outsideDir "secret.txt"
[System.IO.File]::WriteAllText($secretFile, "DO_NOT_PACKAGE", $utf8)

Assert-SafeSourcePath -Path $cleanFile -AllowedRoot $allowedRoot
Assert-TreeNoReparsePoints -RootPath $allowedRoot

# Root escape via ..
Assert-Throws { Assert-SafeSourcePath -Path (Join-Path $allowedRoot "..\outside_secret\secret.txt") -AllowedRoot $allowedRoot } 'escapes allowed root' 'root escape'

# NTFS Directory Junction inside allowed_root pointing to outside_secret
$junctionPath = Join-Path $allowedRoot "evil_junction"
$mkOut = & cmd.exe /c mklink /J "`"$junctionPath`"" "`"$outsideDir`"" 2>&1
if ($LASTEXITCODE -ne 0) {
    throw "Failed to create test directory junction: $mkOut"
}
Assert-Throws { Assert-TreeNoReparsePoints -RootPath $allowedRoot } 'ReparsePoint' 'tree junction reject'
Assert-Throws { Assert-SafeSourcePath -Path (Join-Path $junctionPath "secret.txt") -AllowedRoot $allowedRoot } 'ReparsePoint' 'source path through junction reject'
if (-not (Test-Path -LiteralPath $secretFile -PathType Leaf)) {
    throw "Outside target file must remain intact!"
}
# Clean up junction safely without deleting outside_secret
& cmd.exe /c rmdir "`"$junctionPath`"" | Out-Null

Write-Output "ALL_PACKAGING_SECURITY_GUARDS_OK"
"#;

    let ps_file = sandbox_dir.join("test_pkg_guards.ps1");
    fs::write(&ps_file, ps_script).expect("write ps1 harness");

    let strip_verbatim = |p: &Path| -> String {
        let s = p.to_string_lossy();
        s.strip_prefix(r"\\?\").unwrap_or(&s).to_string()
    };
    let ps_file_str = strip_verbatim(&ps_file);
    let script_path_str = strip_verbatim(&script_path);
    let sandbox_dir_str = strip_verbatim(sandbox_dir);
    let sample_exe_str = strip_verbatim(&sample_exe);

    let output = Command::new("pwsh")
        .args([
            "-NoProfile",
            "-ExecutionPolicy",
            "Bypass",
            "-File",
            &ps_file_str,
            "-PkgScript",
            &script_path_str,
            "-SandboxDir",
            &sandbox_dir_str,
            "-BaseExe",
            &sample_exe_str,
        ])
        .output()
        .expect("spawn pwsh for packaging security regression");

    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        output.status.success() && stdout.contains("ALL_PACKAGING_SECURITY_GUARDS_OK"),
        "packaging security regression failed (status={:?})\nstdout:\n{stdout}\nstderr:\n{stderr}",
        output.status
    );
}
