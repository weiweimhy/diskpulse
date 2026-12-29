use std::fmt;
use std::fs;
use std::io::Write;
use std::path::{Component, Path, PathBuf, Prefix};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Instant, SystemTime};

use core_mft::{
    reconcile_volume_summary, scan_and_reconcile_volume, system_time_to_unix_ms,
    walk_directory_tree, DirectoryTree, MftError, NodeId, ReconcileInput, ReconcileOptions,
    ScanOptions, VolumeSpaceInfo, WalkOptions,
};
use core_protocol::{
    normalize_volume, resolve_data_dir, DataDirResolution, DiffKind, ProtocolError, ScanMode,
    SnapshotTrigger, SystemHighlightKind,
};
use core_snapshot::{
    CreateSnapshotOptions, DiffOptions, DiffSortMode, PruneOptions, SnapshotError,
    SnapshotListFilter, SnapshotStore,
};

use crate::cli::{
    help_text, parse_args, CliError, Command, DiffArgs, ScanArgs, SelfTestArgs, SnapshotsArgs,
    WalkArgs,
};
use crate::report::{
    write_diff_report_text, write_scan_report_text, write_self_test_report_text,
    write_snapshots_report_text, DiffReport, SavedSnapshotSection, ScanReport, SelfTestCheck,
    SelfTestReport, SnapshotListEntry, SnapshotsReport, TopEntry,
};

static SANDBOX_SEQ: AtomicU64 = AtomicU64::new(0);

#[derive(Debug)]
pub enum PocError {
    Cli(CliError),
    Protocol(ProtocolError),
    Mft(MftError),
    Snapshot(SnapshotError),
    Io(std::io::Error),
    Json(serde_json::Error),
    SelfTestFailed(String),
}

impl fmt::Display for PocError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Cli(e) => write!(f, "参数错误: {e}"),
            Self::Protocol(e) => write!(f, "协议错误: {e}"),
            Self::Mft(e) => write!(f, "扫描错误: {e}"),
            Self::Snapshot(e) => write!(f, "快照错误: {e}"),
            Self::Io(e) => write!(f, "I/O 错误: {e}"),
            Self::Json(e) => write!(f, "JSON 序列化错误: {e}"),
            Self::SelfTestFailed(msg) => write!(f, "离线自测未通过: {msg}"),
        }
    }
}

impl std::error::Error for PocError {}

impl From<CliError> for PocError {
    fn from(value: CliError) -> Self {
        Self::Cli(value)
    }
}

impl From<ProtocolError> for PocError {
    fn from(value: ProtocolError) -> Self {
        Self::Protocol(value)
    }
}

impl From<MftError> for PocError {
    fn from(value: MftError) -> Self {
        Self::Mft(value)
    }
}

impl From<SnapshotError> for PocError {
    fn from(value: SnapshotError) -> Self {
        Self::Snapshot(value)
    }
}

impl From<std::io::Error> for PocError {
    fn from(value: std::io::Error) -> Self {
        Self::Io(value)
    }
}

impl From<serde_json::Error> for PocError {
    fn from(value: serde_json::Error) -> Self {
        Self::Json(value)
    }
}

/// Parses CLI arguments and writes the formatted (text or JSON) output to `out`.
pub fn execute_args<I, S, W>(args: I, out: &mut W) -> Result<(), PocError>
where
    I: IntoIterator<Item = S>,
    S: Into<String>,
    W: Write,
{
    let cmd = parse_args(args)?;
    execute_command(cmd, out)
}

/// Executes a parsed [`Command`] and writes the report to `out`.
pub fn execute_command<W: Write>(cmd: Command, out: &mut W) -> Result<(), PocError> {
    match cmd {
        Command::Help => {
            write!(out, "{}", help_text())?;
            Ok(())
        }
        Command::Scan(args) => {
            let json = args.json;
            let report = run_scan(&args)?;
            if json {
                writeln!(out, "{}", serde_json::to_string_pretty(&report)?)?;
            } else {
                write_scan_report_text(out, &report)?;
            }
            Ok(())
        }
        Command::Walk(args) => {
            let json = args.json;
            let report = run_walk(&args)?;
            if json {
                writeln!(out, "{}", serde_json::to_string_pretty(&report)?)?;
            } else {
                write_scan_report_text(out, &report)?;
            }
            Ok(())
        }
        Command::Snapshots(args) => {
            let json = args.json;
            let report = run_snapshots(&args)?;
            if json {
                writeln!(out, "{}", serde_json::to_string_pretty(&report)?)?;
            } else {
                write_snapshots_report_text(out, &report)?;
            }
            Ok(())
        }
        Command::Diff(args) => {
            let json = args.json;
            let top = args.top;
            let report = run_diff(&args)?;
            if json {
                writeln!(out, "{}", serde_json::to_string_pretty(&report)?)?;
            } else {
                write_diff_report_text(out, &report, top)?;
            }
            Ok(())
        }
        Command::SelfTest(args) => {
            let json = args.json;
            let report = run_self_test(&args)?;
            if json {
                writeln!(out, "{}", serde_json::to_string_pretty(&report)?)?;
            } else {
                write_self_test_report_text(out, &report)?;
            }
            if !report.passed {
                return Err(PocError::SelfTestFailed(
                    "存在失败的 P1 离线核验项，请检查报告详情".to_string(),
                ));
            }
            Ok(())
        }
    }
}

fn resolve_db_path(
    explicit_db: Option<&Path>,
) -> Result<(PathBuf, Option<DataDirResolution>), PocError> {
    if let Some(path) = explicit_db {
        return Ok((path.to_path_buf(), None));
    }
    let data_dir = resolve_data_dir()?;
    let db_path = data_dir.db_path();
    Ok((db_path, Some(data_dir)))
}

fn collect_top_entries(tree: &DirectoryTree, top: usize) -> Vec<TopEntry> {
    if top == 0 {
        return Vec::new();
    }
    let mut children: Vec<NodeId> = tree.children(NodeId::ROOT).collect();
    children.sort_by(|&a, &b| {
        let na = &tree.nodes()[a.index()];
        let nb = &tree.nodes()[b.index()];
        nb.allocated_bytes
            .cmp(&na.allocated_bytes)
            .then_with(|| nb.logical_bytes.cmp(&na.logical_bytes))
            .then_with(|| na.name.to_lowercase().cmp(&nb.name.to_lowercase()))
    });

    children
        .into_iter()
        .take(top)
        .filter_map(|id| {
            let node = tree.get(id)?;
            Some(TopEntry {
                path: tree.full_path(id),
                name: node.name.clone(),
                is_dir: node.is_dir,
                is_meta: node.is_meta,
                allocated_bytes: node.allocated_bytes,
                logical_bytes: node.logical_bytes,
                file_count: node.file_count,
                dir_count: node.dir_count,
            })
        })
        .collect()
}

fn file_size_opt(path: &Path) -> Option<u64> {
    fs::metadata(path).ok().map(|m| m.len())
}

struct StoreActionOptions<'a> {
    db_override: Option<&'a Path>,
    save: bool,
    label: Option<&'a str>,
    pin: bool,
    min_file_bytes: u64,
    diff_latest: bool,
    diff_against: Option<&'a str>,
    noise_threshold_bytes: u64,
    preserve_ancestors: bool,
    top: usize,
}

type StoreActionOutput = (
    Option<DataDirResolution>,
    Option<SavedSnapshotSection>,
    Option<DiffReport>,
    Option<String>,
);

fn run_live_diff_and_optional_save(
    summary: &core_protocol::VolumeSummary,
    tree: &DirectoryTree,
    opts: &StoreActionOptions<'_>,
) -> Result<StoreActionOutput, PocError> {
    let needs_store = opts.save || opts.diff_latest || opts.diff_against.is_some();
    if !needs_store {
        let data_dir = resolve_data_dir().ok();
        return Ok((data_dir, None, None, None));
    }

    let (db_path, data_dir) = resolve_db_path(opts.db_override)?;
    let mut store = SnapshotStore::open(&db_path)?;
    let prune_opts = PruneOptions {
        min_file_bytes: opts.min_file_bytes,
    };

    let mut live_diff = None;
    let mut live_diff_note = None;

    // Run live Diff against existing baseline BEFORE saving the new snapshot so
    // `--diff-latest --save` compares against the previous snapshot.
    if opts.diff_latest || opts.diff_against.is_some() {
        let target_base_id = match opts.diff_against {
            Some(explicit) => Some(explicit.to_string()),
            None => store.latest_snapshot(&summary.volume)?.map(|meta| meta.id),
        };

        if let Some(base_id) = target_base_id {
            let diff_opts = DiffOptions {
                noise_threshold_bytes: opts.noise_threshold_bytes,
                include_unchanged: false,
                preserve_ancestor_dirs: opts.preserve_ancestors,
                resolve_full_paths: true,
                sort_mode: DiffSortMode::DeltaDesc,
                limit: None,
            };
            let diff_started = Instant::now();
            let mut diff_summary =
                store.diff_snapshot_with_tree(&base_id, summary, tree, &prune_opts, &diff_opts)?;
            let duration_ms = diff_started.elapsed().as_millis() as u64;
            let total_changed_nodes = diff_summary.nodes.len();
            if opts.top > 0 && diff_summary.nodes.len() > opts.top {
                diff_summary.nodes.truncate(opts.top);
            }
            live_diff = Some(DiffReport {
                db_path: db_path.clone(),
                duration_ms,
                total_changed_nodes,
                summary: diff_summary,
            });
        } else {
            live_diff_note = Some(format!(
                "卷 {} 尚无历史快照，跳过 --diff-latest",
                summary.volume
            ));
        }
    }

    let saved_snapshot = if opts.save {
        let snap_label = opts
            .label
            .map(ToString::to_string)
            .unwrap_or_else(|| format!("CLI scan {}", summary.volume));
        let create_opts = CreateSnapshotOptions {
            id: None,
            trigger_type: SnapshotTrigger::Manual,
            label: snap_label,
            is_pinned: opts.pin,
            prune: prune_opts,
        };
        let meta = core_protocol::SnapshotMeta {
            id: core_snapshot::generate_snapshot_id(summary.scanned_at),
            volume: summary.volume.clone(),
            created_at: summary.scanned_at,
            trigger_type: create_opts.trigger_type,
            label: create_opts.label.clone(),
            total_used: summary.total_used,
            file_allocated: summary.file_allocated,
            ghost_bytes: summary.ghost_bytes,
            is_pinned: create_opts.is_pinned,
        };
        let report = store.save_directory_tree(meta, tree, &create_opts.prune)?;
        Some(SavedSnapshotSection {
            db_path: db_path.clone(),
            db_size_bytes: file_size_opt(&db_path),
            report,
        })
    } else {
        None
    };

    Ok((data_dir, saved_snapshot, live_diff, live_diff_note))
}

pub fn run_scan(args: &ScanArgs) -> Result<ScanReport, PocError> {
    let scan_options = ScanOptions {
        allow_fallback: args.allow_fallback,
        force_fallback: args.force_fallback,
        walk: WalkOptions {
            parallelism: None,
            dedup_hardlinks: true,
            sort_by_allocated_desc: true,
        },
    };
    let reconcile_options = ReconcileOptions {
        query_vss: args.query_vss,
        ..ReconcileOptions::default()
    };

    let reconciled = scan_and_reconcile_volume(&args.volume, &scan_options, &reconcile_options)?;
    let top_entries = collect_top_entries(&reconciled.scan.tree, args.top);

    let (data_dir, saved_snapshot, live_diff, live_diff_note) = run_live_diff_and_optional_save(
        &reconciled.summary,
        &reconciled.scan.tree,
        &StoreActionOptions {
            db_override: args.db.as_deref(),
            save: args.save,
            label: args.label.as_deref(),
            pin: args.pin,
            min_file_bytes: args.min_file_bytes,
            diff_latest: args.diff_latest,
            diff_against: args.diff_against.as_deref(),
            noise_threshold_bytes: args.noise_threshold_bytes,
            preserve_ancestors: args.preserve_ancestors,
            top: args.top,
        },
    )?;

    Ok(ScanReport {
        target_description: format!("本地卷 {}", reconciled.summary.volume),
        data_dir_mode: data_dir.as_ref().map(|d| d.mode),
        data_dir_root: data_dir.map(|d| d.root),
        accounting_consistent: reconciled.summary.is_accounting_consistent(),
        tree_stats: *reconciled.scan.tree.stats(),
        mft_stats: reconciled.scan.mft_stats,
        fallback_reason: reconciled.scan.fallback_reason,
        summary: reconciled.summary,
        top_entries,
        saved_snapshot,
        live_diff,
        live_diff_note,
    })
}

fn infer_logical_volume(dir: &Path, explicit: Option<&str>) -> Result<String, PocError> {
    if let Some(vol) = explicit {
        return Ok(normalize_volume(vol)?);
    }

    let candidate_path = fs::canonicalize(dir).unwrap_or_else(|_| dir.to_path_buf());
    for comp in candidate_path.components() {
        if let Component::Prefix(prefix) = comp {
            let letter = match prefix.kind() {
                Prefix::Disk(b) | Prefix::VerbatimDisk(b) => Some(b as char),
                _ => None,
            };
            if let Some(ch) = letter {
                let raw = format!("{ch}:");
                if let Ok(norm) = normalize_volume(&raw) {
                    return Ok(norm);
                }
            }
        }
    }

    Ok("X:".to_string())
}

pub fn run_walk(args: &WalkArgs) -> Result<ScanReport, PocError> {
    let canonical_volume = infer_logical_volume(&args.dir, args.volume.as_deref())?;
    let walk_options = WalkOptions {
        parallelism: None,
        dedup_hardlinks: true,
        sort_by_allocated_desc: true,
    };

    let started = Instant::now();
    let tree = walk_directory_tree(&args.dir, &canonical_volume, &walk_options)?;
    let scan_duration_ms = started.elapsed().as_millis() as u64;

    let file_allocated = tree.stats().file_allocated;
    let total_used = match args.simulated_used_bytes {
        Some(explicit) => explicit,
        None => match args.simulated_vss_bytes {
            Some(vss) => file_allocated.saturating_add(vss),
            None => file_allocated,
        },
    };
    let free_bytes = total_used / 2 + 1024 * 1024;
    let total_capacity = total_used.saturating_add(free_bytes);

    let summary = reconcile_volume_summary(
        &tree,
        ReconcileInput {
            volume: canonical_volume.clone(),
            label: Some("OfflineWalk".to_string()),
            filesystem: Some("WalkFallback".to_string()),
            scan_mode: ScanMode::WalkFallback,
            space: VolumeSpaceInfo {
                total_capacity,
                free_bytes,
                available_to_caller: free_bytes,
            },
            vss_bytes: args.simulated_vss_bytes,
            scanned_at: system_time_to_unix_ms(SystemTime::now()),
            scan_duration_ms,
        },
        &ReconcileOptions {
            query_vss: false,
            ..ReconcileOptions::default()
        },
    );

    let top_entries = collect_top_entries(&tree, args.top);

    let (data_dir, saved_snapshot, live_diff, live_diff_note) = run_live_diff_and_optional_save(
        &summary,
        &tree,
        &StoreActionOptions {
            db_override: args.db.as_deref(),
            save: args.save,
            label: args.label.as_deref(),
            pin: args.pin,
            min_file_bytes: args.min_file_bytes,
            diff_latest: args.diff_latest,
            diff_against: args.diff_against.as_deref(),
            noise_threshold_bytes: args.noise_threshold_bytes,
            preserve_ancestors: args.preserve_ancestors,
            top: args.top,
        },
    )?;

    Ok(ScanReport {
        target_description: format!("离线目录 {}", args.dir.display()),
        data_dir_mode: data_dir.as_ref().map(|d| d.mode),
        data_dir_root: data_dir.map(|d| d.root),
        accounting_consistent: summary.is_accounting_consistent(),
        tree_stats: *tree.stats(),
        mft_stats: None,
        fallback_reason: Some("离线降级目录扫描 (walk 子命令)".to_string()),
        summary,
        top_entries,
        saved_snapshot,
        live_diff,
        live_diff_note,
    })
}

pub fn run_snapshots(args: &SnapshotsArgs) -> Result<SnapshotsReport, PocError> {
    let (db_path, _) = resolve_db_path(args.db.as_deref())?;
    let store = SnapshotStore::open(&db_path)?;
    let metas = store.list_snapshots_filtered(&SnapshotListFilter {
        volume: args.volume.clone(),
        pinned_only: args.pinned_only,
        limit: args.limit,
    })?;

    let mut snapshots = Vec::with_capacity(metas.len());
    for meta in metas {
        let node_count = store.count_snapshot_nodes(&meta.id)?;
        snapshots.push(SnapshotListEntry { meta, node_count });
    }

    Ok(SnapshotsReport {
        db_size_bytes: file_size_opt(&db_path),
        db_path,
        snapshots,
    })
}

pub fn run_diff(args: &DiffArgs) -> Result<DiffReport, PocError> {
    let (db_path, _) = resolve_db_path(args.db.as_deref())?;
    let store = SnapshotStore::open(&db_path)?;

    let diff_opts = DiffOptions {
        noise_threshold_bytes: args.noise_threshold_bytes,
        include_unchanged: false,
        preserve_ancestor_dirs: args.preserve_ancestors,
        resolve_full_paths: true,
        sort_mode: args.sort_mode,
        limit: None,
    };

    let started = Instant::now();
    let mut summary = store.diff_snapshots(&args.base_id, &args.target_id, &diff_opts)?;
    let duration_ms = started.elapsed().as_millis() as u64;
    let total_changed_nodes = summary.nodes.len();
    if args.top > 0 && summary.nodes.len() > args.top {
        summary.nodes.truncate(args.top);
    }

    Ok(DiffReport {
        db_path,
        duration_ms,
        total_changed_nodes,
        summary,
    })
}

fn write_filled_file(path: &Path, size_bytes: usize, byte: u8) -> Result<(), PocError> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let data = vec![byte; size_bytes];
    fs::write(path, data)?;
    Ok(())
}

pub fn run_self_test(args: &SelfTestArgs) -> Result<SelfTestReport, PocError> {
    let started = Instant::now();
    let seq = SANDBOX_SEQ.fetch_add(1, Ordering::Relaxed);
    let sandbox_dir = match &args.dir {
        Some(custom) => custom.join(format!(
            "diskpulse_poc_selftest_{}_{}",
            std::process::id(),
            seq
        )),
        None => std::env::temp_dir().join(format!(
            "diskpulse_poc_selftest_{}_{}",
            std::process::id(),
            seq
        )),
    };

    let result = execute_self_test_in(&sandbox_dir, args.keep, started);
    if !args.keep {
        let _ = fs::remove_dir_all(&sandbox_dir);
    }
    result
}

fn execute_self_test_in(
    sandbox_dir: &Path,
    kept_sandbox: bool,
    started: Instant,
) -> Result<SelfTestReport, PocError> {
    let root_dir = sandbox_dir.join("virtual_volume");
    let db_path = sandbox_dir.join("data").join("diskpulse_selftest.db");
    fs::create_dir_all(&root_dir)?;

    // 1. Seed baseline directory fixture (visible system highlights + large files + tiny files).
    let hiberfil_path = root_dir.join("hiberfil.sys");
    let vhdx_path = root_dir.join("WSL").join("Ubuntu").join("ext4.vhdx");
    let uv_wheel_path = root_dir.join("Cache").join("uv").join("wheel_a.bin");
    let uv_tiny_1 = root_dir.join("Cache").join("uv").join("tiny_1.txt");
    let uv_tiny_2 = root_dir.join("Cache").join("uv").join("tiny_2.txt");
    let old_bundle = root_dir.join("Projects").join("app").join("old_bundle.bin");

    write_filled_file(&hiberfil_path, 256 * 1024, 0x11)?;
    write_filled_file(&vhdx_path, 512 * 1024, 0x22)?;
    write_filled_file(&uv_wheel_path, 300 * 1024, 0x33)?;
    write_filled_file(&uv_tiny_1, 1024, 0x44)?;
    write_filled_file(&uv_tiny_2, 2048, 0x45)?;
    write_filled_file(&old_bundle, 256 * 1024, 0x55)?;

    let prune_min_bytes: u64 = 200 * 1024;
    let noise_bytes: u64 = 64 * 1024;
    let simulated_ghost_bytes: u64 = 2 * 1024 * 1024;
    let simulated_vss_bytes: u64 = 1_310_720; // 1.25 MiB

    // Measure baseline actual file allocation first so simulated total_used creates exact ghost gap.
    let pre_tree = walk_directory_tree(&root_dir, "Z:", &WalkOptions::default())?;
    let base_simulated_used = pre_tree
        .stats()
        .file_allocated
        .saturating_add(simulated_ghost_bytes);

    let baseline_scan = run_walk(&WalkArgs {
        dir: root_dir.clone(),
        volume: Some("Z:".to_string()),
        simulated_used_bytes: Some(base_simulated_used),
        simulated_vss_bytes: Some(simulated_vss_bytes),
        top: 10,
        db: Some(db_path.clone()),
        save: true,
        label: Some("SelfTest Baseline".to_string()),
        pin: true,
        min_file_bytes: prune_min_bytes,
        diff_latest: false,
        diff_against: None,
        noise_threshold_bytes: noise_bytes,
        preserve_ancestors: false,
        json: false,
    })?;

    let mut checks: Vec<SelfTestCheck> = Vec::new();

    // Check 1: Conservation & ghost breakdown & system highlights anti-double-count.
    let base_sum = &baseline_scan.summary;
    let expected_unaccounted = simulated_ghost_bytes.saturating_sub(simulated_vss_bytes);
    let has_hiberfil = base_sum
        .system_highlights
        .iter()
        .any(|h| h.kind == SystemHighlightKind::Hiberfil && h.included_in_file_allocated);
    let has_vhdx = base_sum
        .system_highlights
        .iter()
        .any(|h| h.kind == SystemHighlightKind::VirtualDiskVhdx && h.included_in_file_allocated);
    let accounting_ok = baseline_scan.accounting_consistent
        && base_sum.scan_mode == ScanMode::WalkFallback
        && base_sum.ghost_bytes == simulated_ghost_bytes
        && base_sum.ghost_breakdown.vss_available
        && base_sum.ghost_breakdown.vss_bytes == simulated_vss_bytes
        && base_sum.ghost_breakdown.unaccounted_meta_bytes == expected_unaccounted
        && has_hiberfil
        && has_vhdx;
    checks.push(SelfTestCheck {
        name: "总账守恒与幽灵/系统大户防双计".to_string(),
        passed: accounting_ok,
        detail: format!(
            "total_used={} file_allocated={} ghost={} (vss={}, unaccounted={}) highlights={}",
            base_sum.total_used,
            base_sum.file_allocated,
            base_sum.ghost_bytes,
            base_sum.ghost_breakdown.vss_bytes,
            base_sum.ghost_breakdown.unaccounted_meta_bytes,
            base_sum.system_highlights.len()
        ),
    });

    // Check 2: Baseline snapshot pruning, zero collisions, rename & pin protection.
    let base_saved = baseline_scan
        .saved_snapshot
        .as_ref()
        .ok_or_else(|| PocError::SelfTestFailed("基线快照未保存".to_string()))?;
    let base_snap_id = base_saved.report.meta.id.clone();

    let mut store = SnapshotStore::open(&db_path)?;
    let renamed = store.rename_label(&base_snap_id, "SelfTest Baseline (Pinned)")?;
    let pin_blocked = matches!(
        store.delete_snapshot(&base_snap_id, false),
        Err(SnapshotError::SnapshotPinned { .. })
    );
    drop(store);

    let pruning_ok = base_saved.report.pruned_file_count >= 2
        && base_saved.report.stored_file_count >= 4
        && base_saved.report.collisions.is_empty()
        && renamed.label == "SelfTest Baseline (Pinned)"
        && pin_blocked;
    checks.push(SelfTestCheck {
        name: "剪枝快照落盘、防撞告警与钉选保护".to_string(),
        passed: pruning_ok,
        detail: format!(
            "id={} stored={} (dirs={}, files={}) pruned_small={} collisions={} pin_protected={}",
            base_snap_id,
            base_saved.report.stored_node_count,
            base_saved.report.stored_dir_count,
            base_saved.report.stored_file_count,
            base_saved.report.pruned_file_count,
            base_saved.report.collisions.len(),
            pin_blocked
        ),
    });

    // 2. Mutate sandbox to trigger Added / Grown / Removed deltas.
    let new_model_path = root_dir
        .join("Cache")
        .join("ai_models")
        .join("model_delta.bin");
    write_filled_file(&new_model_path, 600 * 1024, 0x66)?;
    write_filled_file(&uv_wheel_path, 700 * 1024, 0x77)?;
    fs::remove_file(&old_bundle)?;

    let post_tree = walk_directory_tree(&root_dir, "Z:", &WalkOptions::default())?;
    let target_simulated_ghost = simulated_ghost_bytes + 512 * 1024;
    let target_simulated_vss = simulated_vss_bytes + 512 * 1024;
    let target_simulated_used = post_tree
        .stats()
        .file_allocated
        .saturating_add(target_simulated_ghost);

    let target_scan = run_walk(&WalkArgs {
        dir: root_dir,
        volume: Some("Z:".to_string()),
        simulated_used_bytes: Some(target_simulated_used),
        simulated_vss_bytes: Some(target_simulated_vss),
        top: 10,
        db: Some(db_path.clone()),
        save: true,
        label: Some("SelfTest Target".to_string()),
        pin: false,
        min_file_bytes: prune_min_bytes,
        diff_latest: true,
        diff_against: None,
        noise_threshold_bytes: noise_bytes,
        preserve_ancestors: false,
        json: false,
    })?;

    let target_saved = target_scan
        .saved_snapshot
        .as_ref()
        .ok_or_else(|| PocError::SelfTestFailed("目标快照未保存".to_string()))?;
    let target_snap_id = target_saved.report.meta.id.clone();

    let stored_diff = run_diff(&DiffArgs {
        base_id: base_snap_id.clone(),
        target_id: target_snap_id.clone(),
        db: Some(db_path.clone()),
        noise_threshold_bytes: noise_bytes,
        top: 50,
        sort_mode: DiffSortMode::DeltaDesc,
        preserve_ancestors: false,
        json: false,
    })?;

    let live_diff = target_scan
        .live_diff
        .as_ref()
        .ok_or_else(|| PocError::SelfTestFailed("实时 Diff 未生成".to_string()))?;

    // Check 3: Live Diff matches persisted snapshot-to-snapshot Diff on nodes & deltas.
    let stored_prefix = &stored_diff.summary.nodes[..live_diff
        .summary
        .nodes
        .len()
        .min(stored_diff.summary.nodes.len())];
    let live_matches_stored = live_diff.summary.nodes == stored_prefix
        && live_diff.summary.delta_file_allocated == stored_diff.summary.delta_file_allocated
        && live_diff.summary.delta_ghost_bytes == stored_diff.summary.delta_ghost_bytes
        && live_diff.summary.delta_total_used == stored_diff.summary.delta_total_used;

    checks.push(SelfTestCheck {
        name: "Live Diff 与双持久化快照 Diff 一致性".to_string(),
        passed: live_matches_stored,
        detail: format!(
            "live_ms={} stored_ms={} delta_files={} delta_ghost={} changed_nodes={}",
            live_diff.duration_ms,
            stored_diff.duration_ms,
            stored_diff.summary.delta_file_allocated,
            stored_diff.summary.delta_ghost_bytes,
            stored_diff.total_changed_nodes
        ),
    });

    // Check 4: Verify exact Added / Grown / Removed classifications and full path reconstruction.
    let has_added_model = stored_diff.summary.nodes.iter().any(|n| {
        n.kind == DiffKind::Added
            && n.delta_bytes > 0
            && n.full_path
                .as_deref()
                .is_some_and(|p| p.eq_ignore_ascii_case(r"Z:\Cache\ai_models\model_delta.bin"))
    });
    let has_grown_wheel = stored_diff.summary.nodes.iter().any(|n| {
        n.kind == DiffKind::Grown
            && n.delta_bytes > 0
            && n.full_path
                .as_deref()
                .is_some_and(|p| p.eq_ignore_ascii_case(r"Z:\Cache\uv\wheel_a.bin"))
    });
    let has_removed_bundle = stored_diff.summary.nodes.iter().any(|n| {
        n.kind == DiffKind::Removed
            && n.delta_bytes < 0
            && n.full_path
                .as_deref()
                .is_some_and(|p| p.eq_ignore_ascii_case(r"Z:\Projects\app\old_bundle.bin"))
    });
    let diff_semantics_ok = has_added_model && has_grown_wheel && has_removed_bundle;
    checks.push(SelfTestCheck {
        name: "Diff 增量分类 (Added/Grown/Removed) 与路径还原".to_string(),
        passed: diff_semantics_ok,
        detail: format!(
            "added_model={has_added_model} grown_wheel={has_grown_wheel} removed_bundle={has_removed_bundle}"
        ),
    });

    // Check 5: Snapshot listing reflects both snapshots.
    let list = run_snapshots(&SnapshotsArgs {
        db: Some(db_path),
        volume: Some("Z:".to_string()),
        pinned_only: false,
        limit: None,
        json: false,
    })?;
    let list_ok = list.snapshots.len() == 2
        && list
            .snapshots
            .iter()
            .any(|s| s.meta.id == base_snap_id && s.meta.is_pinned)
        && list
            .snapshots
            .iter()
            .any(|s| s.meta.id == target_snap_id && !s.meta.is_pinned);
    checks.push(SelfTestCheck {
        name: "SQLite 快照时间轴检索与节点计数".to_string(),
        passed: list_ok,
        detail: format!("snapshots_found={}", list.snapshots.len()),
    });

    let passed = checks.iter().all(|c| c.passed);

    Ok(SelfTestReport {
        passed,
        sandbox_dir: sandbox_dir.to_path_buf(),
        kept_sandbox,
        total_duration_ms: started.elapsed().as_millis() as u64,
        checks,
        baseline_scan,
        target_scan,
        stored_diff,
    })
}
