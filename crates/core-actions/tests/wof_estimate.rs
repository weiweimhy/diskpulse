use std::collections::HashMap;
use std::fs::{self, File};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

use core_actions::{
    build_protected_temp_sddl, build_wof_file_provider_buffer, classify_cheap_file_exclusion,
    classify_probe_file_exclusion, classify_reparse_point, compute_wof_estimate_math,
    estimate_wof_compression, estimate_wof_compression_with, is_anti_cheat_dir_name,
    matching_anti_cheat_segment, select_stratified_sample, ActionError, ActionKind, PathGuard,
    ProtectedCategory, ReparsePointKind, WofAlgorithm, WofCandidate, WofCompressOutcome,
    WofEstimateConfidence, WofEstimateOptions, WofEstimateUnavailableReason,
    WofFileExclusionReason, WofFileProbe, WofRuntime, WofRuntimeError, WofVolumeInfo,
    FILE_PROVIDER_COMPRESSION_LZX, FILE_PROVIDER_COMPRESSION_XPRESS16K,
    FILE_PROVIDER_COMPRESSION_XPRESS4K, FILE_PROVIDER_COMPRESSION_XPRESS8K, WIN_ATTR_COMPRESSED,
    WIN_ATTR_ENCRYPTED, WIN_ATTR_OFFLINE, WIN_ATTR_RECALL_ON_DATA_ACCESS, WIN_ATTR_RECALL_ON_OPEN,
    WIN_ATTR_SPARSE_FILE, WIN_ATTR_SYSTEM, WOF_ANTI_CHEAT_DIR_NAMES,
    WOF_EXCLUDED_ARCHIVE_MEDIA_EXTS, WOF_EXCLUDED_DB_RANDOM_WRITE_EXTS,
    WOF_EXCLUDED_VHD_AI_WEIGHT_EXTS, WOF_MAX_SAMPLE_FILES, WOF_MAX_SAMPLE_TOTAL_BYTES,
    WOF_MIN_FILE_LOGICAL_BYTES, WOF_WORTH_MIN_BYTES,
};
use core_protocol::CancelToken;

struct TestDir(PathBuf);

impl TestDir {
    fn new(label: &str) -> Self {
        Self::in_parent(&std::env::temp_dir(), label)
    }

    fn in_parent(parent: &Path, label: &str) -> Self {
        static SEQ: AtomicU64 = AtomicU64::new(1);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let dir = parent.join(format!(
            "dp-wof-test-{label}-{}-{nanos:x}-{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TestDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

struct MockWofRuntime {
    volumes: HashMap<String, WofVolumeInfo>,
    wof_supported: bool,
    deny_create_on_volumes: Vec<String>,
    deny_copy_all: bool,
    disk_full_on_copy_seq: Option<usize>,
    cancel_on_copy_seq: Option<usize>,
    compress_ratio_num: u64,
    compress_ratio_den: u64,
    system_temp: PathBuf,
    created_dirs: Mutex<Vec<PathBuf>>,
    copy_calls: AtomicUsize,
}

impl MockWofRuntime {
    fn ntfs(system_temp: PathBuf, free_bytes: u64) -> Self {
        let mut volumes = HashMap::new();
        for vol in ["C:", "D:", "E:", "F:"] {
            volumes.insert(
                vol.to_string(),
                WofVolumeInfo {
                    volume: vol.to_string(),
                    filesystem: "NTFS".to_string(),
                    volume_serial: 0x1111_2222,
                    cluster_size_bytes: 4096,
                    free_bytes_available: free_bytes,
                },
            );
        }
        Self {
            volumes,
            wof_supported: true,
            deny_create_on_volumes: Vec::new(),
            deny_copy_all: false,
            disk_full_on_copy_seq: None,
            cancel_on_copy_seq: None,
            compress_ratio_num: 1,
            compress_ratio_den: 2,
            system_temp,
            created_dirs: Mutex::new(Vec::new()),
            copy_calls: AtomicUsize::new(0),
        }
    }
}

impl WofRuntime for MockWofRuntime {
    fn query_volume_info(&self, volume: &str) -> Result<WofVolumeInfo, WofRuntimeError> {
        let key = volume.trim().trim_end_matches('\\').to_ascii_uppercase();
        self.volumes
            .get(&key)
            .cloned()
            .ok_or_else(|| WofRuntimeError::Other(format!("unknown mock volume {key}")))
    }

    fn probe_file(
        &self,
        _path: &Path,
        logical_bytes: u64,
    ) -> Result<WofFileProbe, WofRuntimeError> {
        Ok(WofFileProbe {
            hard_link_count: 1,
            reparse_kind: ReparsePointKind::None,
            physical_bytes: logical_bytes,
        })
    }

    fn create_protected_temp_dir(
        &self,
        parent: &Path,
        name: &str,
    ) -> Result<PathBuf, WofRuntimeError> {
        let parent_str = parent.to_string_lossy().to_ascii_uppercase();
        for denied in &self.deny_create_on_volumes {
            if parent_str.starts_with(&denied.to_ascii_uppercase()) {
                return Err(WofRuntimeError::PermissionDenied(format!(
                    "denied create on {parent_str}"
                )));
            }
        }
        let p = parent.join(name);
        fs::create_dir(&p).map_err(|e| WofRuntimeError::Other(e.to_string()))?;
        self.created_dirs.lock().unwrap().push(p.clone());
        Ok(p)
    }

    fn physical_size(&self, _path: &Path, fallback_logical: u64) -> u64 {
        fallback_logical
    }

    fn compress_temp_file(
        &self,
        path: &Path,
        _algorithm: WofAlgorithm,
        verify_backing: bool,
    ) -> Result<WofCompressOutcome, WofRuntimeError> {
        if !self.wof_supported {
            return Err(WofRuntimeError::Unsupported(
                "mock volume does not support WOF".into(),
            ));
        }
        let len = fs::metadata(path).map(|m| m.len()).unwrap_or(0);
        let after = if verify_backing {
            len / 4
        } else {
            len.saturating_mul(self.compress_ratio_num) / self.compress_ratio_den.max(1)
        };
        Ok(WofCompressOutcome::Compressed {
            after_physical_bytes: after,
        })
    }

    fn copy_sample_file(
        &self,
        src: &Path,
        dst: &Path,
        max_bytes: u64,
        cancel: Option<&CancelToken>,
    ) -> Result<u64, WofRuntimeError> {
        let seq = self.copy_calls.fetch_add(1, Ordering::SeqCst);
        if self.cancel_on_copy_seq == Some(seq) {
            if let Some(tok) = cancel {
                tok.cancel();
            }
            return Err(WofRuntimeError::Cancelled);
        }
        if self.deny_copy_all {
            return Err(WofRuntimeError::PermissionDenied("mock read denied".into()));
        }
        if self.disk_full_on_copy_seq == Some(seq) {
            return Err(WofRuntimeError::DiskFull("mock disk full".into()));
        }
        let data = fs::read(src).map_err(|e| WofRuntimeError::Other(e.to_string()))?;
        let take = data.len().min(max_bytes as usize);
        fs::write(dst, &data[..take]).map_err(|e| WofRuntimeError::Other(e.to_string()))?;
        Ok(take as u64)
    }

    fn system_temp_dir(&self) -> PathBuf {
        self.system_temp.clone()
    }
}

#[test]
fn wof_algorithm_serde_and_descriptor_buffer() {
    assert_eq!(WofAlgorithm::default(), WofAlgorithm::Xpress8k);
    for (algo, wire, id) in [
        (
            WofAlgorithm::Xpress4k,
            "xpress4k",
            FILE_PROVIDER_COMPRESSION_XPRESS4K,
        ),
        (
            WofAlgorithm::Xpress8k,
            "xpress8k",
            FILE_PROVIDER_COMPRESSION_XPRESS8K,
        ),
        (
            WofAlgorithm::Xpress16k,
            "xpress16k",
            FILE_PROVIDER_COMPRESSION_XPRESS16K,
        ),
        (WofAlgorithm::Lzx, "lzx", FILE_PROVIDER_COMPRESSION_LZX),
    ] {
        assert_eq!(algo.as_str(), wire);
        assert_eq!(algo.file_provider_id(), id);
        assert_eq!(WofAlgorithm::from_file_provider_id(id), Some(algo));
        let json = serde_json::to_string(&algo).unwrap();
        assert_eq!(json, format!("\"{wire}\""));
        assert_eq!(serde_json::from_str::<WofAlgorithm>(&json).unwrap(), algo);

        let buf = build_wof_file_provider_buffer(algo);
        assert_eq!(u32::from_le_bytes(buf[0..4].try_into().unwrap()), 1);
        assert_eq!(u32::from_le_bytes(buf[4..8].try_into().unwrap()), 2);
        assert_eq!(u32::from_le_bytes(buf[8..12].try_into().unwrap()), 1);
        assert_eq!(u32::from_le_bytes(buf[12..16].try_into().unwrap()), id);
        assert_eq!(u32::from_le_bytes(buf[16..20].try_into().unwrap()), 0);
    }
    assert_eq!(WofAlgorithm::from_file_provider_id(99), None);

    let sddl = build_protected_temp_sddl("S-1-5-21-100-200-300-1001");
    assert_eq!(
        sddl,
        "D:P(A;OICI;GA;;;S-1-5-21-100-200-300-1001)(A;OICI;GA;;;SY)"
    );
}

#[test]
fn wof_anti_cheat_guardrails_block_compress_only_and_exact_segment() {
    let guard = PathGuard::from_user_profile(r"C:\Users\Alice");
    assert_eq!(WOF_ANTI_CHEAT_DIR_NAMES.len(), 6);

    for name in [
        "EasyAntiCheat",
        "easyanticheat",
        "BattlEye",
        "Riot Vanguard",
        "nProtect",
        "ACE",
        "ace",
        "mhyprot",
    ] {
        assert!(is_anti_cheat_dir_name(name));
        let dir = format!(r"D:\Games\SomeGame\{name}");
        let file = format!(r"D:\Games\SomeGame\{name}\driver.sys");
        for p in [&dir, &file] {
            let err = guard
                .ensure_compress_allowed(p)
                .expect_err(&format!("Compress must block anti-cheat path {p}"));
            assert!(matches!(
                err,
                ActionError::BlacklistBlocked {
                    action: ActionKind::Compress,
                    category: ProtectedCategory::AntiCheat,
                    ..
                }
            ));
            // Delete and Junction guardrails remain untouched.
            assert!(guard.ensure_delete_allowed(p).is_ok());
            assert!(guard.ensure_junction_allowed(p).is_ok());
        }
    }

    // Whole-segment matching: substrings like Workspace/Space/mhy are NOT blocked.
    for safe in [
        r"D:\WorkSpace\apps\diskpulse",
        r"D:\Games\SpaceMarine\data",
        r"C:\Users\Alice\AppData\Local\mhy_tools",
        r"D:\Games\SomeGame", // parent enclosing EasyAntiCheat is allowed at root
    ] {
        assert_eq!(matching_anti_cheat_segment(safe), None);
        assert!(guard.ensure_compress_allowed(safe).is_ok());
    }
}

#[test]
fn wof_cheap_and_probe_exclusions_cover_full_spec_list() {
    // Product-fixed 4096-byte threshold.
    assert_eq!(WOF_MIN_FILE_LOGICAL_BYTES, 4096);
    assert_eq!(
        classify_cheap_file_exclusion("a.dll", 4095, 0),
        Some(WofFileExclusionReason::TooSmall)
    );
    assert_eq!(classify_cheap_file_exclusion("a.dll", 4096, 0), None);

    // Windows file attributes.
    for (attr, expected) in [
        (WIN_ATTR_COMPRESSED, WofFileExclusionReason::NtfsCompressed),
        (WIN_ATTR_SPARSE_FILE, WofFileExclusionReason::SparseFile),
        (WIN_ATTR_ENCRYPTED, WofFileExclusionReason::EncryptedFile),
        (WIN_ATTR_SYSTEM, WofFileExclusionReason::SystemFile),
        (WIN_ATTR_OFFLINE, WofFileExclusionReason::OfflineFile),
        (
            WIN_ATTR_RECALL_ON_OPEN,
            WofFileExclusionReason::CloudPlaceholder,
        ),
        (
            WIN_ATTR_RECALL_ON_DATA_ACCESS,
            WofFileExclusionReason::CloudPlaceholder,
        ),
    ] {
        assert_eq!(
            classify_cheap_file_exclusion("a.dll", 8192, attr),
            Some(expected),
            "attr {attr:#x}"
        );
    }

    // All 48 hard-excluded extensions (26 archive/media + 12 db/random-write + 10 vhd/ai).
    assert_eq!(WOF_EXCLUDED_ARCHIVE_MEDIA_EXTS.len(), 26);
    assert_eq!(WOF_EXCLUDED_DB_RANDOM_WRITE_EXTS.len(), 12);
    assert_eq!(WOF_EXCLUDED_VHD_AI_WEIGHT_EXTS.len(), 10);

    for ext in WOF_EXCLUDED_ARCHIVE_MEDIA_EXTS {
        let upper = format!("FILE.{}", ext.to_ascii_uppercase());
        assert_eq!(
            classify_cheap_file_exclusion(&upper, 8192, 0),
            Some(WofFileExclusionReason::AlreadyCompressedExt)
        );
    }
    for ext in WOF_EXCLUDED_DB_RANDOM_WRITE_EXTS {
        let name = format!("store.{ext}");
        assert_eq!(
            classify_cheap_file_exclusion(&name, 8192, 0),
            Some(WofFileExclusionReason::DatabaseOrRandomWriteExt)
        );
    }
    for ext in WOF_EXCLUDED_VHD_AI_WEIGHT_EXTS {
        let name = format!("blob.{ext}");
        assert_eq!(
            classify_cheap_file_exclusion(&name, 8192, 0),
            Some(WofFileExclusionReason::VirtualDiskOrAiWeightExt)
        );
    }
    // `.bin` is NOT excluded in cheap pass (only inside AI weight fingerprint dirs post-rollup).
    assert_eq!(classify_cheap_file_exclusion("data.bin", 8192, 0), None);

    // Probe-stage exclusions.
    let probe = |links, kind| WofFileProbe {
        hard_link_count: links,
        reparse_kind: kind,
        physical_bytes: 8192,
    };
    assert_eq!(
        classify_probe_file_exclusion(probe(1, ReparsePointKind::None)),
        None
    );
    assert_eq!(
        classify_probe_file_exclusion(probe(2, ReparsePointKind::None)),
        Some(WofFileExclusionReason::HardLink)
    );
    assert_eq!(
        classify_probe_file_exclusion(probe(1, ReparsePointKind::WofFileCompressed)),
        Some(WofFileExclusionReason::AlreadyWof)
    );
    assert_eq!(
        classify_probe_file_exclusion(probe(1, ReparsePointKind::WofWimBacked)),
        Some(WofFileExclusionReason::AlreadyWof)
    );
    assert_eq!(
        classify_probe_file_exclusion(probe(1, ReparsePointKind::CloudPlaceholder)),
        Some(WofFileExclusionReason::CloudPlaceholder)
    );
    assert_eq!(
        classify_probe_file_exclusion(probe(1, ReparsePointKind::NameSurrogate)),
        Some(WofFileExclusionReason::ReparsePoint)
    );
    assert_eq!(
        classify_probe_file_exclusion(probe(1, ReparsePointKind::Other)),
        Some(WofFileExclusionReason::ReparsePoint)
    );
}

#[test]
fn wof_estimate_math_physical_weighted_and_clamped() {
    assert_eq!(compute_wof_estimate_math(0, 0, 1_000_000_000), None);

    // Physical-byte weighting: one 100 MiB file drops to 90 MiB (10% saving), one 1 MiB file
    // drops to 0.1 MiB (90% saving). Simple average would be 50%; physical-weighted is 10.9/101 ≈ 10.79%.
    let before = 101 * 1_000_000;
    let after = 90_100_000;
    let elig = 2_000_000_000u64; // 2 GB
    let m = compute_wof_estimate_math(before, after, elig).unwrap();
    let expected_ratio = (before - after) as f64 / before as f64;
    assert!((m.saving_ratio - expected_ratio).abs() < 1e-12);
    assert!((m.low_ratio - expected_ratio * 0.80).abs() < 1e-12);
    assert!((m.high_ratio - expected_ratio * 1.05).abs() < 1e-12);
    assert!(m.min_bytes <= m.expected_saved_bytes);
    assert!(m.expected_saved_bytes <= m.max_bytes);
    assert!(m.worth_compressing);

    // Clamping at 0.75: 90% real saving -> low = 0.72, high = 0.945 clamped to 0.75.
    let high = compute_wof_estimate_math(1_000_000, 100_000, 1_000_000_000).unwrap();
    assert!((high.saving_ratio - 0.90).abs() < 1e-12);
    assert!((high.low_ratio - 0.72).abs() < 1e-12);
    assert!((high.high_ratio - 0.75).abs() < 1e-12);
    assert_eq!(high.max_bytes, 750_000_000);
    assert_eq!(high.expected_saved_bytes, 750_000_000);

    // Very extreme saving (99%): both low (0.792) and high (1.0395) clamp to 0.75.
    let extreme = compute_wof_estimate_math(1_000_000, 10_000, 1_000_000_000).unwrap();
    assert!((extreme.low_ratio - 0.75).abs() < 1e-12);
    assert!((extreme.high_ratio - 0.75).abs() < 1e-12);
    assert_eq!(extreme.min_bytes, 750_000_000);
    assert_eq!(extreme.max_bytes, 750_000_000);

    // worth_compressing = false when saving_ratio < 5% even if absolute bytes >= 100 MiB.
    let low_pct = compute_wof_estimate_math(1000, 960, 10_000_000_000).unwrap();
    assert!((low_pct.saving_ratio - 0.04).abs() < 1e-12);
    assert!(low_pct.expected_saved_bytes >= WOF_WORTH_MIN_BYTES);
    assert!(!low_pct.worth_compressing);

    // worth_compressing = false when expected_saved_bytes < 100 MiB even if saving_ratio == 50%.
    let low_bytes = compute_wof_estimate_math(1000, 500, 100 * 1024 * 1024).unwrap();
    assert!((low_bytes.saving_ratio - 0.50).abs() < 1e-12);
    assert!(low_bytes.expected_saved_bytes < WOF_WORTH_MIN_BYTES);
    assert!(!low_bytes.worth_compressing);

    // Negative saving (after > before) saturates cleanly to 0.
    let neg = compute_wof_estimate_math(1000, 1200, 1_000_000_000).unwrap();
    assert_eq!(neg.saving_ratio, 0.0);
    assert_eq!(neg.min_bytes, 0);
    assert_eq!(neg.max_bytes, 0);
    assert!(!neg.worth_compressing);
}

#[test]
fn wof_stratified_sample_bounds_and_determinism() {
    let mut cands = Vec::new();
    // Build candidates across all 4 size strata plus oversized (> 64 MiB).
    let mut add = |name: String, sz: u64| {
        cands.push(WofCandidate::new(PathBuf::from(&name), name, sz, sz));
    };
    for i in 0..30 {
        add(format!("small_{i:02}.dll"), 8 * 1024 + i * 1024);
        add(format!("med_{i:02}.dll"), 128 * 1024 + i * 4096);
        add(format!("large_{i:02}.dll"), 2 * 1024 * 1024 + i * 16_384);
        add(format!("huge_{i:02}.dll"), 10 * 1024 * 1024 + i * 65_536);
    }
    add("giant.pak".to_string(), WOF_MAX_SAMPLE_TOTAL_BYTES + 1);

    // Use the exact public function and verify all invariants.
    let chosen = select_stratified_sample(&cands, WOF_MAX_SAMPLE_FILES, WOF_MAX_SAMPLE_TOTAL_BYTES);
    assert!(chosen.len() <= WOF_MAX_SAMPLE_FILES);
    let total_bytes: u64 = chosen.iter().map(|&i| cands[i].logical_bytes).sum();
    assert!(total_bytes <= WOF_MAX_SAMPLE_TOTAL_BYTES);
    assert!(chosen
        .iter()
        .all(|&i| cands[i].logical_bytes <= WOF_MAX_SAMPLE_TOTAL_BYTES));

    // All 4 strata must be represented.
    let has_s0 = chosen.iter().any(|&i| cands[i].logical_bytes < 64 * 1024);
    let has_s1 = chosen
        .iter()
        .any(|&i| (64 * 1024..1024 * 1024).contains(&cands[i].logical_bytes));
    let has_s2 = chosen
        .iter()
        .any(|&i| (1024 * 1024..8 * 1024 * 1024).contains(&cands[i].logical_bytes));
    let has_s3 = chosen
        .iter()
        .any(|&i| cands[i].logical_bytes >= 8 * 1024 * 1024);
    assert!(has_s0 && has_s1 && has_s2 && has_s3);

    // Determinism across reversed input order.
    let mut reversed = cands.clone();
    reversed.reverse();
    let chosen_rev =
        select_stratified_sample(&reversed, WOF_MAX_SAMPLE_FILES, WOF_MAX_SAMPLE_TOTAL_BYTES);
    let names_a: Vec<&str> = chosen
        .iter()
        .map(|&i| cands[i].rel_path_lower.as_str())
        .collect();
    let names_b: Vec<&str> = chosen_rev
        .iter()
        .map(|&i| reversed[i].rel_path_lower.as_str())
        .collect();
    assert_eq!(names_a, names_b);

    // All oversized -> empty.
    let only_giant = vec![cands.last().unwrap().clone()];
    assert!(select_stratified_sample(
        &only_giant,
        WOF_MAX_SAMPLE_FILES,
        WOF_MAX_SAMPLE_TOTAL_BYTES
    )
    .is_empty());
}

#[test]
fn wof_volume_capability_and_unavailable_cases() {
    let dir = TestDir::new("caps");
    let guard = PathGuard::from_current_process();
    let opts = WofEstimateOptions::default();

    let app = dir.path().join("App");
    fs::create_dir_all(&app).unwrap();
    fs::write(app.join("a.dll"), vec![b'X'; 16 * 1024]).unwrap();

    // 1. Non-NTFS volumes return `unsupported_filesystem`.
    for fs_name in ["exFAT", "FAT32", "ReFS"] {
        let mut rt = MockWofRuntime::ntfs(dir.path().to_path_buf(), 500 * 1024 * 1024);
        for v in rt.volumes.values_mut() {
            v.filesystem = fs_name.to_string();
        }
        let err =
            estimate_wof_compression_with(&app, WofAlgorithm::Xpress8k, &guard, &opts, None, &rt)
                .expect_err(&format!("{fs_name} must fail"));
        assert_eq!(err.code(), "unsupported_filesystem");
    }

    // 2. NTFS with WOF probe failure returns `unsupported_filesystem` and cleans temp dir.
    let mut rt_nowof = MockWofRuntime::ntfs(dir.path().to_path_buf(), 500 * 1024 * 1024);
    rt_nowof.wof_supported = false;
    let err =
        estimate_wof_compression_with(&app, WofAlgorithm::Xpress8k, &guard, &opts, None, &rt_nowof)
            .expect_err("WOF unsupported must fail");
    assert_eq!(err.code(), "unsupported_filesystem");
    for d in rt_nowof.created_dirs.lock().unwrap().iter() {
        assert!(!d.exists());
    }

    // 3. All candidates > 64 MiB -> Ok(None, AllCandidatesTooLarge).
    let big_dir = dir.path().join("OnlyBig");
    fs::create_dir_all(&big_dir).unwrap();
    let big_file = File::create(big_dir.join("huge.pak")).unwrap();
    big_file.set_len(WOF_MAX_SAMPLE_TOTAL_BYTES + 4096).unwrap();
    drop(big_file);

    let rt_ok = MockWofRuntime::ntfs(dir.path().to_path_buf(), 500 * 1024 * 1024);
    let big_rep = estimate_wof_compression_with(
        &big_dir,
        WofAlgorithm::Xpress8k,
        &guard,
        &opts,
        None,
        &rt_ok,
    )
    .unwrap();
    let _ = fs::remove_dir_all(&big_dir);
    assert!(big_rep.estimated_reclaim.is_none());
    assert_eq!(
        big_rep.unavailable_reason,
        Some(WofEstimateUnavailableReason::AllCandidatesTooLarge)
    );
    assert_eq!(big_rep.eligible_files, 1);
    assert_eq!(big_rep.oversized_candidates, 1);

    // 4. PermissionDenied on copy -> Ok(None, PermissionDenied).
    let mut rt_deny = MockWofRuntime::ntfs(dir.path().to_path_buf(), 500 * 1024 * 1024);
    rt_deny.deny_copy_all = true;
    let deny_rep =
        estimate_wof_compression_with(&app, WofAlgorithm::Xpress8k, &guard, &opts, None, &rt_deny)
            .unwrap();
    assert!(deny_rep.estimated_reclaim.is_none());
    assert_eq!(
        deny_rep.unavailable_reason,
        Some(WofEstimateUnavailableReason::PermissionDenied)
    );

    // 5. Insufficient temp space (probe passes, sampling fails pre-check).
    let rt_tight = MockWofRuntime::ntfs(dir.path().to_path_buf(), 2 * 1024 * 1024);
    let tight_rep =
        estimate_wof_compression_with(&app, WofAlgorithm::Xpress8k, &guard, &opts, None, &rt_tight)
            .unwrap();
    assert!(tight_rep.estimated_reclaim.is_none());
    assert_eq!(
        tight_rep.unavailable_reason,
        Some(WofEstimateUnavailableReason::InsufficientTempSpace)
    );

    // 6. Mid-copy disk full -> Ok(None, InsufficientTempSpace) and temp dir cleaned up.
    let mut rt_full = MockWofRuntime::ntfs(dir.path().to_path_buf(), 500 * 1024 * 1024);
    rt_full.disk_full_on_copy_seq = Some(0);
    let full_rep =
        estimate_wof_compression_with(&app, WofAlgorithm::Xpress8k, &guard, &opts, None, &rt_full)
            .unwrap();
    assert!(full_rep.estimated_reclaim.is_none());
    assert_eq!(
        full_rep.unavailable_reason,
        Some(WofEstimateUnavailableReason::InsufficientTempSpace)
    );
    for d in rt_full.created_dirs.lock().unwrap().iter() {
        assert!(!d.exists());
    }

    // 7. Empty directory -> Ok(None, NoEligibleFiles).
    let empty_dir = dir.path().join("Empty");
    fs::create_dir_all(&empty_dir).unwrap();
    let empty_rep = estimate_wof_compression_with(
        &empty_dir,
        WofAlgorithm::Xpress8k,
        &guard,
        &opts,
        None,
        &rt_ok,
    )
    .unwrap();
    assert!(empty_rep.estimated_reclaim.is_none());
    assert_eq!(
        empty_rep.unavailable_reason,
        Some(WofEstimateUnavailableReason::NoEligibleFiles)
    );

    // 8. Mid-copy cooperative cancellation -> Err(Cancelled) and temp dir cleaned up.
    let cancel = CancelToken::new();
    let mut rt_cancel = MockWofRuntime::ntfs(dir.path().to_path_buf(), 500 * 1024 * 1024);
    rt_cancel.cancel_on_copy_seq = Some(0);
    let cancel_err = estimate_wof_compression_with(
        &app,
        WofAlgorithm::Xpress8k,
        &guard,
        &opts,
        Some(&cancel),
        &rt_cancel,
    )
    .expect_err("must return Cancelled");
    assert_eq!(cancel_err.code(), "operation_cancelled");
    for d in rt_cancel.created_dirs.lock().unwrap().iter() {
        assert!(!d.exists());
    }
}

#[test]
fn wof_ai_weight_bin_exclusion_and_anti_cheat_subdir_skip() {
    let dir = TestDir::new("ai-ac");
    let guard = PathGuard::from_current_process();
    let rt = MockWofRuntime::ntfs(dir.path().to_path_buf(), 500 * 1024 * 1024);

    let root = dir.path().join("GameAndModels");
    fs::create_dir_all(root.join("EasyAntiCheat")).unwrap();
    fs::create_dir_all(root.join("ModelDir").join("sub")).unwrap();
    fs::create_dir_all(root.join("NormalDir")).unwrap();
    fs::create_dir_all(root.join("CachedAiDir")).unwrap();

    // Anti-cheat subdir skipped without aborting parent estimate.
    fs::write(
        root.join("EasyAntiCheat").join("eac.dll"),
        vec![b'A'; 16 * 1024],
    )
    .unwrap();

    // Inline AI weight dir: 2 MiB `.gguf` + 64 KiB `.bin` (> 70% & >= 1 MiB) -> `.bin` excluded.
    let f = File::create(root.join("ModelDir").join("llama.gguf")).unwrap();
    f.set_len(2 * 1024 * 1024).unwrap();
    drop(f);
    fs::write(
        root.join("ModelDir").join("tokenizer.bin"),
        vec![b'B'; 64 * 1024],
    )
    .unwrap();
    fs::write(
        root.join("ModelDir").join("sub").join("nested.bin"),
        vec![b'B'; 16 * 1024],
    )
    .unwrap();

    // Normal dir: `.bin` IS eligible (keep `game.exe` large enough that the enclosing `root`
    // stays below the 70% AI-weight rollup threshold, matching `core-rules` bottom-up semantics).
    let g = File::create(root.join("NormalDir").join("game.exe")).unwrap();
    g.set_len(2 * 1024 * 1024).unwrap();
    drop(g);
    fs::write(
        root.join("NormalDir").join("assets.bin"),
        vec![b'D'; 32 * 1024],
    )
    .unwrap();

    // Caller-supplied known AI weight dir (no `.gguf` needed) -> `.bin` excluded.
    fs::write(
        root.join("CachedAiDir").join("pytorch_model.bin"),
        vec![b'E'; 16 * 1024],
    )
    .unwrap();

    let opts = WofEstimateOptions {
        known_ai_weight_dirs: vec![root.join("CachedAiDir").display().to_string()],
        ..Default::default()
    };

    let rep =
        estimate_wof_compression_with(&root, WofAlgorithm::Xpress8k, &guard, &opts, None, &rt)
            .unwrap();

    assert_eq!(rep.exclusions.anti_cheat_dirs, 1);
    assert_eq!(rep.exclusions.virtual_disk_or_ai_weight_ext, 1); // llama.gguf
    assert_eq!(rep.exclusions.ai_weight_bin_files, 3); // tokenizer.bin, nested.bin, pytorch_model.bin
    assert_eq!(rep.eligible_files, 2); // game.exe + assets.bin
    assert_eq!(rep.sampled_files, 2);
}

#[test]
fn wof_cross_volume_fallback_and_cluster_mismatch() {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let sys_temp = std::env::temp_dir();
    let target_drive = manifest_dir
        .to_string_lossy()
        .chars()
        .next()
        .unwrap()
        .to_ascii_uppercase();
    let temp_drive = sys_temp
        .to_string_lossy()
        .chars()
        .next()
        .unwrap()
        .to_ascii_uppercase();
    if target_drive == temp_drive {
        // Environment only exposes a single drive for workspace and TEMP; skip cross-volume check.
        return;
    }

    let ws_target = manifest_dir.join("..").join("..").join("target");
    if !ws_target.is_dir() {
        return;
    }
    let test_dir = TestDir::in_parent(&ws_target, "xvol");
    let app = test_dir.path().join("App");
    fs::create_dir_all(&app).unwrap();
    for i in 0..16 {
        fs::write(app.join(format!("f_{i:02}.dll")), vec![b'A'; 16 * 1024]).unwrap();
    }

    let mut rt = MockWofRuntime::ntfs(sys_temp, 500 * 1024 * 1024);
    let target_vol_key = format!("{target_drive}:");
    let temp_vol_key = format!("{temp_drive}:");
    rt.volumes
        .get_mut(&target_vol_key)
        .unwrap()
        .cluster_size_bytes = 65536;
    rt.volumes
        .get_mut(&temp_vol_key)
        .unwrap()
        .cluster_size_bytes = 4096;
    rt.deny_create_on_volumes.push(target_vol_key.clone());

    let guard = PathGuard::from_current_process();
    let rep = estimate_wof_compression_with(
        &app,
        WofAlgorithm::Xpress8k,
        &guard,
        &WofEstimateOptions::default(),
        None,
        &rt,
    )
    .unwrap();

    let env = rep.sampling_env.expect("sampling_env present");
    assert!(!env.temp_dir_on_same_volume);
    assert!(!env.wof_probe_on_target_volume);
    assert_eq!(env.target_cluster_size_bytes, 65536);
    assert_eq!(env.temp_cluster_size_bytes, 4096);
    assert!(env.cluster_size_mismatch);
    assert_eq!(
        rep.estimated_reclaim.as_ref().unwrap().confidence,
        WofEstimateConfidence::Low
    );
    assert!(rep
        .warnings
        .iter()
        .any(|w| w.contains("65536") && w.contains("4096")));
    for d in rt.created_dirs.lock().unwrap().iter() {
        assert!(!d.exists());
    }
}

#[cfg(windows)]
#[test]
fn wof_live_windows_ntfs_end_to_end() {
    use std::process::Command;

    let dir = TestDir::new("live");
    let app = dir.path().join("SampleApp");
    let sandbox_parent = dir.path().join("SandboxParent");
    fs::create_dir_all(app.join("EasyAntiCheat")).unwrap();
    fs::create_dir_all(&sandbox_parent).unwrap();

    // Compressible files (repeating ASCII).
    let pattern = b"DiskPulse-Live-WOF-Test-Payload-0123456789ABCDEF";
    let mut big_text = Vec::with_capacity(128 * 1024);
    while big_text.len() < 128 * 1024 {
        big_text.extend_from_slice(pattern);
    }
    big_text.truncate(128 * 1024);
    let comp_path = app.join("engine.dll");
    fs::write(&comp_path, &big_text).unwrap();
    fs::write(app.join("exact4k.dll"), &big_text[..4096]).unwrap();

    // Incompressible pseudo-random file (triggers ERROR_COMPRESSION_NOT_BENEFICIAL = 344).
    let mut rng_state: u64 = 0x9E37_79B9_7F4A_7C15;
    let mut random_buf = vec![0u8; 64 * 1024];
    for b in &mut random_buf {
        rng_state ^= rng_state << 13;
        rng_state ^= rng_state >> 7;
        rng_state ^= rng_state << 17;
        *b = (rng_state & 0xFF) as u8;
    }
    fs::write(app.join("random.dat"), &random_buf).unwrap();

    // Exclusions: too small (4095), extensions, anti-cheat, hardlink, WOF, NTFS-compressed, sparse.
    fs::write(app.join("tiny.dll"), &big_text[..4095]).unwrap();
    fs::write(app.join("archive.zip"), &big_text[..8192]).unwrap();
    fs::write(app.join("cache.sqlite"), &big_text[..8192]).unwrap();
    fs::write(app.join("model.gguf"), &big_text[..8192]).unwrap();
    fs::write(app.join("EasyAntiCheat").join("eac.dll"), &big_text[..8192]).unwrap();

    let hl_a = app.join("shared_a.dll");
    let hl_b = app.join("shared_b.dll");
    fs::write(&hl_a, &big_text[..16 * 1024]).unwrap();
    fs::hard_link(&hl_a, &hl_b).unwrap();

    let sysroot = std::env::var("SYSTEMROOT").unwrap_or_else(|_| r"C:\Windows".to_string());
    let compact = PathBuf::from(&sysroot).join(r"System32\compact.exe");
    let fsutil = PathBuf::from(&sysroot).join(r"System32\fsutil.exe");

    let already_wof = app.join("already_wof.dll");
    fs::write(&already_wof, &big_text).unwrap();
    let wof_status = Command::new(&compact)
        .args(["/c", "/f", "/exe:xpress8k"])
        .arg(&already_wof)
        .output();

    let ntfs_comp = app.join("ntfs_comp.dll");
    fs::write(&ntfs_comp, &big_text).unwrap();
    let ntfs_status = Command::new(&compact)
        .args(["/c", "/f"])
        .arg(&ntfs_comp)
        .output();

    let sparse_file = app.join("sparse.dll");
    fs::write(&sparse_file, &big_text).unwrap();
    let sparse_status = Command::new(&fsutil)
        .args(["sparse", "setflag"])
        .arg(&sparse_file)
        .output();

    let guard = PathGuard::from_current_process();
    let opts = WofEstimateOptions {
        preferred_same_volume_temp_dir: Some(sandbox_parent.clone()),
        ..Default::default()
    };

    let rep = estimate_wof_compression(&app, WofAlgorithm::Xpress8k, &guard, &opts, None)
        .expect("live NTFS WOF estimate should succeed");

    assert!(rep.filesystem.eq_ignore_ascii_case("NTFS"));
    assert_eq!(rep.algorithm, WofAlgorithm::Xpress8k);
    assert_eq!(rep.min_file_logical_bytes, 4096);
    assert_eq!(rep.exclusions.too_small, 1);
    assert_eq!(rep.exclusions.already_compressed_ext, 1);
    assert_eq!(rep.exclusions.database_or_random_write_ext, 1);
    assert_eq!(rep.exclusions.virtual_disk_or_ai_weight_ext, 1);
    assert_eq!(rep.exclusions.anti_cheat_dirs, 1);
    assert_eq!(rep.exclusions.hardlinks, 2);

    if wof_status.as_ref().is_ok_and(|o| o.status.success())
        && classify_reparse_point(&already_wof).ok() == Some(ReparsePointKind::WofFileCompressed)
    {
        assert_eq!(rep.exclusions.already_wof, 1);
    }
    if ntfs_status.as_ref().is_ok_and(|o| o.status.success()) {
        assert_eq!(rep.exclusions.ntfs_compressed, 1);
    }
    if sparse_status.as_ref().is_ok_and(|o| o.status.success()) {
        assert_eq!(rep.exclusions.sparse_files, 1);
    }

    assert_eq!(rep.eligible_files, 3); // engine.dll + exact4k.dll + random.dat
    assert_eq!(rep.sampled_files, 3);
    let range = rep.estimated_reclaim.as_ref().expect("range present");
    assert_eq!(range.basis, "sampled_wof");
    assert!(range.min_bytes > 0);
    assert!(range.min_bytes <= range.max_bytes);
    let ratio = rep.saving_ratio.unwrap();
    assert!(
        ratio > 0.2 && ratio < 0.9,
        "unexpected saving_ratio={ratio}"
    );
    assert!(!rep.worth_compressing, "tiny sample < 100 MiB");

    let env = rep.sampling_env.as_ref().unwrap();
    assert!(env.temp_dir_on_same_volume);
    assert!(!env.cluster_size_mismatch);
    assert!(env.wof_probe_on_target_volume);

    // Original file must remain completely untouched and uncompressed.
    assert_eq!(
        classify_reparse_point(&comp_path).unwrap(),
        ReparsePointKind::None
    );
    assert_eq!(fs::read(&comp_path).unwrap(), big_text);

    // No leftover RAII temp dir in sandbox_parent.
    let leftovers: Vec<_> = fs::read_dir(&sandbox_parent).unwrap().collect();
    assert!(leftovers.is_empty(), "leftover temp dirs: {leftovers:?}");
}
