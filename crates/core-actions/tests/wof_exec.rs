//! Unit and real-NTFS integration tests for `E4.4c` WOF dual-template controlled batch executor
//! (`WofCompactUser` / `WofCompactPrivileged`, strict input/batch/cmdline/frame limits, independent
//! privileged app-root whitelist, handle-based native WOF API, and verified `compact.exe` fallback).

use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

use core_actions::{
    estimate_compact_cmdline_utf16_len, execute_wof_batch_with, parse_wof_file_provider_info,
    probe_wof_target_entry, resolve_trusted_user_profile_for_sid, split_wof_target_batches,
    validate_wof_batch_request, validate_wof_relative_path, validate_wof_target_root, ActionError,
    CommandExecutor, CommandTemplate, MockProcessRunner, MockRecycleBinCleaner, MockVhdxCompactor,
    PathGuard, ProcessOutput, ReparsePointKind, WindowsWofBatchBackend, WofAlgorithm,
    WofBatchBackend, WofCompactBatchRequest, WofCompactMode, WofExecutionEngine,
    WofExpectedBeforeState, WofFileIdentitySnapshot, WofFileOutcomeStatus, WofInspectError,
    WofNativeApplyResult, WofRootSnapshot, WofTargetEntry, WOF_CURRENT_VERSION,
    WOF_MAX_BATCH_FILES, WOF_MAX_CMDLINE_UTF16_CHARS, WOF_PROVIDER_FILE, WOF_PROVIDER_WIM,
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
            "dp-e44c-{label}-{}-{nanos:x}-{}",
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

fn alice_guard() -> PathGuard {
    PathGuard::from_user_profile(r"C:\Users\Alice")
}

fn sample_entry(rel: &str, file_id: u64) -> WofTargetEntry {
    WofTargetEntry {
        rel_path: rel.to_string(),
        file_id,
        volume_serial: 0x1234_5678,
        expected_before_state: WofExpectedBeforeState::Uncompressed {
            logical_bytes: Some(65_536),
        },
    }
}

fn sample_req(root: &str, entries: Vec<WofTargetEntry>) -> WofCompactBatchRequest {
    WofCompactBatchRequest {
        mode: WofCompactMode::Compress,
        algorithm: WofAlgorithm::Xpress8k,
        target_root: root.to_string(),
        relative_paths: entries,
        allow_compact_fallback: true,
    }
}

#[test]
fn dual_templates_preserve_const_requires_elevation_and_reject_file_list_path() {
    // Compile-time check that `requires_elevation` remains a `const fn`.
    const fn check_const_fn(tpl: &CommandTemplate) -> bool {
        tpl.requires_elevation()
    }

    let user_tpl = CommandTemplate::WofCompactUser(sample_req(
        r"D:\Apps\MyApp",
        vec![sample_entry(r"bin\app.dll", 101)],
    ));
    let priv_tpl = CommandTemplate::WofCompactPrivileged(sample_req(
        r"C:\Program Files\MyApp",
        vec![sample_entry(r"bin\app.dll", 102)],
    ));

    assert!(!check_const_fn(&user_tpl));
    assert!(check_const_fn(&priv_tpl));
    assert_eq!(user_tpl.template_id(), "wof_compact_user");
    assert_eq!(priv_tpl.template_id(), "wof_compact_privileged");

    // JSON roundtrip works for both templates.
    let priv_json = serde_json::to_string(&priv_tpl).unwrap();
    let back: CommandTemplate = serde_json::from_str(&priv_json).unwrap();
    assert_eq!(back, priv_tpl);

    // `file_list_path` is strictly rejected by serde (`deny_unknown_fields`).
    let malicious_json = r#"{
        "template_id": "wof_compact_privileged",
        "mode": "compress",
        "algorithm": "xpress8k",
        "target_root": "C:\\Program Files\\MyApp",
        "file_list_path": "C:\\Temp\\evil_list.txt",
        "relative_paths": []
    }"#;
    let err = serde_json::from_str::<CommandTemplate>(malicious_json).unwrap_err();
    assert!(
        err.to_string().contains("file_list_path"),
        "expected unknown field error mentioning file_list_path, got: {err}"
    );

    // `file_list_path` is also strictly rejected by `from_template_id`.
    let mut params = BTreeMap::new();
    params.insert("mode".to_string(), "compress".to_string());
    params.insert(
        "target_root".to_string(),
        r"C:\Program Files\MyApp".to_string(),
    );
    params.insert(
        "file_list_path".to_string(),
        r"C:\Temp\evil.txt".to_string(),
    );
    let err = CommandTemplate::from_template_id("wof_compact_privileged", &params).unwrap_err();
    assert_eq!(err.code(), "invalid_command_parameter");
    assert!(err.to_string().contains("file_list_path"));
}

#[test]
fn strict_path_validation_rejects_wildcards_device_prefixes_ads_traversal_and_bad_segments() {
    // Reject bad target_root values.
    for bad_root in [
        "",
        "   ",
        r"C:\",
        r"C:",
        r"relative\dir",
        r"\\?\C:\Program Files\App",
        r"\\.\C:\Program Files\App",
        r"\??\C:\Program Files\App",
        r"\\fileserver\share\App",
        r"C:\Program Files\App*",
        r"C:\Program Files\App?",
        r"C:\Program Files\App:stream",
        r"C:\Program Files\..\Windows",
        r"C:\Program Files\App.",
        r"C:\Program Files\App ",
        r"C:\Program Files\CON",
        "C:\\Program Files\\App\0hidden",
    ] {
        assert!(
            validate_wof_target_root(bad_root, "wof_compact_user").is_err(),
            "target_root '{bad_root}' must be rejected"
        );
    }

    assert_eq!(
        validate_wof_target_root(r"c:/Program Files/MyApp/", "wof_compact_user").unwrap(),
        r"C:\Program Files\MyApp"
    );

    // Reject bad rel_path values.
    for bad_rel in [
        "",
        r"\leading.dll",
        "/leading.dll",
        r"trailing\",
        "trailing/",
        r"C:\abs.dll",
        r"sub\file.dll:ads",
        "file*.dll",
        "file?.dll",
        r"..\escape.dll",
        r"sub\..\..\escape.dll",
        r".\dot.dll",
        r"sub\.\dot.dll",
        r"sub\\double.dll",
        r"\\?\C:\foo.dll",
        r"\\.\PhysicalDrive0",
        r"\??\C:\foo.dll",
        r"sub\trailing_dot.",
        r"sub\trailing_space ",
        r"sub\NUL.txt",
        r"sub\COM1.dll",
        "bad\x01ctrl.dll",
    ] {
        assert!(
            validate_wof_relative_path(bad_rel, "wof_compact_user").is_err(),
            "rel_path '{bad_rel}' must be rejected"
        );
    }

    assert_eq!(
        validate_wof_relative_path("bin/sub/app.dll", "wof_compact_user").unwrap(),
        r"bin\sub\app.dll"
    );
}

#[test]
fn batch_limits_enforce_256_files_32000_utf16_cmdline_and_mode_state_alignment() {
    let guard = alice_guard();

    // 1. Empty batch rejected.
    let empty = sample_req(r"D:\Apps\MyApp", Vec::new());
    assert!(
        validate_wof_batch_request(&empty, "wof_compact_user", &guard, false, false, None).is_err()
    );

    // 2. 256 files allowed; 257 files rejected.
    let entries_256: Vec<WofTargetEntry> = (1..=WOF_MAX_BATCH_FILES)
        .map(|i| sample_entry(&format!("f{i}.dll"), i as u64))
        .collect();
    let ok_256 = sample_req(r"D:\Apps\MyApp", entries_256.clone());
    assert!(
        validate_wof_batch_request(&ok_256, "wof_compact_user", &guard, false, false, None).is_ok()
    );

    let mut entries_257 = entries_256;
    entries_257.push(sample_entry("f257.dll", 257));
    let too_many = sample_req(r"D:\Apps\MyApp", entries_257);
    let err = validate_wof_batch_request(&too_many, "wof_compact_user", &guard, false, false, None)
        .unwrap_err();
    assert_eq!(err.code(), "invalid_command_parameter");
    assert!(err.to_string().contains("256"));

    // 3. Duplicate case-insensitive relative paths rejected.
    let dup = sample_req(
        r"D:\Apps\MyApp",
        vec![
            sample_entry(r"Bin\App.dll", 1),
            sample_entry(r"bin\app.dll", 2),
        ],
    );
    assert!(
        validate_wof_batch_request(&dup, "wof_compact_user", &guard, false, false, None).is_err()
    );

    // 4. `file_id == 0` rejected.
    let zero_id = sample_req(r"D:\Apps\MyApp", vec![sample_entry("app.dll", 0)]);
    assert!(
        validate_wof_batch_request(&zero_id, "wof_compact_user", &guard, false, false, None)
            .is_err()
    );

    // 5. Mode vs expected_before_state mismatch rejected.
    let wrong_state = WofCompactBatchRequest {
        mode: WofCompactMode::Compress,
        algorithm: WofAlgorithm::Xpress8k,
        target_root: r"D:\Apps\MyApp".to_string(),
        relative_paths: vec![WofTargetEntry {
            rel_path: "a.dll".to_string(),
            file_id: 1,
            volume_serial: 1,
            expected_before_state: WofExpectedBeforeState::WofFileCompressed {
                algorithm: Some(WofAlgorithm::Xpress8k),
                logical_bytes: None,
            },
        }],
        allow_compact_fallback: true,
    };
    assert!(validate_wof_batch_request(
        &wrong_state,
        "wof_compact_user",
        &guard,
        false,
        false,
        None
    )
    .is_err());

    // 6. Command line >= 32,000 UTF-16 chars rejected even when file count <= 256.
    // 200 entries * ~175 chars each = ~35,000 UTF-16 chars > 32,000.
    let long_seg = "a".repeat(150);
    let long_entries: Vec<WofTargetEntry> = (1..=200)
        .map(|i| sample_entry(&format!(r"{long_seg}\file_{i:04}.dll"), i as u64))
        .collect();
    let rel_refs: Vec<&str> = long_entries.iter().map(|e| e.rel_path.as_str()).collect();
    let est_len = estimate_compact_cmdline_utf16_len(
        r"C:\Windows\System32\compact.exe",
        WofCompactMode::Compress,
        WofAlgorithm::Xpress8k,
        r"D:\Apps\LongRootDir",
        &rel_refs,
    );
    assert!(est_len >= WOF_MAX_CMDLINE_UTF16_CHARS);

    let cmdline_over = sample_req(r"D:\Apps\LongRootDir", long_entries.clone());
    let cmd_err = validate_wof_batch_request(
        &cmdline_over,
        "wof_compact_user",
        &guard,
        false,
        false,
        None,
    )
    .unwrap_err();
    assert_eq!(cmd_err.code(), "invalid_command_parameter");
    assert!(cmd_err.to_string().contains("32000"));

    // 7. `split_wof_target_batches` splits automatically so EVERY batch satisfies both caps.
    let split = split_wof_target_batches(
        WofCompactMode::Compress,
        WofAlgorithm::Xpress8k,
        r"D:\Apps\LongRootDir",
        &long_entries,
        None,
    )
    .unwrap();
    assert!(split.len() >= 2);
    let total: usize = split.iter().map(Vec::len).sum();
    assert_eq!(total, 200);
    for batch in &split {
        assert!(batch.len() <= WOF_MAX_BATCH_FILES);
        let req = sample_req(r"D:\Apps\LongRootDir", batch.clone());
        assert!(
            validate_wof_batch_request(&req, "wof_compact_user", &guard, false, false, None)
                .is_ok()
        );
    }
}

#[test]
fn privileged_app_root_whitelist_and_nested_anti_cheat_guardrails_are_enforced_independently() {
    let user_ctx = UserContext {
        user_sid: "S-1-5-21-1-2-3-1001".to_string(),
        user_profile: r"C:\Users\Alice".to_string(),
        local_app_data: r"C:\Users\Alice\AppData\Local".to_string(),
        username: Some("Alice".to_string()),
        user_env_overrides: BTreeMap::new(),
    };

    // P1-2: Untrusted client `UserContext` paths (`user_profile` / `local_app_data`) MUST NEVER
    // expand `privileged_wof_app_roots()`! Only machine `%PROGRAMFILES%` roots are authorized
    // without an OS-verified ProfileList profile.
    let unverified_guard = PathGuard::from_user_context(&user_ctx);
    let spoofed_ctx = UserContext {
        user_sid: "S-1-5-21-1-2-3-1001".to_string(),
        user_profile: r"C:\SpoofedUser".to_string(),
        local_app_data: r"C:\ArbitraryParent".to_string(),
        username: Some("Alice".to_string()),
        user_env_overrides: BTreeMap::new(),
    };
    let spoofed_guard = PathGuard::from_user_context(&spoofed_ctx);
    for forged_root in [
        r"C:\ArbitraryParent\Programs\VictimApp",
        r"C:\SpoofedUser\AppData\Local\Programs\VictimApp",
        r"C:\Users\Alice\AppData\Local\Programs\VSCode",
    ] {
        let req = sample_req(forged_root, vec![sample_entry(r"bin\app.dll", 10)]);
        let err = validate_wof_batch_request(
            &req,
            "wof_compact_privileged",
            &spoofed_guard,
            true,
            false,
            None,
        )
        .expect_err(&format!(
            "unverified client user_context must NOT allow '{forged_root}'"
        ));
        assert_eq!(err.code(), "invalid_command_parameter");
        assert!(err.to_string().contains("privileged_root_not_allowed"));
    }
    let unverified_alice_err = validate_wof_batch_request(
        &sample_req(
            r"C:\Users\Alice\AppData\Local\Programs\VSCode",
            vec![sample_entry(r"bin\app.dll", 10)],
        ),
        "wof_compact_privileged",
        &unverified_guard,
        true,
        false,
        None,
    )
    .unwrap_err();
    assert_eq!(unverified_alice_err.code(), "invalid_command_parameter");

    // Once the OS-verified profile (`HKLM\...\ProfileList\<SID>`) is attached, machine Program
    // Files roots and THAT verified user's `AppData\Local\Programs` are allowed, while any
    // forged `local_app_data` / `user_profile` from client JSON remains rejected.
    let guard = PathGuard::from_user_context(&spoofed_ctx)
        .with_verified_privileged_user_profile(r"C:\Users\Alice");

    // Allowed privileged app roots (strictly under whitelist, non-blacklisted).
    for ok_root in [
        r"C:\Program Files\MyApp",
        r"C:\Program Files (x86)\LegacyApp",
        r"C:\Users\Alice\AppData\Local\Programs\VSCode",
    ] {
        let req = sample_req(ok_root, vec![sample_entry(r"bin\app.dll", 10)]);
        assert!(
            validate_wof_batch_request(&req, "wof_compact_privileged", &guard, true, false, None)
                .is_ok(),
            "expected privileged root '{ok_root}' to be allowed"
        );
    }

    // Rejected privileged roots (blacklist OR outside app-root whitelist, including forged client paths).
    for (bad_root, expect_code) in [
        (r"C:\Program Files", "blacklist_blocked"),
        (r"C:\Program Files\WindowsApps\App", "blacklist_blocked"),
        (r"C:\Windows\System32", "blacklist_blocked"),
        (r"C:\Program Files\Game\EasyAntiCheat", "blacklist_blocked"),
        (
            r"C:\Users\Alice\AppData\Local\Packages\App",
            "blacklist_blocked",
        ),
        (r"C:\Users\Alice\OneDrive\App", "blacklist_blocked"),
        (
            r"C:\Users\Alice\Documents\Private",
            "invalid_command_parameter",
        ),
        (r"C:\Temp\Arbitrary", "invalid_command_parameter"),
        (r"D:\RandomDir\App", "invalid_command_parameter"),
        (
            r"C:\ArbitraryParent\Programs\VictimApp",
            "invalid_command_parameter",
        ),
        (
            r"C:\SpoofedUser\AppData\Local\Programs\VictimApp",
            "invalid_command_parameter",
        ),
        (
            r"C:\Users\Bob\AppData\Local\Programs\BobApp",
            "invalid_command_parameter",
        ),
    ] {
        let req = sample_req(bad_root, vec![sample_entry(r"bin\app.dll", 10)]);
        let err =
            validate_wof_batch_request(&req, "wof_compact_privileged", &guard, true, false, None)
                .expect_err(&format!("expected '{bad_root}' to be rejected"));
        assert_eq!(
            err.code(),
            expect_code,
            "unexpected error for '{bad_root}': {err}"
        );
    }

    // Nested anti-cheat relative path inside an otherwise allowed Program Files app root is blocked!
    let nested_eac = sample_req(
        r"C:\Program Files\MyGame",
        vec![sample_entry(r"EasyAntiCheat\eac.dll", 55)],
    );
    let eac_err = validate_wof_batch_request(
        &nested_eac,
        "wof_compact_privileged",
        &guard,
        true,
        false,
        None,
    )
    .unwrap_err();
    assert_eq!(eac_err.code(), "blacklist_blocked");
}

#[test]
fn resolve_trusted_user_profile_for_sid_rejects_malformed_or_unknown_sids() {
    for bad_sid in [
        "",
        "not-a-sid",
        r"S-1-5-21-1\..\Evil",
        "S-1-5-21-999999999-999999999-999999999-99999",
    ] {
        assert_eq!(
            resolve_trusted_user_profile_for_sid(bad_sid),
            None,
            "expected None for SID '{bad_sid}'"
        );
    }

    // Unknown SID fails closed in `from_privileged_ipc_context`: only machine Program Files roots
    // remain in the privileged WOF whitelist, regardless of forged client paths.
    let spoofed = UserContext {
        user_sid: "S-1-5-21-999999999-999999999-999999999-99999".to_string(),
        user_profile: r"C:\ForgedProfile".to_string(),
        local_app_data: r"C:\ForgedLocal".to_string(),
        username: Some("Forged".to_string()),
        user_env_overrides: BTreeMap::new(),
    };
    let guard = PathGuard::from_privileged_ipc_context(&spoofed, &spoofed.user_sid);
    let roots = guard.privileged_wof_app_roots();
    assert!(
        roots
            .iter()
            .all(|r| !r.contains("forgedprofile") && !r.contains("forgedlocal")),
        "privileged roots must not contain client-supplied paths: {roots:?}"
    );
    assert!(guard
        .ensure_privileged_wof_root_allowed(r"C:\ForgedLocal\Programs\Target")
        .is_err());
    assert!(guard
        .ensure_privileged_wof_root_allowed(r"C:\ForgedProfile\AppData\Local\Programs\Target")
        .is_err());
}

struct MockWofBackend {
    root: WofRootSnapshot,
    native_outcomes: Mutex<HashMap<String, WofNativeApplyResult>>,
    inspect_sequences:
        Mutex<HashMap<String, Vec<Result<WofFileIdentitySnapshot, WofInspectError>>>>,
}

impl MockWofBackend {
    fn new(root_path: &str, volume_serial: u32) -> Self {
        Self {
            root: WofRootSnapshot {
                canonical_final_path: root_path.to_ascii_lowercase(),
                volume_serial,
                filesystem: "NTFS".to_string(),
            },
            native_outcomes: Mutex::new(HashMap::new()),
            inspect_sequences: Mutex::new(HashMap::new()),
        }
    }

    fn set_native(&self, rel: &str, res: WofNativeApplyResult) {
        self.native_outcomes
            .lock()
            .unwrap()
            .insert(rel.to_ascii_lowercase(), res);
    }

    fn set_inspect_seq(
        &self,
        rel: &str,
        seq: Vec<Result<WofFileIdentitySnapshot, WofInspectError>>,
    ) {
        self.inspect_sequences
            .lock()
            .unwrap()
            .insert(rel.to_ascii_lowercase(), seq);
    }
}

impl WofBatchBackend for MockWofBackend {
    fn inspect_target_root(&self, _root: &Path) -> Result<WofRootSnapshot, ActionError> {
        Ok(self.root.clone())
    }

    fn apply_native_on_handle(
        &self,
        _root: &WofRootSnapshot,
        _full_path: &Path,
        entry: &WofTargetEntry,
        _mode: WofCompactMode,
        _algorithm: WofAlgorithm,
        _guard: &PathGuard,
    ) -> WofNativeApplyResult {
        self.native_outcomes
            .lock()
            .unwrap()
            .remove(&entry.rel_path.to_ascii_lowercase())
            .unwrap_or(WofNativeApplyResult::NotFound("not seeded".to_string()))
    }

    fn inspect_file_identity(
        &self,
        full_path: &Path,
    ) -> Result<WofFileIdentitySnapshot, WofInspectError> {
        let s = full_path.to_string_lossy().to_ascii_lowercase();
        let mut map = self.inspect_sequences.lock().unwrap();
        for (k, seq) in map.iter_mut() {
            if s.ends_with(k) && !seq.is_empty() {
                return seq.remove(0);
            }
        }
        Err(WofInspectError::NotFound(format!("not seeded: {s}")))
    }
}

fn make_snap_uncompressed(
    root: &str,
    rel: &str,
    file_id: u64,
    vol: u32,
    bytes: u64,
) -> WofFileIdentitySnapshot {
    WofFileIdentitySnapshot {
        file_id,
        volume_serial: vol,
        logical_bytes: bytes,
        physical_bytes: bytes,
        hard_link_count: 1,
        win_attributes: 0x20,
        mtime_ms: 1_700_000_000_000,
        is_dir: false,
        reparse_kind: ReparsePointKind::None,
        backing_provider: 0,
        backing_algorithm: None,
        final_path: format!(r"{root}\{rel}").to_ascii_lowercase(),
    }
}

fn make_snap_wof(
    mut base: WofFileIdentitySnapshot,
    file_id: u64,
    physical: u64,
    algo: WofAlgorithm,
) -> WofFileIdentitySnapshot {
    base.file_id = file_id;
    base.physical_bytes = physical;
    base.reparse_kind = ReparsePointKind::WofFileCompressed;
    base.backing_provider = WOF_PROVIDER_FILE;
    base.backing_algorithm = Some(algo);
    base
}

#[test]
fn compact_exe_fallback_ignores_exit_code_and_re_verifies_every_file_individually() {
    let guard = alice_guard();
    let root = r"D:\Apps\FallbackDemo";
    let vol = 0xAABB_CCDD;
    let backend = MockWofBackend::new(root, vol);

    let e_ok = WofTargetEntry {
        rel_path: r"bin\ok.dll".to_string(),
        file_id: 10,
        volume_serial: vol,
        expected_before_state: WofExpectedBeforeState::Uncompressed {
            logical_bytes: Some(65_536),
        },
    };
    let e_lied = WofTargetEntry {
        rel_path: r"bin\uncompressed_despite_exit0.dll".to_string(),
        file_id: 20,
        volume_serial: vol,
        expected_before_state: WofExpectedBeforeState::Uncompressed {
            logical_bytes: Some(65_536),
        },
    };
    let e_swapped = WofTargetEntry {
        rel_path: r"bin\swapped_file_id.dll".to_string(),
        file_id: 30,
        volume_serial: vol,
        expected_before_state: WofExpectedBeforeState::Uncompressed {
            logical_bytes: Some(65_536),
        },
    };

    let b_ok = make_snap_uncompressed(root, &e_ok.rel_path, 10, vol, 65_536);
    let a_ok = make_snap_wof(b_ok.clone(), 10, 16_384, WofAlgorithm::Xpress8k);
    let b_lied = make_snap_uncompressed(root, &e_lied.rel_path, 20, vol, 65_536);
    let b_swapped = make_snap_uncompressed(root, &e_swapped.rel_path, 30, vol, 65_536);
    // After compact.exe ran, e_swapped has a brand new file_id (replaced during window)!
    let a_swapped = make_snap_wof(b_swapped.clone(), 9999, 16_384, WofAlgorithm::Xpress8k);

    backend.set_native(
        &e_ok.rel_path,
        WofNativeApplyResult::Unsupported {
            before: b_ok.clone(),
            reason: "simulated unsupported".into(),
        },
    );
    backend.set_native(
        &e_lied.rel_path,
        WofNativeApplyResult::Unsupported {
            before: b_lied.clone(),
            reason: "simulated unsupported".into(),
        },
    );
    backend.set_native(
        &e_swapped.rel_path,
        WofNativeApplyResult::Unsupported {
            before: b_swapped.clone(),
            reason: "simulated unsupported".into(),
        },
    );

    // Pre-fallback check + post-fallback re-verification snapshots.
    backend.set_inspect_seq(&e_ok.rel_path, vec![Ok(b_ok), Ok(a_ok)]);
    backend.set_inspect_seq(&e_lied.rel_path, vec![Ok(b_lied.clone()), Ok(b_lied)]);
    backend.set_inspect_seq(&e_swapped.rel_path, vec![Ok(b_swapped), Ok(a_swapped)]);

    // Mock compact.exe returns exit code 0 for the whole batch!
    let runner = MockProcessRunner::new();
    runner.enqueue_response(
        "compact.exe",
        Ok(ProcessOutput::success("compact /I exited 0")),
    );

    let req = WofCompactBatchRequest {
        mode: WofCompactMode::Compress,
        algorithm: WofAlgorithm::Xpress8k,
        target_root: root.to_string(),
        relative_paths: vec![e_ok, e_lied, e_swapped],
        allow_compact_fallback: true,
    };
    let validated =
        validate_wof_batch_request(&req, "wof_compact_user", &guard, false, false, None).unwrap();

    let report = execute_wof_batch_with(
        &validated,
        "wof_compact_user",
        &guard,
        &backend,
        &runner,
        Path::new(r"C:\Windows"),
        None,
        &mut |_| {},
    )
    .unwrap();

    assert!(report.used_compact_fallback);
    assert_eq!(report.succeeded_count, 1);
    assert_eq!(report.skipped_count, 1);
    assert_eq!(report.failed_count, 1);
    assert_eq!(report.entries[0].status, WofFileOutcomeStatus::Compressed);
    assert_eq!(
        report.entries[0].engine,
        Some(WofExecutionEngine::CompactExeFallback)
    );
    assert_eq!(report.entries[0].after_physical_bytes, Some(16_384));
    assert_eq!(
        report.entries[1].status,
        WofFileOutcomeStatus::Failed,
        "compact.exe exit 0 must NOT falsely mark an uncompressed file as Compressed"
    );
    assert_eq!(
        report.entries[2].status,
        WofFileOutcomeStatus::SkippedIdentityMismatch,
        "file whose file_id changed during compact.exe must be marked SkippedIdentityMismatch"
    );

    // Verify compact.exe was invoked via absolute System32 path (no PATH hijack).
    let calls = runner.recorded_invocations();
    assert_eq!(calls.len(), 1);
    assert_eq!(calls[0].program, r"C:\Windows\System32\compact.exe");
    assert_eq!(calls[0].args[0], "/C");
    assert_eq!(calls[0].args[1], "/I");
    assert_eq!(calls[0].args[2], "/EXE:xpress8k");
    assert!(calls[0].allow_nonzero_exit);
}

#[test]
fn parse_wof_file_provider_info_extracts_provider_and_algorithm() {
    let mut buf = [0u8; 20];
    buf[0..4].copy_from_slice(&WOF_CURRENT_VERSION.to_le_bytes());
    buf[4..8].copy_from_slice(&WOF_PROVIDER_FILE.to_le_bytes());
    buf[8..12].copy_from_slice(&1u32.to_le_bytes());
    buf[12..16].copy_from_slice(&WofAlgorithm::Lzx.file_provider_id().to_le_bytes());
    let parsed = parse_wof_file_provider_info(&buf).unwrap();
    assert_eq!(parsed.version, WOF_CURRENT_VERSION);
    assert_eq!(parsed.provider, WOF_PROVIDER_FILE);
    assert_eq!(parsed.algorithm, Some(WofAlgorithm::Lzx));

    // WIM provider must NOT yield a file-provider algorithm.
    let mut wim = [0u8; 8];
    wim[0..4].copy_from_slice(&WOF_CURRENT_VERSION.to_le_bytes());
    wim[4..8].copy_from_slice(&WOF_PROVIDER_WIM.to_le_bytes());
    let wim_parsed = parse_wof_file_provider_info(&wim).unwrap();
    assert_eq!(wim_parsed.provider, WOF_PROVIDER_WIM);
    assert_eq!(wim_parsed.algorithm, None);
}

#[test]
fn cancellation_aborts_wof_batch_cleanly() {
    let guard = alice_guard();
    let root = r"D:\Apps\CancelDemo";
    let backend = MockWofBackend::new(root, 0x1111);
    let runner = MockProcessRunner::new();
    let req = sample_req(root, vec![sample_entry("a.dll", 1)]);
    let validated =
        validate_wof_batch_request(&req, "wof_compact_user", &guard, false, false, None).unwrap();

    let cancel = CancelToken::new();
    cancel.cancel();
    let err = execute_wof_batch_with(
        &validated,
        "wof_compact_user",
        &guard,
        &backend,
        &runner,
        Path::new(r"C:\Windows"),
        Some(&cancel),
        &mut |_| {},
    )
    .unwrap_err();
    assert!(matches!(err, ActionError::Cancelled { .. }));
}

#[cfg(windows)]
#[test]
fn real_ntfs_native_handle_compress_decompress_and_identity_mismatch_e2e() {
    let dir = TempDir::new("real_ntfs");
    let sub = dir.0.join("bin");
    fs::create_dir_all(&sub).unwrap();
    let compressible = sub.join("app.dll");
    let pattern = b"DiskPulse-E44c-WOF-Compressible-Payload-0123456789ABCDEF";
    let mut payload = Vec::with_capacity(192 * 1024);
    while payload.len() < 192 * 1024 {
        payload.extend_from_slice(pattern);
    }
    fs::write(&compressible, &payload).unwrap();

    let guard = PathGuard::from_current_process();
    let entry = probe_wof_target_entry(&dir.0, r"bin\app.dll", WofCompactMode::Compress).unwrap();
    let req = WofCompactBatchRequest {
        mode: WofCompactMode::Compress,
        algorithm: WofAlgorithm::Xpress8k,
        target_root: dir.0.display().to_string(),
        relative_paths: vec![entry.clone()],
        allow_compact_fallback: false, // Prove pure native handle IOCTL works without compact.exe!
    };

    let exec = CommandExecutor::new(
        guard.clone(),
        MockProcessRunner::new(),
        MockVhdxCompactor::succeeding(0, 0),
        MockRecycleBinCleaner::new(),
    )
    .with_wof_backend(WindowsWofBatchBackend);

    let comp_report = exec
        .execute(&CommandTemplate::WofCompactUser(req), None)
        .unwrap();
    let wof = comp_report.wof_report.expect("wof_report present");
    assert!(!wof.used_compact_fallback);
    assert_eq!(wof.succeeded_count, 1);
    assert_eq!(wof.entries[0].status, WofFileOutcomeStatus::Compressed);
    assert_eq!(
        wof.entries[0].engine,
        Some(WofExecutionEngine::NativeHandleIoctl)
    );
    assert_eq!(wof.entries[0].after_provider, Some(WOF_PROVIDER_FILE));
    assert_eq!(wof.entries[0].after_algorithm, Some(WofAlgorithm::Xpress8k));
    assert!(
        wof.after_physical_bytes < wof.before_physical_bytes,
        "expected physical bytes to shrink: before={} after={}",
        wof.before_physical_bytes,
        wof.after_physical_bytes
    );

    // Wrong file_id MUST be skipped without modifying the file!
    let wrong_id_decompress = WofCompactBatchRequest {
        mode: WofCompactMode::Decompress,
        algorithm: WofAlgorithm::Xpress8k,
        target_root: dir.0.display().to_string(),
        relative_paths: vec![WofTargetEntry {
            rel_path: r"bin\app.dll".to_string(),
            file_id: entry.file_id.wrapping_add(1),
            volume_serial: entry.volume_serial,
            expected_before_state: WofExpectedBeforeState::WofFileCompressed {
                algorithm: Some(WofAlgorithm::Xpress8k),
                logical_bytes: Some(payload.len() as u64),
            },
        }],
        allow_compact_fallback: false,
    };
    let mismatch_report = exec
        .execute(&CommandTemplate::WofCompactUser(wrong_id_decompress), None)
        .unwrap()
        .wof_report
        .unwrap();
    assert_eq!(mismatch_report.succeeded_count, 0);
    assert_eq!(mismatch_report.skipped_count, 1);
    assert_eq!(
        mismatch_report.entries[0].status,
        WofFileOutcomeStatus::SkippedIdentityMismatch
    );
    // Crucial: skipped file MUST remain WOF-compressed (CreateFileW did not trigger eager decompression).
    let still_compressed = WindowsWofBatchBackend
        .inspect_file_identity(&compressible)
        .unwrap();
    assert_eq!(
        still_compressed.reparse_kind,
        ReparsePointKind::WofFileCompressed
    );
    assert_eq!(still_compressed.backing_provider, WOF_PROVIDER_FILE);
    assert_eq!(
        still_compressed.backing_algorithm,
        Some(WofAlgorithm::Xpress8k)
    );

    // Matching file_id + volume_serial + algorithm cleanly decompresses back to provider 0!
    let decomp_entry =
        probe_wof_target_entry(&dir.0, r"bin\app.dll", WofCompactMode::Decompress).unwrap();
    let decomp_req = WofCompactBatchRequest {
        mode: WofCompactMode::Decompress,
        algorithm: WofAlgorithm::Xpress8k,
        target_root: dir.0.display().to_string(),
        relative_paths: vec![decomp_entry],
        allow_compact_fallback: false,
    };
    let decomp_report = exec
        .execute(&CommandTemplate::WofCompactUser(decomp_req), None)
        .unwrap()
        .wof_report
        .unwrap();
    assert_eq!(
        decomp_report.succeeded_count, 1,
        "unexpected decomp_report: {decomp_report:#?}"
    );
    assert_eq!(
        decomp_report.entries[0].status,
        WofFileOutcomeStatus::Decompressed
    );
    assert_eq!(decomp_report.entries[0].after_provider, Some(0));
    assert_eq!(decomp_report.entries[0].after_algorithm, None);
    // File bytes remain 100% lossless!
    assert_eq!(fs::read(&compressible).unwrap(), payload);
}
