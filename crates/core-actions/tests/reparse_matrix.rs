use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use core_actions::{
    classify_metadata_reparse_point, classify_reparse_point, classify_reparse_tag,
    collect_files_for_lock_check, compute_sha256_tree, create_junction, is_reparse_entry_allowed,
    is_reparse_kind_allowed, is_reparse_point, parse_wof_external_info, parse_wof_reparse_buffer,
    ActionError, ActionKind, EnvMigrationMode, EnvRedirectRequest, EnvRedirector, JunctionConfig,
    JunctionManager, JunctionMigrateOptions, JunctionRestoreOptions, JunctionStore, LockCheckMode,
    LockCheckOptions, MockEnvBroadcaster, MockEnvRegistryStore, MockLockInspector, MockVolumeProbe,
    PathGuard, ProtectedCategory, QuarantineConfig, QuarantineLocationMode, QuarantineManager,
    QuarantineModePolicy, QuarantineMoveOptions, QuarantineRestoreOptions, QuarantineStore,
    ReparseOperation, ReparsePointKind, VolumeCandidate, IO_REPARSE_TAG_CLOUD,
    IO_REPARSE_TAG_MOUNT_POINT, IO_REPARSE_TAG_WOF, WOF_CURRENT_VERSION, WOF_PROVIDER_FILE,
    WOF_PROVIDER_WIM,
};

static RM_TEST_SEQ: AtomicU64 = AtomicU64::new(0);

const ALL_OPS: [ReparseOperation; 4] = [
    ReparseOperation::RestartManagerRegister,
    ReparseOperation::Quarantine,
    ReparseOperation::MigrationCopyAndHash,
    ReparseOperation::CommandLeaf,
];

struct TempSandbox {
    path: PathBuf,
}

impl TempSandbox {
    fn new(prefix: &str) -> Self {
        let seq = RM_TEST_SEQ.fetch_add(1, Ordering::Relaxed);
        let pid = std::process::id();
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let path = std::env::temp_dir().join(format!("diskpulse-rmx-{prefix}-{pid}-{nanos}-{seq}"));
        let _ = remove_tree_safe(&path);
        fs::create_dir_all(&path).expect("create sandbox dir");
        Self { path }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempSandbox {
    fn drop(&mut self) {
        let _ = remove_tree_safe(&self.path);
    }
}

fn remove_tree_safe(path: &Path) -> std::io::Result<()> {
    let meta = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e),
    };
    if is_reparse_point(path).unwrap_or(false) {
        let is_dir_reparse = {
            #[cfg(windows)]
            {
                use std::os::windows::fs::MetadataExt;
                (meta.file_attributes() & 0x0010) != 0
            }
            #[cfg(not(windows))]
            {
                meta.is_dir()
            }
        };
        return if is_dir_reparse || core_actions::is_junction(path).unwrap_or(false) {
            fs::remove_dir(path)
        } else {
            fs::remove_file(path)
        };
    }
    if meta.is_dir() {
        for entry in fs::read_dir(path)? {
            remove_tree_safe(&entry?.path())?;
        }
        fs::remove_dir(path)
    } else {
        fs::remove_file(path)
    }
}

#[cfg(windows)]
fn build_wof_reparse_buf(tag: u32, declared_len: u16, version: u32, provider: u32) -> Vec<u8> {
    let mut buf = Vec::with_capacity(28);
    buf.extend_from_slice(&tag.to_le_bytes());
    buf.extend_from_slice(&declared_len.to_le_bytes());
    buf.extend_from_slice(&0u16.to_le_bytes()); // Reserved
    buf.extend_from_slice(&version.to_le_bytes());
    buf.extend_from_slice(&provider.to_le_bytes());
    buf.extend_from_slice(&1u32.to_le_bytes()); // FileInfo.Version
    buf.extend_from_slice(&1u32.to_le_bytes()); // FileInfo.Algorithm (XPRESS8K)
    buf
}

#[cfg(windows)]
fn try_create_wof_compressed_file(path: &Path, logical_len: usize) -> bool {
    let payload = vec![b'A'; logical_len];
    fs::write(path, &payload).expect("write compressible payload");
    let sysroot = std::env::var("SYSTEMROOT").unwrap_or_else(|_| r"C:\Windows".to_string());
    let compact = PathBuf::from(sysroot).join(r"System32\compact.exe");
    let output = match std::process::Command::new(compact)
        .args(["/c", "/f", "/exe:xpress8k"])
        .arg(path)
        .output()
    {
        Ok(o) => o,
        Err(_) => return false,
    };
    if !output.status.success() {
        return false;
    }
    matches!(
        classify_reparse_point(path),
        Ok(ReparsePointKind::WofFileCompressed)
    )
}

#[cfg(windows)]
fn drive_upper(path: &Path) -> String {
    let s = path.to_str().expect("utf8 path");
    let stripped = s.strip_prefix(r"\\?\").unwrap_or(s);
    format!("{}:", stripped.chars().next().unwrap().to_ascii_uppercase())
}

#[test]
fn e44a_action_kind_compress_guardrails_independent_of_delete() {
    let guard = PathGuard::from_user_profile(r"C:\Users\Alice");

    // `C:\Windows\Temp` is allowed for Delete, but MUST be blocked for Compress (entire Windows subtree).
    assert!(guard
        .ensure_delete_allowed(r"C:\Windows\Temp\old.tmp")
        .is_ok());
    let win_temp = guard
        .check_compress_violation(r"C:\Windows\Temp\old.tmp")
        .unwrap()
        .expect("Windows\\Temp must be blocked for Compress");
    assert_eq!(win_temp.action, ActionKind::Compress);
    assert_eq!(win_temp.category, ProtectedCategory::WindowsRoot);

    for (path, expected_cat) in [
        (r"C:\", ProtectedCategory::VolumeRoot),
        (r"C:\Windows", ProtectedCategory::WindowsRoot),
        (
            r"C:\Windows\System32\notepad.exe",
            ProtectedCategory::WindowsCoreSubtree,
        ),
        (r"C:\Windows\WinSxS", ProtectedCategory::WinSxS),
        (r"C:\Windows.old\Windows", ProtectedCategory::WindowsRoot),
        (
            r"C:\Program Files\WindowsApps\Foo",
            ProtectedCategory::WindowsApps,
        ),
        (
            r"C:\Users\Alice\AppData\Local\Packages\Foo",
            ProtectedCategory::LocalAppDataPackages,
        ),
        (
            r"C:\System Volume Information",
            ProtectedCategory::SystemVolumeInformation,
        ),
        (r"D:\$Recycle.Bin", ProtectedCategory::RecycleBin),
        (
            r"C:\Users\Alice\OneDrive\Docs",
            ProtectedCategory::OneDriveRoot,
        ),
        (
            r"C:\Users\Alice\AppData\Local\Docker\wsl\disk",
            ProtectedCategory::WslDirectory,
        ),
        (r"C:\hiberfil.sys", ProtectedCategory::SystemCoreFile),
        (r"C:\Program Files", ProtectedCategory::StructuralRoot),
        (r"C:\Users\Alice", ProtectedCategory::StructuralRoot),
        (
            r"\\127.0.0.1\C$\Windows\System32",
            ProtectedCategory::WindowsCoreSubtree,
        ),
    ] {
        let err = guard
            .ensure_compress_allowed(path)
            .expect_err(&format!("Compress must block '{path}'"));
        assert!(
            matches!(
                err,
                ActionError::BlacklistBlocked {
                    action: ActionKind::Compress,
                    category,
                    ..
                } if category == expected_cat
            ),
            "expected BlacklistBlocked(Compress, {expected_cat:?}) for '{path}', got {err:?}"
        );
    }

    // Ordinary UNC share is rejected as InvalidPath (local NTFS volume required).
    assert!(matches!(
        guard.ensure_compress_allowed(r"\\fileserver\share\App"),
        Err(ActionError::InvalidPath { .. })
    ));

    // Installed application subdirectories and user app directories are allowed.
    for allowed in [
        r"C:\Program Files\MyApp",
        r"C:\Program Files (x86)\Steam\steamapps\common\Game",
        r"C:\Users\Alice\AppData\Local\Programs\Cursor",
        r"D:\Games\Cyberpunk",
    ] {
        assert!(
            guard.check_compress_violation(allowed).unwrap().is_none(),
            "expected Compress allowed for '{allowed}'"
        );
        assert!(guard.ensure_compress_allowed(allowed).is_ok());
    }

    // Serde roundtrip uses `snake_case`.
    let serialized = serde_json::to_string(&ActionKind::Compress).unwrap();
    assert_eq!(serialized, "\"compress\"");
    assert_eq!(
        serde_json::from_str::<ActionKind>(&serialized).unwrap(),
        ActionKind::Compress
    );
}

#[test]
fn e44a_classify_reparse_tag_and_allow_matrix_fail_closed() {
    const IO_REPARSE_TAG_SYMLINK: u32 = 0xA000_000C;
    const IO_REPARSE_TAG_LX_SYMLINK: u32 = 0xA000_001D;
    const IO_REPARSE_TAG_APPEXECLINK: u32 = 0x8000_001B;

    // Only non-dir WOF with v1 + WOF_PROVIDER_FILE (2) maps to WofFileCompressed.
    assert_eq!(
        classify_reparse_tag(
            false,
            IO_REPARSE_TAG_WOF,
            Some((WOF_CURRENT_VERSION, WOF_PROVIDER_FILE))
        ),
        ReparsePointKind::WofFileCompressed
    );
    // WOF_PROVIDER_WIM (1) is strictly separated and blocked.
    assert_eq!(
        classify_reparse_tag(
            false,
            IO_REPARSE_TAG_WOF,
            Some((WOF_CURRENT_VERSION, WOF_PROVIDER_WIM))
        ),
        ReparsePointKind::WofWimBacked
    );
    // Directory tagged WOF, unknown version/provider, or failed query (`None`) -> Other (fail-closed).
    assert_eq!(
        classify_reparse_tag(
            true,
            IO_REPARSE_TAG_WOF,
            Some((WOF_CURRENT_VERSION, WOF_PROVIDER_FILE))
        ),
        ReparsePointKind::Other
    );
    assert_eq!(
        classify_reparse_tag(false, IO_REPARSE_TAG_WOF, Some((2, WOF_PROVIDER_FILE))),
        ReparsePointKind::Other
    );
    assert_eq!(
        classify_reparse_tag(false, IO_REPARSE_TAG_WOF, Some((WOF_CURRENT_VERSION, 0))),
        ReparsePointKind::Other
    );
    assert_eq!(
        classify_reparse_tag(false, IO_REPARSE_TAG_WOF, Some((WOF_CURRENT_VERSION, 99))),
        ReparsePointKind::Other
    );
    assert_eq!(
        classify_reparse_tag(false, IO_REPARSE_TAG_WOF, None),
        ReparsePointKind::Other
    );

    // Name surrogates.
    for tag in [
        IO_REPARSE_TAG_MOUNT_POINT,
        IO_REPARSE_TAG_SYMLINK,
        IO_REPARSE_TAG_LX_SYMLINK,
    ] {
        assert_eq!(
            classify_reparse_tag(false, tag, None),
            ReparsePointKind::NameSurrogate
        );
        assert_eq!(
            classify_reparse_tag(true, tag, None),
            ReparsePointKind::NameSurrogate
        );
    }

    // Cloud placeholders (IO_REPARSE_TAG_CLOUD*).
    for tag in [IO_REPARSE_TAG_CLOUD, 0x9000_101A, 0x9000_F01A] {
        assert_eq!(
            classify_reparse_tag(false, tag, None),
            ReparsePointKind::CloudPlaceholder
        );
        assert_eq!(
            classify_reparse_tag(true, tag, None),
            ReparsePointKind::CloudPlaceholder
        );
    }

    // Unknown / AppExecLink.
    assert_eq!(
        classify_reparse_tag(false, IO_REPARSE_TAG_APPEXECLINK, None),
        ReparsePointKind::Other
    );
    assert_eq!(
        classify_reparse_tag(false, 0x8000_0005, None),
        ReparsePointKind::Other
    );

    // Operation-level allow matrix: ONLY None and non-dir WofFileCompressed are permitted.
    for op in ALL_OPS {
        assert!(is_reparse_kind_allowed(ReparsePointKind::None, false, op));
        assert!(is_reparse_kind_allowed(ReparsePointKind::None, true, op));
        assert!(is_reparse_kind_allowed(
            ReparsePointKind::WofFileCompressed,
            false,
            op
        ));
        // Even if someone passes WofFileCompressed with is_dir=true, it MUST be blocked!
        assert!(!is_reparse_kind_allowed(
            ReparsePointKind::WofFileCompressed,
            true,
            op
        ));

        for blocked in [
            ReparsePointKind::WofWimBacked,
            ReparsePointKind::NameSurrogate,
            ReparsePointKind::CloudPlaceholder,
            ReparsePointKind::Other,
        ] {
            assert!(!is_reparse_kind_allowed(blocked, false, op));
            assert!(!is_reparse_kind_allowed(blocked, true, op));
        }
    }
}

#[test]
fn e44a_parse_wof_buffers_validates_tag_and_lengths() {
    #[cfg(windows)]
    {
        let file_buf = build_wof_reparse_buf(
            IO_REPARSE_TAG_WOF,
            16,
            WOF_CURRENT_VERSION,
            WOF_PROVIDER_FILE,
        );
        assert_eq!(
            parse_wof_reparse_buffer(&file_buf),
            Some((WOF_CURRENT_VERSION, WOF_PROVIDER_FILE))
        );

        let wim_buf =
            build_wof_reparse_buf(IO_REPARSE_TAG_WOF, 8, WOF_CURRENT_VERSION, WOF_PROVIDER_WIM);
        assert_eq!(
            parse_wof_reparse_buffer(&wim_buf),
            Some((WOF_CURRENT_VERSION, WOF_PROVIDER_WIM))
        );

        // Wrong tag / truncated / declared length too small / declared length exceeds slice -> None.
        let wrong_tag = build_wof_reparse_buf(IO_REPARSE_TAG_MOUNT_POINT, 16, 1, 2);
        assert_eq!(parse_wof_reparse_buffer(&wrong_tag), None);
        assert_eq!(parse_wof_reparse_buffer(&file_buf[..15]), None);
        let too_short_decl = build_wof_reparse_buf(IO_REPARSE_TAG_WOF, 4, 1, 2);
        assert_eq!(parse_wof_reparse_buffer(&too_short_decl), None);
        let overflow_decl = build_wof_reparse_buf(IO_REPARSE_TAG_WOF, 100, 1, 2);
        assert_eq!(parse_wof_reparse_buffer(&overflow_decl), None);
    }

    let mut ext = Vec::new();
    ext.extend_from_slice(&WOF_CURRENT_VERSION.to_le_bytes());
    ext.extend_from_slice(&WOF_PROVIDER_FILE.to_le_bytes());
    assert_eq!(
        parse_wof_external_info(&ext),
        Some((WOF_CURRENT_VERSION, WOF_PROVIDER_FILE))
    );
    assert_eq!(parse_wof_external_info(&ext[..7]), None);
    assert_eq!(parse_wof_external_info(&[]), None);
}

#[cfg(windows)]
#[test]
fn e44a_real_junction_and_missing_path_classification() {
    let sb = TempSandbox::new("junction-cls");
    let target = sb.path().join("real_target");
    let link = sb.path().join("link_dir");
    let regular = sb.path().join("plain.txt");
    let missing = sb.path().join("does_not_exist.txt");

    fs::create_dir_all(&target).unwrap();
    fs::write(&regular, b"hello").unwrap();
    create_junction(&link, &target).unwrap();

    assert_eq!(
        classify_reparse_point(&regular).unwrap(),
        ReparsePointKind::None
    );
    assert!(matches!(
        classify_reparse_point(&missing),
        Err(ActionError::PathNotFound { .. })
    ));

    // Original `is_reparse_point` semantics preserved.
    assert!(!is_reparse_point(&regular).unwrap());
    assert!(is_reparse_point(&link).unwrap());

    assert_eq!(
        classify_reparse_point(&link).unwrap(),
        ReparsePointKind::NameSurrogate
    );
    let link_meta = fs::symlink_metadata(&link).unwrap();
    assert_eq!(
        classify_metadata_reparse_point(&link, &link_meta),
        ReparsePointKind::NameSurrogate
    );
    for op in ALL_OPS {
        assert!(!is_reparse_entry_allowed(&link, &link_meta, op));
    }

    // `ensure_compress_allowed_on_disk` blocks a symlink/junction pointing into C:\Windows.
    let guard = PathGuard::from_user_profile(r"C:\Users\Alice");
    let win_link = sb.path().join("win_alias");
    create_junction(&win_link, Path::new(r"C:\Windows\Temp")).unwrap();
    assert!(matches!(
        guard.ensure_compress_allowed_on_disk(&win_link),
        Err(ActionError::BlacklistBlocked {
            action: ActionKind::Compress,
            category: ProtectedCategory::WindowsRoot,
            ..
        })
    ));
}

#[cfg(windows)]
#[test]
fn e44a_real_wof_compressed_file_end_to_end_matrix_and_logical_space_preflight() {
    let sb = TempSandbox::new("wof-e2e");
    let logical_len: usize = 512 * 1024; // 512 KiB of repeated bytes -> compresses dramatically.
    let probe_file = sb.path().join("probe.bin");
    if !try_create_wof_compressed_file(&probe_file, logical_len) {
        // Skip only if temp volume does not support WOF external backing (e.g. FAT32/exFAT).
        return;
    }

    // 1. `classify_reparse_point` identifies `WOF_PROVIDER_FILE` even when `Wof.sys` masks
    // `FILE_ATTRIBUTE_REPARSE_POINT` on live Windows volumes, and `is_reparse_entry_allowed`
    // permits it across all 4 matrix operations.
    assert_eq!(
        classify_reparse_point(&probe_file).unwrap(),
        ReparsePointKind::WofFileCompressed
    );
    let meta = fs::symlink_metadata(&probe_file).unwrap();
    assert!(
        meta.is_file(),
        "WOF file must still be treated as a regular file by Rust metadata"
    );
    for op in ALL_OPS {
        assert!(is_reparse_entry_allowed(&probe_file, &meta, op));
    }

    // 2. Restart Manager lock check registers both a direct WOF file and a WOF child inside a dir.
    let rm_opts = LockCheckOptions::default();
    let (direct_files, truncated) = collect_files_for_lock_check(&probe_file, &rm_opts).unwrap();
    assert!(!truncated);
    assert_eq!(direct_files, vec![probe_file.clone()]);

    let rm_dir = sb.path().join("rm_dir");
    fs::create_dir_all(&rm_dir).unwrap();
    let rm_child = rm_dir.join("child.bin");
    assert!(try_create_wof_compressed_file(&rm_child, logical_len));
    let (dir_files, _) = collect_files_for_lock_check(&rm_dir, &rm_opts).unwrap();
    assert_eq!(dir_files, vec![rm_child]);

    // 3. Quarantine: plan measures physical < logical, cross-drive preflight checks LOGICAL size!
    let guard = PathGuard::from_user_profile(r"C:\Users\Alice");
    let lock = MockLockInspector::unlocked();
    let q_src_dir = sb.path().join("q_src");
    fs::create_dir_all(&q_src_dir).unwrap();
    let q_file = q_src_dir.join("data.bin");
    assert!(try_create_wof_compressed_file(&q_file, logical_len));
    let src_drive = drive_upper(&q_src_dir);
    let other_drive = if src_drive == "Z:" { "Y:" } else { "Z:" };

    // Free space = 128 KiB: plenty for compressed physical size (~4-16 KiB), far below 512 KiB logical size!
    let tight_probe = MockVolumeProbe::new(vec![VolumeCandidate {
        drive: other_drive.to_string(),
        available_bytes: 128 * 1024,
        is_fixed: true,
        quarantine_root_override: None,
    }]);
    let q_tight_cfg = QuarantineConfig {
        mode_policy: QuarantineModePolicy::ForceCrossDrive,
        free_space_margin_percent: 0,
        ..QuarantineConfig::default()
    };
    let q_tight_mgr = QuarantineManager::new(&guard, &lock, &tight_probe, q_tight_cfg);
    let q_err = q_tight_mgr
        .plan_quarantine(&q_src_dir, &QuarantineMoveOptions::default())
        .expect_err(
            "cross-drive quarantine must reject when free space < logical size of WOF file",
        );
    assert!(
        matches!(q_err, ActionError::InsufficientSpace { required_bytes, .. } if required_bytes >= logical_len as u64),
        "expected InsufficientSpace requiring at least {logical_len}, got {q_err:?}"
    );

    // Same-drive quarantine move & restore succeed for a directory containing a WOF file.
    let same_root = sb.path().join("q_same_root");
    let q_same_cfg = QuarantineConfig {
        mode_policy: QuarantineModePolicy::ForceSameDrive,
        same_drive_root_override: Some(same_root),
        ..QuarantineConfig::default()
    };
    let q_mgr = QuarantineManager::new(&guard, &lock, &tight_probe, q_same_cfg);
    let q_plan = q_mgr
        .plan_quarantine(&q_src_dir, &QuarantineMoveOptions::default())
        .unwrap();
    assert_eq!(
        q_plan.destination.location_mode,
        QuarantineLocationMode::SameDrive
    );
    assert_eq!(q_plan.logical_bytes, logical_len as u64);
    assert!(
        q_plan.size_bytes < q_plan.logical_bytes,
        "physical size ({}) should reflect compressed size < logical ({})",
        q_plan.size_bytes,
        q_plan.logical_bytes
    );

    let mut q_store = QuarantineStore::open_in_memory().unwrap();
    let move_rep = q_mgr
        .quarantine(&mut q_store, &q_src_dir, &QuarantineMoveOptions::default())
        .unwrap();
    assert!(!q_src_dir.exists());
    q_mgr
        .restore(
            &mut q_store,
            &move_rep.item.id,
            &QuarantineRestoreOptions::default(),
        )
        .unwrap();
    assert_eq!(fs::read(&q_file).unwrap().len(), logical_len);

    // Single WOF file direct delete (FastTryAndLazyDiagnose) succeeds and reports compressed bytes > 0.
    let del_file = sb.path().join("direct_del.bin");
    assert!(try_create_wof_compressed_file(&del_file, logical_len));
    let del_opts = QuarantineMoveOptions {
        lock_check_mode: LockCheckMode::FastTryAndLazyDiagnose,
        ..QuarantineMoveOptions::default()
    };
    let del_rep = q_mgr
        .direct_delete(&mut q_store, &del_file, &del_opts)
        .unwrap();
    assert!(!del_file.exists());
    assert_eq!(del_rep.file_count, 1);
    assert!(del_rep.reclaimed_bytes > 0 && del_rep.reclaimed_bytes < logical_len as u64);

    // 4. Junction: SHA-256 tree, tight logical-size space preflight, migrate & restore succeed.
    let j_src = sb.path().join("j_src");
    let j_dst = sb.path().join("j_dst");
    fs::create_dir_all(&j_src).unwrap();
    let j_file = j_src.join("blob.bin");
    assert!(try_create_wof_compressed_file(&j_file, logical_len));

    let manifest = compute_sha256_tree(&j_src).unwrap();
    assert_eq!(manifest.file_count, 1);
    assert_eq!(manifest.logical_bytes, logical_len as u64);
    assert!(manifest.physical_bytes < manifest.logical_bytes);

    let j_tight_probe = MockVolumeProbe::new(vec![VolumeCandidate {
        drive: src_drive.clone(),
        available_bytes: 128 * 1024,
        is_fixed: true,
        quarantine_root_override: None,
    }]);
    let j_tight_mgr =
        JunctionManager::new(&guard, &lock, &j_tight_probe, JunctionConfig::default());
    assert!(matches!(
        j_tight_mgr.plan_migrate(&j_src, &j_dst, &JunctionMigrateOptions::default()),
        Err(ActionError::InsufficientSpace { required_bytes, .. }) if required_bytes > logical_len as u64
    ));

    let j_ample_probe = MockVolumeProbe::new(vec![VolumeCandidate {
        drive: src_drive.clone(),
        available_bytes: 64 * 1024 * 1024,
        is_fixed: true,
        quarantine_root_override: None,
    }]);
    let j_mgr = JunctionManager::new(&guard, &lock, &j_ample_probe, JunctionConfig::default());
    let mut j_store = JunctionStore::open_in_memory().unwrap();
    let mig = j_mgr
        .migrate(
            &mut j_store,
            &j_src,
            &j_dst,
            &JunctionMigrateOptions::default(),
        )
        .unwrap();
    assert_eq!(fs::read(j_dst.join("blob.bin")).unwrap().len(), logical_len);
    j_mgr
        .restore(
            &mut j_store,
            &mig.entry.id,
            &JunctionRestoreOptions::default(),
        )
        .unwrap();
    assert_eq!(fs::read(&j_file).unwrap().len(), logical_len);

    // 5. EnvRedirect: tight logical-size space preflight fails; ample space CopyAndKeepSource succeeds.
    let e_src = sb.path().join("e_src");
    let e_dst = sb.path().join("e_dst");
    fs::create_dir_all(&e_src).unwrap();
    let e_file = e_src.join("cache.bin");
    assert!(try_create_wof_compressed_file(&e_file, logical_len));

    let e_req = EnvRedirectRequest {
        env_var: "DISKPULSE_TEST_WOF_CACHE".to_string(),
        target_dir: e_dst.clone(),
        source_dir: Some(e_src.clone()),
        migration_mode: EnvMigrationMode::CopyAndKeepSource,
        create_target_dir: true,
    };
    let e_tight = EnvRedirector::new(
        guard.clone(),
        MockEnvRegistryStore::new(),
        MockEnvBroadcaster::new(),
        MockLockInspector::unlocked(),
        MockVolumeProbe::new(vec![VolumeCandidate {
            drive: src_drive.clone(),
            available_bytes: 128 * 1024,
            is_fixed: true,
            quarantine_root_override: None,
        }]),
    );
    assert!(matches!(
        e_tight.plan(&e_req),
        Err(ActionError::InsufficientSpace { required_bytes, .. }) if required_bytes > logical_len as u64
    ));

    let e_ample = EnvRedirector::new(
        guard,
        MockEnvRegistryStore::new(),
        MockEnvBroadcaster::new(),
        MockLockInspector::unlocked(),
        MockVolumeProbe::new(vec![VolumeCandidate {
            drive: src_drive,
            available_bytes: 64 * 1024 * 1024,
            is_fixed: true,
            quarantine_root_override: None,
        }]),
    );
    let e_rep = e_ample.apply(&e_req, None).unwrap();
    assert_eq!(e_rep.migrated_files, 1);
    assert!(e_rep.migrated_bytes < logical_len as u64);
    assert_eq!(
        fs::read(e_dst.join("cache.bin")).unwrap().len(),
        logical_len
    );
}
