use std::fs;
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::sync::atomic::{AtomicU64, Ordering};

use core_actions::{
    atomic_write_config_file, execute_config_relocate_with, preflight_config_relocate_with,
    probe_all_config_relocations_with, probe_config_adapter_with, rollback_config_relocation_with,
    ActionError, CargoMigrationScope, ConfigAdapterId, ConfigConflictKind,
    ConfigRelocateAvailability, ConfigRelocateDeps, ConfigRelocateEnv, ConfigRelocateRequest,
    ConfigRollbackOptions, EnvMigrationMode, EnvRegistryStore, EnvRegistryValue,
    MockEnvBroadcaster, MockEnvRegistryStore, MockLockInspector, MockProcessNameProbe,
    MockVolumeProbe, PathGuard, ProcessNameProbe, RelocationKind, RelocationLedgerStore,
    RelocationStatus, RunningProcessInfo, VolumeCandidate, WindowsProcessNameProbe,
    CONFIG_BACKUPS_SUBDIR, CONFIRM_CARGO_HOME_PATH_IMPACT, MAX_CONFIG_FILE_BYTES,
};
use core_protocol::CancelToken;

static TEST_SEQ: AtomicU64 = AtomicU64::new(1);

struct Sandbox {
    root: PathBuf,
    user_profile: PathBuf,
    app_data: PathBuf,
    local_app_data: PathBuf,
    data_dir: PathBuf,
    targets_root: PathBuf,
}

impl Sandbox {
    fn new(label: &str) -> Self {
        let seq = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
        let root = std::env::temp_dir().join(format!(
            "diskpulse_cfg_reloc_{label}_{}_{seq}",
            std::process::id()
        ));
        let user_profile = root.join("UserProfile");
        let app_data = user_profile.join("AppData").join("Roaming");
        let local_app_data = user_profile.join("AppData").join("Local");
        let data_dir = root.join("data");
        let targets_root = root.join("targets");
        for dir in [
            &user_profile,
            &app_data,
            &local_app_data,
            &data_dir,
            &targets_root,
        ] {
            fs::create_dir_all(dir).expect("create sandbox dir");
        }
        Self {
            root,
            user_profile,
            app_data,
            local_app_data,
            data_dir,
            targets_root,
        }
    }

    fn env(&self) -> ConfigRelocateEnv {
        ConfigRelocateEnv::from_roots(&self.user_profile, &self.app_data, &self.local_app_data)
    }

    fn guard(&self) -> PathGuard {
        PathGuard::from_user_profile(self.user_profile.display().to_string())
    }

    fn target(&self, name: &str) -> PathBuf {
        self.targets_root.join(name)
    }

    fn write_file(&self, path: &Path, content: &[u8]) {
        if let Some(p) = path.parent() {
            fs::create_dir_all(p).expect("create parent");
        }
        fs::write(path, content).expect("write fixture file");
    }
}

impl Drop for Sandbox {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

fn default_mocks() -> (
    MockEnvRegistryStore,
    MockEnvBroadcaster,
    MockLockInspector,
    MockVolumeProbe,
    MockProcessNameProbe,
) {
    let free = 100 * 1024 * 1024 * 1024;
    let mut volumes = vec![
        VolumeCandidate::fixed("C:", free),
        VolumeCandidate::fixed("D:", free),
        VolumeCandidate::fixed("E:", free),
    ];
    if let Some(temp_drive) = std::env::temp_dir()
        .to_str()
        .and_then(|s| s.get(0..2))
        .filter(|d| d.ends_with(':'))
    {
        if !volumes
            .iter()
            .any(|v| v.drive.eq_ignore_ascii_case(temp_drive))
        {
            volumes.push(VolumeCandidate::fixed(temp_drive, free));
        }
    }
    (
        MockEnvRegistryStore::new(),
        MockEnvBroadcaster::new(),
        MockLockInspector::unlocked(),
        MockVolumeProbe::new(volumes),
        MockProcessNameProbe::none(),
    )
}

#[test]
fn all_18_adapters_probe_and_metadata_invariants() {
    let sb = Sandbox::new("probe_all");
    let guard = sb.guard();
    let env = sb
        .env()
        .with_path_env(r"C:\Windows\System32;C:\Users\Dev\.cargo\bin");
    let (reg, broadcaster, locks, vol, procs) = default_mocks();
    let deps = ConfigRelocateDeps::new(
        &guard,
        &env,
        &sb.data_dir,
        &reg,
        &broadcaster,
        &locks,
        &vol,
        &procs,
    );

    let report = probe_all_config_relocations_with(&deps).expect("probe all");
    assert_eq!(report.adapters.len(), 18);
    // Without settings.json, LM Studio and Jan must automatically downgrade to guide.
    assert_eq!(report.downgraded_count, 2);
    assert_eq!(report.ready_count, 16);

    for item in &report.adapters {
        assert!(item.adapter_id.starts_with("cfg:"));
        assert_eq!(
            ConfigAdapterId::from_str(&item.adapter_id).unwrap(),
            item.adapter
        );
        assert_eq!(
            ConfigAdapterId::from_str(item.adapter.as_str()).unwrap(),
            item.adapter
        );
        assert!(!item.rule_id.is_empty());
        assert!(!item.manual_guide.is_empty());
    }

    let cargo_item = report
        .adapters
        .iter()
        .find(|a| a.adapter == ConfigAdapterId::Cargo)
        .unwrap();
    assert_eq!(
        cargo_item.required_confirmation_key.as_deref(),
        Some(CONFIRM_CARGO_HOME_PATH_IMPACT)
    );
    assert!(cargo_item
        .conflicts
        .iter()
        .any(|c| c.kind == ConfigConflictKind::CargoBinPathImpact));
}

#[test]
fn ollama_move_blocks_when_running_then_migrates_verifies_and_rolls_back() {
    let sb = Sandbox::new("ollama");
    let src = sb.user_profile.join(".ollama").join("models");
    sb.write_file(
        &src.join("blobs").join("sha256-aaa"),
        b"model-weights-data-1",
    );
    sb.write_file(
        &src.join("manifests").join("llama3"),
        br#"{"schemaVersion":2}"#,
    );

    let guard = sb.guard();
    let env = sb.env();
    let (reg, broadcaster, locks, vol, _) = default_mocks();
    let running_ollama = MockProcessNameProbe::with_running(vec![RunningProcessInfo {
        pid: 4242,
        exe_name: "ollama.exe".to_string(),
    }]);
    let deps_running = ConfigRelocateDeps::new(
        &guard,
        &env,
        &sb.data_dir,
        &reg,
        &broadcaster,
        &locks,
        &vol,
        &running_ollama,
    );

    let target = sb.target("OllamaModels");
    let req = ConfigRelocateRequest::redirect_only(ConfigAdapterId::Ollama, &target)
        .with_migration(Some(src.clone()), EnvMigrationMode::MoveToTarget);

    let err = preflight_config_relocate_with(&req, &deps_running).unwrap_err();
    assert!(
        matches!(err, ActionError::LockedByProcesses { .. }),
        "expected LockedByProcesses when ollama.exe running, got {err:?}"
    );

    // Stop ollama.exe and execute MoveToTarget.
    let stopped = MockProcessNameProbe::none();
    let deps = ConfigRelocateDeps::new(
        &guard,
        &env,
        &sb.data_dir,
        &reg,
        &broadcaster,
        &locks,
        &vol,
        &stopped,
    );
    let mut ledger = RelocationLedgerStore::open_in_memory().unwrap();
    let cancel = CancelToken::new();

    let mut progress_seen = 0usize;
    let mut on_progress = |_p| {
        progress_seen += 1;
    };
    let report =
        execute_config_relocate_with(&req, &deps, &mut ledger, &cancel, Some(&mut on_progress))
            .expect("ollama execute");

    assert_eq!(report.adapter, ConfigAdapterId::Ollama);
    assert_eq!(report.migrated_files, 2);
    assert!(report.source_removed);
    assert!(
        !src.exists(),
        "source should be removed after verified MoveToTarget"
    );
    assert!(target.join("blobs").join("sha256-aaa").exists());
    assert!(target.join("manifests").join("llama3").exists());
    assert!(progress_seen >= 2);
    // Same drive in temp_dir -> honest accounting reports 0 source volume reclaim & 0 cross-volume move.
    assert!(!report.is_cross_volume);
    assert_eq!(report.reclaimed_source_bytes, 0);
    assert_eq!(report.cross_volume_moved_bytes, 0);
    assert_eq!(
        reg.get_value("OLLAMA_MODELS").unwrap().unwrap().value,
        target.display().to_string()
    );
    assert_eq!(broadcaster.broadcast_count(), 1);
    assert_eq!(report.record.status, RelocationStatus::Active);
    assert_eq!(
        report.record.relocation_kind,
        RelocationKind::ConfigRelocate
    );

    // Rollback restores OLLAMA_MODELS (deleted since absent prior) and broadcasts again.
    let rb = rollback_config_relocation_with(
        &report.record_id,
        &ConfigRollbackOptions::default(),
        &deps,
        &mut ledger,
    )
    .expect("rollback ollama");
    assert_eq!(rb.deleted_env_vars, vec!["OLLAMA_MODELS"]);
    assert!(reg.get_value("OLLAMA_MODELS").unwrap().is_none());
    assert_eq!(broadcaster.broadcast_count(), 2);
    assert_eq!(rb.record.status, RelocationStatus::RolledBack);
}

#[test]
fn env_only_adapters_modelscope_torch_triton_gradle_and_blacklist_guards() {
    let sb = Sandbox::new("env_only");
    let guard = sb.guard();
    let env = sb.env();
    let (reg, broadcaster, locks, vol, procs) = default_mocks();
    let deps = ConfigRelocateDeps::new(
        &guard,
        &env,
        &sb.data_dir,
        &reg,
        &broadcaster,
        &locks,
        &vol,
        &procs,
    );
    let mut ledger = RelocationLedgerStore::open_in_memory().unwrap();
    let cancel = CancelToken::new();

    for (adapter, var_name) in [
        (ConfigAdapterId::ModelScope, "MODELSCOPE_CACHE"),
        (ConfigAdapterId::Torch, "TORCH_HOME"),
        (ConfigAdapterId::Triton, "TRITON_CACHE_DIR"),
        (ConfigAdapterId::Gradle, "GRADLE_USER_HOME"),
    ] {
        let src = sb.root.join(format!("src_{}", adapter.as_str()));
        sb.write_file(&src.join("weights.bin"), b"payload");
        let dst = sb.target(adapter.as_str());
        let req = ConfigRelocateRequest::redirect_only(adapter, &dst)
            .with_migration(Some(src.clone()), EnvMigrationMode::CopyAndKeepSource);
        let report = execute_config_relocate_with(&req, &deps, &mut ledger, &cancel, None)
            .expect("copy and keep source");
        assert!(!report.source_removed);
        assert!(src.join("weights.bin").exists());
        assert!(dst.join("weights.bin").exists());
        assert_eq!(report.reclaimed_source_bytes, 0);
        assert_eq!(
            reg.get_value(var_name).unwrap().unwrap().value,
            dst.display().to_string()
        );
    }

    // Blacklisted destination (`C:\Windows\System32\EvilCache`) must be rejected.
    let bad_req = ConfigRelocateRequest::redirect_only(
        ConfigAdapterId::Torch,
        PathBuf::from(r"C:\Windows\System32\EvilCache"),
    );
    let err = preflight_config_relocate_with(&bad_req, &deps).unwrap_err();
    assert!(matches!(err, ActionError::BlacklistBlocked { .. }));

    // UNC destination must be rejected.
    let unc_req = ConfigRelocateRequest::redirect_only(
        ConfigAdapterId::Torch,
        PathBuf::from(r"\\fileserver\share\torch"),
    );
    let err = preflight_config_relocate_with(&unc_req, &deps).unwrap_err();
    assert!(matches!(err, ActionError::InvalidPath { .. }));
}

#[test]
fn uv_and_uv_python_toml_conflict_patch_backup_rollback_and_corrupt_downgrade() {
    let sb = Sandbox::new("uv_toml");
    let uv_toml = sb.app_data.join("uv").join("uv.toml");
    let original = "# Global uv config\r\ncache-dir = 'C:\\Old\\uv-cache' # keep comment\r\npython-install-dir = \"C:\\\\Old\\\\uv-py\"\r\n\r\n[pip]\r\nindex-url = \"https://pypi.org/simple\"\r\n";
    sb.write_file(&uv_toml, original.as_bytes());

    let guard = sb.guard();
    let env = sb.env();
    let (reg, broadcaster, locks, vol, procs) = default_mocks();
    let deps = ConfigRelocateDeps::new(
        &guard,
        &env,
        &sb.data_dir,
        &reg,
        &broadcaster,
        &locks,
        &vol,
        &procs,
    );

    let probed = probe_config_adapter_with(ConfigAdapterId::Uv, &deps).unwrap();
    assert_eq!(probed.availability, ConfigRelocateAvailability::Ready);
    assert!(probed
        .conflicts
        .iter()
        .any(|c| c.kind == ConfigConflictKind::ConfigOverridesEnv));

    let mut ledger = RelocationLedgerStore::open_in_memory().unwrap();
    let cancel = CancelToken::new();
    let target_uv = sb.target("uv_cache");
    let req = ConfigRelocateRequest::redirect_only(ConfigAdapterId::Uv, &target_uv);
    let rep = execute_config_relocate_with(&req, &deps, &mut ledger, &cancel, None).unwrap();

    let updated = fs::read_to_string(&uv_toml).unwrap();
    assert!(updated.contains(&format!(
        "cache-dir = '{}' # keep comment",
        target_uv.display()
    )));
    assert!(updated.contains("[pip]"));
    assert!(updated.contains("python-install-dir = \"C:\\\\Old\\\\uv-py\""));
    assert_eq!(
        reg.get_value("UV_CACHE_DIR").unwrap().unwrap().value,
        target_uv.display().to_string()
    );
    let backup_file = sb
        .data_dir
        .join(CONFIG_BACKUPS_SUBDIR)
        .join(&rep.record_id)
        .join("uv.toml.bak");
    assert_eq!(fs::read_to_string(&backup_file).unwrap(), original);

    // Rollback restores original uv.toml verbatim.
    rollback_config_relocation_with(
        &rep.record_id,
        &ConfigRollbackOptions::default(),
        &deps,
        &mut ledger,
    )
    .unwrap();
    assert_eq!(fs::read_to_string(&uv_toml).unwrap(), original);
    assert!(reg.get_value("UV_CACHE_DIR").unwrap().is_none());

    // Now test uv_python patching `python-install-dir`.
    let target_py = sb.target("uv_py");
    let req_py = ConfigRelocateRequest::redirect_only(ConfigAdapterId::UvPython, &target_py);
    let rep_py = execute_config_relocate_with(&req_py, &deps, &mut ledger, &cancel, None).unwrap();
    let updated_py = fs::read_to_string(&uv_toml).unwrap();
    assert!(updated_py.contains(&format!("python-install-dir = '{}'", target_py.display())));
    assert_eq!(
        reg.get_value("UV_PYTHON_INSTALL_DIR")
            .unwrap()
            .unwrap()
            .value,
        target_py.display().to_string()
    );
    rollback_config_relocation_with(
        &rep_py.record_id,
        &ConfigRollbackOptions::default(),
        &deps,
        &mut ledger,
    )
    .unwrap();

    // Corrupt uv.toml (unclosed string) -> automatically downgrades to manual guide.
    sb.write_file(&uv_toml, b"cache-dir = \"C:\\unclosed\n");
    let err = preflight_config_relocate_with(&req, &deps).unwrap_err();
    assert!(matches!(
        err,
        ActionError::ConfigRelocateDowngradedToGuide { .. }
    ));
}

#[test]
fn pnpm_rc_create_patch_conflict_and_rollback() {
    let sb = Sandbox::new("pnpm");
    let guard = sb.guard();
    let env = sb.env();
    let (reg, broadcaster, locks, vol, procs) = default_mocks();
    reg.seed(
        "NPM_CONFIG_STORE_DIR",
        EnvRegistryValue::sz(r"C:\Old\pnpm-store"),
    );
    let deps = ConfigRelocateDeps::new(
        &guard,
        &env,
        &sb.data_dir,
        &reg,
        &broadcaster,
        &locks,
        &vol,
        &procs,
    );

    let rc_path = sb.local_app_data.join("pnpm").join("config").join("rc");
    assert!(!rc_path.exists());

    let probed = probe_config_adapter_with(ConfigAdapterId::Pnpm, &deps).unwrap();
    assert!(probed
        .conflicts
        .iter()
        .any(|c| c.kind == ConfigConflictKind::EnvOverridesConfig));

    let mut ledger = RelocationLedgerStore::open_in_memory().unwrap();
    let cancel = CancelToken::new();
    let target = sb.target("pnpm store");
    let req = ConfigRelocateRequest::redirect_only(ConfigAdapterId::Pnpm, &target);
    let rep = execute_config_relocate_with(&req, &deps, &mut ledger, &cancel, None).unwrap();

    let rc_text = fs::read_to_string(&rc_path).unwrap();
    assert!(rc_text.contains(&format!("store-dir=\"{}\"", target.display())));
    assert_eq!(
        reg.get_value("NPM_CONFIG_STORE_DIR")
            .unwrap()
            .unwrap()
            .value,
        target.display().to_string()
    );

    // Rollback removes the freshly created rc file and restores NPM_CONFIG_STORE_DIR.
    let rb = rollback_config_relocation_with(
        &rep.record_id,
        &ConfigRollbackOptions::default(),
        &deps,
        &mut ledger,
    )
    .unwrap();
    assert!(!rc_path.exists());
    assert_eq!(rb.removed_created_config_files, vec![rc_path]);
    assert_eq!(
        reg.get_value("NPM_CONFIG_STORE_DIR")
            .unwrap()
            .unwrap()
            .value,
        r"C:\Old\pnpm-store"
    );
}

#[test]
fn npm_rc_comment_preservation_and_corrupt_syntax_downgrade() {
    let sb = Sandbox::new("npmrc");
    let npmrc = sb.user_profile.join(".npmrc");
    let original = "# corporate mirror\nregistry=https://registry.npmmirror.com\n; existing cache override\ncache=C:\\Old\\npm-cache\n//registry.npmjs.org/:_authToken=secret-token-kept\n";
    sb.write_file(&npmrc, original.as_bytes());

    let guard = sb.guard();
    let env = sb.env();
    let (reg, broadcaster, locks, vol, procs) = default_mocks();
    let deps = ConfigRelocateDeps::new(
        &guard,
        &env,
        &sb.data_dir,
        &reg,
        &broadcaster,
        &locks,
        &vol,
        &procs,
    );

    let mut ledger = RelocationLedgerStore::open_in_memory().unwrap();
    let cancel = CancelToken::new();
    let target = sb.target("npm-cache");
    let req = ConfigRelocateRequest::redirect_only(ConfigAdapterId::Npm, &target);
    let rep = execute_config_relocate_with(&req, &deps, &mut ledger, &cancel, None).unwrap();

    let updated = fs::read_to_string(&npmrc).unwrap();
    assert!(updated.contains("# corporate mirror"));
    assert!(updated.contains("registry=https://registry.npmmirror.com"));
    assert!(updated.contains("; existing cache override"));
    assert!(updated.contains("//registry.npmjs.org/:_authToken=secret-token-kept"));
    assert!(updated.contains(&format!("cache={}", target.display())));
    assert_eq!(
        reg.get_value("NPM_CONFIG_CACHE").unwrap().unwrap().value,
        target.display().to_string()
    );

    rollback_config_relocation_with(
        &rep.record_id,
        &ConfigRollbackOptions::default(),
        &deps,
        &mut ledger,
    )
    .unwrap();
    assert_eq!(fs::read_to_string(&npmrc).unwrap(), original);

    // Unparseable `.npmrc` lines MUST downgrade to guide without mutating disk or registry.
    for broken in [
        "line-without-equals\ncache=C:\\old\n",
        "[global]\ncache=C:\\old\n",
        "cache=\"C:\\unclosed\n",
        "cache=C:\\one\ncache=C:\\two\n",
    ] {
        sb.write_file(&npmrc, broken.as_bytes());
        let err = preflight_config_relocate_with(&req, &deps).unwrap_err();
        assert!(
            matches!(err, ActionError::ConfigRelocateDowngradedToGuide { .. }),
            "expected downgrade for broken npmrc: {broken:?}, got {err:?}"
        );
    }
}

#[test]
fn pip_ini_global_section_only_preservation_and_corrupt_downgrade() {
    let sb = Sandbox::new("pip_ini");
    let pip_ini = sb.app_data.join("pip").join("pip.ini");
    let original = "; user pip config\r\n[global]\r\nindex-url = https://pypi.tuna.tsinghua.edu.cn/simple\r\ncache-dir = C:\\Old\\pip\r\n\r\n[install]\r\ntrusted-host = pypi.tuna.tsinghua.edu.cn\r\nno-compile = true\r\n";
    sb.write_file(&pip_ini, original.as_bytes());

    let guard = sb.guard();
    let env = sb.env();
    let (reg, broadcaster, locks, vol, procs) = default_mocks();
    let deps = ConfigRelocateDeps::new(
        &guard,
        &env,
        &sb.data_dir,
        &reg,
        &broadcaster,
        &locks,
        &vol,
        &procs,
    );

    let mut ledger = RelocationLedgerStore::open_in_memory().unwrap();
    let cancel = CancelToken::new();
    let target = sb.target("pip-cache");
    let req = ConfigRelocateRequest::redirect_only(ConfigAdapterId::Pip, &target);
    let rep = execute_config_relocate_with(&req, &deps, &mut ledger, &cancel, None).unwrap();

    let updated = fs::read_to_string(&pip_ini).unwrap();
    assert!(updated.contains("; user pip config"));
    assert!(updated.contains("index-url = https://pypi.tuna.tsinghua.edu.cn/simple"));
    assert!(updated.contains(&format!("cache-dir = {}", target.display())));
    assert!(updated
        .contains("[install]\r\ntrusted-host = pypi.tuna.tsinghua.edu.cn\r\nno-compile = true"));
    assert_eq!(
        reg.get_value("PIP_CACHE_DIR").unwrap().unwrap().value,
        target.display().to_string()
    );

    rollback_config_relocation_with(
        &rep.record_id,
        &ConfigRollbackOptions::default(),
        &deps,
        &mut ledger,
    )
    .unwrap();
    assert_eq!(fs::read_to_string(&pip_ini).unwrap(), original);

    // Malformed INI -> downgrade.
    sb.write_file(&pip_ini, b"[global\ncache-dir = C:\\old\n");
    assert!(matches!(
        preflight_config_relocate_with(&req, &deps).unwrap_err(),
        ActionError::ConfigRelocateDowngradedToGuide { .. }
    ));
}

#[test]
fn conda_condarc_yaml_validation_prepend_first_and_corrupt_downgrade() {
    let sb = Sandbox::new("condarc");
    let condarc = sb.user_profile.join(".condarc");
    let guard = sb.guard();
    let env = sb.env();
    let (reg, broadcaster, locks, vol, procs) = default_mocks();
    let deps = ConfigRelocateDeps::new(
        &guard,
        &env,
        &sb.data_dir,
        &reg,
        &broadcaster,
        &locks,
        &vol,
        &procs,
    );
    let mut ledger = RelocationLedgerStore::open_in_memory().unwrap();
    let cancel = CancelToken::new();

    // Case 1: `.condarc` exists without `pkgs_dirs` -> should NOT touch `.condarc`.
    let no_pkgs = "channels:\n  - defaults\n";
    sb.write_file(&condarc, no_pkgs.as_bytes());
    let t1 = sb.target("conda_pkgs_1");
    let rep1 = execute_config_relocate_with(
        &ConfigRelocateRequest::redirect_only(ConfigAdapterId::CondaPkgs, &t1),
        &deps,
        &mut ledger,
        &cancel,
        None,
    )
    .unwrap();
    assert!(rep1.modified_config_files.is_empty());
    assert_eq!(fs::read_to_string(&condarc).unwrap(), no_pkgs);

    // Case 2: `.condarc` declares `pkgs_dirs` & `envs_dirs` -> prepend new target first.
    let with_dirs = "channels:\n  - conda-forge\npkgs_dirs:\n  - C:\\Users\\Dev\\.conda\\pkgs\nenvs_dirs:\n  - C:\\Users\\Dev\\.conda\\envs\n";
    sb.write_file(&condarc, with_dirs.as_bytes());

    let t2 = sb.target("conda_pkgs_2");
    let rep2 = execute_config_relocate_with(
        &ConfigRelocateRequest::redirect_only(ConfigAdapterId::CondaPkgs, &t2),
        &deps,
        &mut ledger,
        &cancel,
        None,
    )
    .unwrap();
    assert_eq!(rep2.modified_config_files, vec![condarc.clone()]);
    let parsed: serde_yml::Value =
        serde_yml::from_str(&fs::read_to_string(&condarc).unwrap()).unwrap();
    let pkgs_seq = parsed
        .as_mapping()
        .unwrap()
        .get(serde_yml::Value::String("pkgs_dirs".to_string()))
        .unwrap()
        .as_sequence()
        .unwrap();
    assert_eq!(pkgs_seq[0].as_str().unwrap(), t2.display().to_string());
    assert_eq!(pkgs_seq[1].as_str().unwrap(), r"C:\Users\Dev\.conda\pkgs");

    // Rollback restores original `.condarc` verbatim.
    rollback_config_relocation_with(
        &rep2.record_id,
        &ConfigRollbackOptions::default(),
        &deps,
        &mut ledger,
    )
    .unwrap();
    assert_eq!(fs::read_to_string(&condarc).unwrap(), with_dirs);

    // Case 3: `cfg:conda_envs` prepends to `envs_dirs`.
    let t_envs = sb.target("conda_envs");
    let rep_envs = execute_config_relocate_with(
        &ConfigRelocateRequest::redirect_only(ConfigAdapterId::CondaEnvs, &t_envs),
        &deps,
        &mut ledger,
        &cancel,
        None,
    )
    .unwrap();
    let parsed_envs: serde_yml::Value =
        serde_yml::from_str(&fs::read_to_string(&condarc).unwrap()).unwrap();
    let envs_seq = parsed_envs
        .as_mapping()
        .unwrap()
        .get(serde_yml::Value::String("envs_dirs".to_string()))
        .unwrap()
        .as_sequence()
        .unwrap();
    assert_eq!(envs_seq[0].as_str().unwrap(), t_envs.display().to_string());
    assert_eq!(
        reg.get_value("CONDA_ENVS_DIRS").unwrap().unwrap().value,
        t_envs.display().to_string()
    );
    rollback_config_relocation_with(
        &rep_envs.record_id,
        &ConfigRollbackOptions::default(),
        &deps,
        &mut ledger,
    )
    .unwrap();

    // Case 4: Non-sequence `pkgs_dirs` or invalid YAML -> downgrade to guide.
    sb.write_file(&condarc, b"pkgs_dirs: C:\\scalar-not-list\n");
    assert!(matches!(
        preflight_config_relocate_with(
            &ConfigRelocateRequest::redirect_only(ConfigAdapterId::CondaPkgs, &t2),
            &deps
        )
        .unwrap_err(),
        ActionError::ConfigRelocateDowngradedToGuide { .. }
    ));
    sb.write_file(&condarc, b"pkgs_dirs: [unclosed\n");
    assert!(matches!(
        preflight_config_relocate_with(
            &ConfigRelocateRequest::redirect_only(ConfigAdapterId::CondaPkgs, &t2),
            &deps
        )
        .unwrap_err(),
        ActionError::ConfigRelocateDowngradedToGuide { .. }
    ));
}

#[test]
fn maven_settings_xml_create_replace_insert_and_complex_or_broken_downgrade() {
    let sb = Sandbox::new("maven");
    let settings_xml = sb.user_profile.join(".m2").join("settings.xml");
    let guard = sb.guard();
    let env = sb.env();
    let (reg, broadcaster, locks, vol, procs) = default_mocks();
    let deps = ConfigRelocateDeps::new(
        &guard,
        &env,
        &sb.data_dir,
        &reg,
        &broadcaster,
        &locks,
        &vol,
        &procs,
    );
    let mut ledger = RelocationLedgerStore::open_in_memory().unwrap();
    let cancel = CancelToken::new();

    // Case 1: Fresh creation when settings.xml does not exist.
    let t1 = sb.target("m2_repo_1");
    let rep1 = execute_config_relocate_with(
        &ConfigRelocateRequest::redirect_only(ConfigAdapterId::Maven, &t1),
        &deps,
        &mut ledger,
        &cancel,
        None,
    )
    .unwrap();
    assert!(fs::read_to_string(&settings_xml)
        .unwrap()
        .contains(&format!(
            "<localRepository>{}</localRepository>",
            t1.display()
        )));
    rollback_config_relocation_with(
        &rep1.record_id,
        &ConfigRollbackOptions::default(),
        &deps,
        &mut ledger,
    )
    .unwrap();
    assert!(!settings_xml.exists());

    // Case 2: Existing Maven XML with comments containing commented-out `<localRepository>` + mirrors.
    let existing_xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<settings xmlns="http://maven.apache.org/SETTINGS/1.0.0"
          xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance"
          xsi:schemaLocation="http://maven.apache.org/SETTINGS/1.0.0 https://maven.apache.org/xsd/settings-1.0.0.xsd">
  <!-- <localRepository>C:\commented\out</localRepository> -->
  <localRepository>C:\Old\m2\repository</localRepository>
  <mirrors>
    <mirror>
      <id>aliyun</id>
      <url>https://maven.aliyun.com/repository/public</url>
    </mirror>
  </mirrors>
</settings>
"#;
    sb.write_file(&settings_xml, existing_xml.as_bytes());
    let t2 = sb.target("m2_A&B");
    let rep2 = execute_config_relocate_with(
        &ConfigRelocateRequest::redirect_only(ConfigAdapterId::Maven, &t2),
        &deps,
        &mut ledger,
        &cancel,
        None,
    )
    .unwrap();
    let after2 = fs::read_to_string(&settings_xml).unwrap();
    assert!(after2.contains("<!-- <localRepository>C:\\commented\\out</localRepository> -->"));
    assert!(after2.contains("<id>aliyun</id>"));
    assert!(after2.contains(&format!(
        "<localRepository>{}</localRepository>",
        t2.display().to_string().replace('&', "&amp;")
    )));
    rollback_config_relocation_with(
        &rep2.record_id,
        &ConfigRollbackOptions::default(),
        &deps,
        &mut ledger,
    )
    .unwrap();
    assert_eq!(fs::read_to_string(&settings_xml).unwrap(), existing_xml);

    // Case 3: Existing valid `<settings>` without `<localRepository>` -> inserts it.
    let no_local_repo = "<settings>\r\n  <offline>false</offline>\r\n</settings>\r\n";
    sb.write_file(&settings_xml, no_local_repo.as_bytes());
    let rep3 = execute_config_relocate_with(
        &ConfigRelocateRequest::redirect_only(ConfigAdapterId::Maven, &t1),
        &deps,
        &mut ledger,
        &cancel,
        None,
    )
    .unwrap();
    let after3 = fs::read_to_string(&settings_xml).unwrap();
    assert!(after3.contains(&format!(
        "<localRepository>{}</localRepository>",
        t1.display()
    )));
    assert!(after3.contains("<offline>false</offline>"));
    rollback_config_relocation_with(
        &rep3.record_id,
        &ConfigRollbackOptions::default(),
        &deps,
        &mut ledger,
    )
    .unwrap();

    // Case 4: Complex namespaces, DOCTYPE, broken/unbalanced XML -> automatic downgrade!
    for bad_xml in [
        r#"<m:settings xmlns:m="http://maven.apache.org/SETTINGS/1.0.0"><m:localRepository>C:\x</m:localRepository></m:settings>"#,
        r#"<settings xmlns="http://example.com/custom"><localRepository>C:\x</localRepository></settings>"#,
        r#"<!DOCTYPE settings SYSTEM "x.dtd"><settings></settings>"#,
        r#"<settings><mirrors></settings>"#,
        r#"<settings><!-- unclosed comment</settings>"#,
        r#"<settings><localRepository>C:\a</localRepository><localRepository>C:\b</localRepository></settings>"#,
    ] {
        sb.write_file(&settings_xml, bad_xml.as_bytes());
        let err = preflight_config_relocate_with(
            &ConfigRelocateRequest::redirect_only(ConfigAdapterId::Maven, &t1),
            &deps,
        )
        .unwrap_err();
        assert!(
            matches!(err, ActionError::ConfigRelocateDowngradedToGuide { .. }),
            "expected downgrade for bad Maven XML: {bad_xml}, got {err:?}"
        );
    }
}

#[test]
fn go_env_file_and_hkcu_conflict_sync_and_rollback() {
    let sb = Sandbox::new("go_env");
    let go_env = sb.app_data.join("go").join("env");
    let original = "GOPROXY=https://goproxy.cn,direct\nGOMODCACHE=C:\\Old\\go-mod\n";
    sb.write_file(&go_env, original.as_bytes());

    let guard = sb.guard();
    let env = sb.env();
    let (reg, broadcaster, locks, vol, procs) = default_mocks();
    reg.seed("GOMODCACHE", EnvRegistryValue::sz(r"C:\HKCU\go-mod"));
    reg.seed("GOCACHE", EnvRegistryValue::sz(r"C:\HKCU\go-build"));

    let deps = ConfigRelocateDeps::new(
        &guard,
        &env,
        &sb.data_dir,
        &reg,
        &broadcaster,
        &locks,
        &vol,
        &procs,
    );

    let probed = probe_config_adapter_with(ConfigAdapterId::Go, &deps).unwrap();
    assert_eq!(probed.conflicts.len(), 2);
    assert!(probed
        .conflicts
        .iter()
        .all(|c| c.kind == ConfigConflictKind::EnvOverridesConfig));

    let mut ledger = RelocationLedgerStore::open_in_memory().unwrap();
    let cancel = CancelToken::new();
    let mod_target = sb.target("go-mod");
    let build_target = sb.target("go-build");
    let req = ConfigRelocateRequest::redirect_only(ConfigAdapterId::Go, &mod_target)
        .with_go_cache_target(&build_target);
    let rep = execute_config_relocate_with(&req, &deps, &mut ledger, &cancel, None).unwrap();

    let updated = fs::read_to_string(&go_env).unwrap();
    assert!(updated.contains("GOPROXY=https://goproxy.cn,direct"));
    assert!(updated.contains(&format!("GOMODCACHE={}", mod_target.display())));
    assert!(updated.contains(&format!("GOCACHE={}", build_target.display())));
    assert_eq!(
        reg.get_value("GOMODCACHE").unwrap().unwrap().value,
        mod_target.display().to_string()
    );
    assert_eq!(
        reg.get_value("GOCACHE").unwrap().unwrap().value,
        build_target.display().to_string()
    );

    rollback_config_relocation_with(
        &rep.record_id,
        &ConfigRollbackOptions::default(),
        &deps,
        &mut ledger,
    )
    .unwrap();
    assert_eq!(fs::read_to_string(&go_env).unwrap(), original);
    assert_eq!(
        reg.get_value("GOMODCACHE").unwrap().unwrap().value,
        r"C:\HKCU\go-mod"
    );
    assert_eq!(
        reg.get_value("GOCACHE").unwrap().unwrap().value,
        r"C:\HKCU\go-build"
    );
}

#[test]
fn cargo_requires_path_confirmation_and_supports_registry_and_git_only_scope() {
    let sb = Sandbox::new("cargo");
    let src = sb.user_profile.join(".cargo");
    sb.write_file(
        &src.join("bin").join("ripgrep.exe"),
        b"binary-keep-in-place",
    );
    sb.write_file(
        &src.join("config.toml"),
        b"[net]\ngit-fetch-with-cli = true\n",
    );
    sb.write_file(
        &src.join("registry").join("cache").join("serde.crate"),
        b"crate-bytes",
    );
    sb.write_file(&src.join("git").join("db").join("repo.pack"), b"git-pack");

    let guard = sb.guard();
    let env = sb.env();
    let (reg, broadcaster, locks, vol, procs) = default_mocks();
    let deps = ConfigRelocateDeps::new(
        &guard,
        &env,
        &sb.data_dir,
        &reg,
        &broadcaster,
        &locks,
        &vol,
        &procs,
    );

    let target = sb.target("cargo_home");
    let unconfirmed = ConfigRelocateRequest::redirect_only(ConfigAdapterId::Cargo, &target)
        .with_migration(Some(src.clone()), EnvMigrationMode::MoveToTarget)
        .with_cargo_scope(CargoMigrationScope::RegistryAndGitOnly);
    let err = preflight_config_relocate_with(&unconfirmed, &deps).unwrap_err();
    assert!(matches!(
        err,
        ActionError::ConfigRelocateConfirmationRequired {
            confirmation_key: CONFIRM_CARGO_HOME_PATH_IMPACT,
            ..
        }
    ));

    let confirmed = unconfirmed.with_confirmation(CONFIRM_CARGO_HOME_PATH_IMPACT);
    let mut ledger = RelocationLedgerStore::open_in_memory().unwrap();
    let cancel = CancelToken::new();
    let rep = execute_config_relocate_with(&confirmed, &deps, &mut ledger, &cancel, None).unwrap();

    assert_eq!(rep.migrated_files, 2);
    assert!(rep.source_removed);
    // `.cargo\bin` and `config.toml` stay untouched so PATH binaries never break!
    assert!(src.join("bin").join("ripgrep.exe").exists());
    assert!(src.join("config.toml").exists());
    assert!(!src.join("registry").exists());
    assert!(!src.join("git").exists());
    assert!(target
        .join("registry")
        .join("cache")
        .join("serde.crate")
        .exists());
    assert!(target.join("git").join("db").join("repo.pack").exists());
    assert_eq!(
        reg.get_value("CARGO_HOME").unwrap().unwrap().value,
        target.display().to_string()
    );
}

#[test]
fn lm_studio_and_jan_strict_schema_gate_process_lock_and_drift_downgrade() {
    let sb = Sandbox::new("lm_jan");
    let lm_cfg = sb.user_profile.join(".lmstudio").join("settings.json");
    let jan_cfg = sb.app_data.join("Jan").join("settings.json");

    let lm_orig = "{\r\n  \"downloadsFolder\": \"C:\\\\Users\\\\Dev\\\\.lmstudio\\\\models\",\r\n  \"theme\": \"dark\",\r\n  \"gpuOffload\": true\r\n}\r\n";
    let jan_orig =
        "{\n  \"data_folder\": \"C:\\\\Users\\\\Dev\\\\jan\",\n  \"telemetry\": false\n}\n";
    sb.write_file(&lm_cfg, lm_orig.as_bytes());
    sb.write_file(&jan_cfg, jan_orig.as_bytes());

    let guard = sb.guard();
    let env = sb.env();
    let (reg, broadcaster, locks, vol, _) = default_mocks();

    // Running `LM Studio.exe` blocks even RedirectOnly config patching!
    let running_lm = MockProcessNameProbe::with_running(vec![RunningProcessInfo {
        pid: 999,
        exe_name: "LM Studio.exe".to_string(),
    }]);
    let deps_running = ConfigRelocateDeps::new(
        &guard,
        &env,
        &sb.data_dir,
        &reg,
        &broadcaster,
        &locks,
        &vol,
        &running_lm,
    );
    let lm_target = sb.target("LMStudioModels");
    let lm_req = ConfigRelocateRequest::redirect_only(ConfigAdapterId::LmStudio, &lm_target);
    assert!(matches!(
        preflight_config_relocate_with(&lm_req, &deps_running).unwrap_err(),
        ActionError::LockedByProcesses { .. }
    ));

    // Stopped -> patches cleanly preserving unrelated JSON keys & rolls back verbatim.
    let stopped = MockProcessNameProbe::none();
    let deps = ConfigRelocateDeps::new(
        &guard,
        &env,
        &sb.data_dir,
        &reg,
        &broadcaster,
        &locks,
        &vol,
        &stopped,
    );
    let mut ledger = RelocationLedgerStore::open_in_memory().unwrap();
    let cancel = CancelToken::new();

    let lm_rep = execute_config_relocate_with(&lm_req, &deps, &mut ledger, &cancel, None).unwrap();
    let lm_json: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(&lm_cfg).unwrap()).unwrap();
    assert_eq!(lm_json["downloadsFolder"], lm_target.display().to_string());
    assert_eq!(lm_json["theme"], "dark");
    assert_eq!(lm_json["gpuOffload"], true);

    rollback_config_relocation_with(
        &lm_rep.record_id,
        &ConfigRollbackOptions::default(),
        &deps,
        &mut ledger,
    )
    .unwrap();
    assert_eq!(fs::read_to_string(&lm_cfg).unwrap(), lm_orig);

    // Jan happy path & rollback.
    let jan_target = sb.target("JanData");
    let jan_req = ConfigRelocateRequest::redirect_only(ConfigAdapterId::Jan, &jan_target);
    let jan_rep =
        execute_config_relocate_with(&jan_req, &deps, &mut ledger, &cancel, None).unwrap();
    let jan_json: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(&jan_cfg).unwrap()).unwrap();
    assert_eq!(jan_json["data_folder"], jan_target.display().to_string());
    assert_eq!(jan_json["telemetry"], false);
    rollback_config_relocation_with(
        &jan_rep.record_id,
        &ConfigRollbackOptions::default(),
        &deps,
        &mut ledger,
    )
    .unwrap();
    assert_eq!(fs::read_to_string(&jan_cfg).unwrap(), jan_orig);

    // Schema drift cases -> downgrade to guide.
    for drifted in [
        r#"{"storage":{"modelsPath":"C:\\moved"}}"#,
        r#"{"downloadsFolder": 12345}"#,
        r#"{"downloadsFolder": ""}"#,
        r#"{"downloadsFolder": "https://not-a-local-path"}"#,
        r#"{broken json"#,
    ] {
        sb.write_file(&lm_cfg, drifted.as_bytes());
        assert!(
            matches!(
                preflight_config_relocate_with(&lm_req, &deps).unwrap_err(),
                ActionError::ConfigRelocateDowngradedToGuide { .. }
            ),
            "expected downgrade for drifted LM Studio JSON: {drifted}"
        );
    }
}

#[test]
fn oversized_config_over_1mib_and_non_file_or_symlink_blocked() {
    let sb = Sandbox::new("limits");
    let npmrc = sb.user_profile.join(".npmrc");
    let oversized = vec![b'#'; (MAX_CONFIG_FILE_BYTES as usize) + 64];
    sb.write_file(&npmrc, &oversized);

    let guard = sb.guard();
    let env = sb.env();
    let (reg, broadcaster, locks, vol, procs) = default_mocks();
    let deps = ConfigRelocateDeps::new(
        &guard,
        &env,
        &sb.data_dir,
        &reg,
        &broadcaster,
        &locks,
        &vol,
        &procs,
    );

    let probed = probe_config_adapter_with(ConfigAdapterId::Npm, &deps).unwrap();
    assert_eq!(
        probed.availability,
        ConfigRelocateAvailability::DowngradedToGuide
    );
    assert!(probed
        .downgrade_reason
        .as_deref()
        .unwrap_or_default()
        .contains("1048576"));

    // Directory placed at config target must fail closed in atomic_write_config_file.
    let dir_as_cfg = sb.root.join("dir_as_cfg");
    fs::create_dir_all(&dir_as_cfg).unwrap();
    let err = atomic_write_config_file(&dir_as_cfg, b"cache=D:\\x\n", &guard).unwrap_err();
    assert!(matches!(err, ActionError::ConfigFileSymlinkBlocked { .. }));

    // Best-effort real symlink check when the test environment permits symlink_file.
    #[cfg(windows)]
    {
        let real_target = sb.root.join("outside.txt");
        sb.write_file(&real_target, b"cache=C:\\old\n");
        let sym_npmrc = sb.root.join("sym_npmrc");
        if std::os::windows::fs::symlink_file(&real_target, &sym_npmrc).is_ok() {
            let err = atomic_write_config_file(&sym_npmrc, b"cache=D:\\new\n", &guard).unwrap_err();
            assert!(matches!(err, ActionError::ConfigFileSymlinkBlocked { .. }));
        }
    }
}

#[test]
fn rollback_protects_manual_edits_and_verifies_backup_sha256_integrity() {
    let sb = Sandbox::new("rollback_guards");
    let npmrc = sb.user_profile.join(".npmrc");
    let original = "cache=C:\\Old\\npm\n";
    sb.write_file(&npmrc, original.as_bytes());

    let guard = sb.guard();
    let env = sb.env();
    let (reg, broadcaster, locks, vol, procs) = default_mocks();
    let deps = ConfigRelocateDeps::new(
        &guard,
        &env,
        &sb.data_dir,
        &reg,
        &broadcaster,
        &locks,
        &vol,
        &procs,
    );
    let mut ledger = RelocationLedgerStore::open_in_memory().unwrap();
    let cancel = CancelToken::new();

    let target = sb.target("npm_new");
    let req = ConfigRelocateRequest::redirect_only(ConfigAdapterId::Npm, &target);
    let rep = execute_config_relocate_with(&req, &deps, &mut ledger, &cancel, None).unwrap();

    // User manually edits `.npmrc` after apply.
    let user_edit = format!("cache={}\n# my manual edit\n", target.display());
    sb.write_file(&npmrc, user_edit.as_bytes());

    // Default rollback refuses to overwrite manual edits.
    let drift_err = rollback_config_relocation_with(
        &rep.record_id,
        &ConfigRollbackOptions::default(),
        &deps,
        &mut ledger,
    )
    .unwrap_err();
    assert!(matches!(
        drift_err,
        ActionError::ConfigRelocateModifiedSinceApply { .. }
    ));
    assert_eq!(fs::read_to_string(&npmrc).unwrap(), user_edit);

    // Tamper with `.bak` file -> even force rollback MUST reject corrupted backup without touching live `.npmrc`!
    let bak_file = sb
        .data_dir
        .join(CONFIG_BACKUPS_SUBDIR)
        .join(&rep.record_id)
        .join(".npmrc.bak");
    let saved_bak = fs::read(&bak_file).unwrap();
    fs::write(&bak_file, b"tampered-backup").unwrap();

    let corrupt_err = rollback_config_relocation_with(
        &rep.record_id,
        &ConfigRollbackOptions {
            force_overwrite_modified: true,
        },
        &deps,
        &mut ledger,
    )
    .unwrap_err();
    assert!(matches!(
        corrupt_err,
        ActionError::ConfigRelocateBackupCorrupted { .. }
    ));
    assert_eq!(fs::read_to_string(&npmrc).unwrap(), user_edit);

    // Restore valid `.bak` and confirm force rollback succeeds!
    fs::write(&bak_file, &saved_bak).unwrap();
    let rb = rollback_config_relocation_with(
        &rep.record_id,
        &ConfigRollbackOptions {
            force_overwrite_modified: true,
        },
        &deps,
        &mut ledger,
    )
    .unwrap();
    assert_eq!(fs::read_to_string(&npmrc).unwrap(), original);
    assert_eq!(rb.record.status, RelocationStatus::RolledBack);
}

#[test]
fn huggingface_secondary_env_sync_cancel_safety_and_windows_process_probe_smoke() {
    let sb = Sandbox::new("hf_sync");
    let src = sb.user_profile.join(".cache").join("huggingface");
    sb.write_file(&src.join("hub").join("blobs").join("b1"), b"tensor-bytes");

    let guard = sb.guard();
    let env = sb.env();
    let (reg, broadcaster, locks, vol, procs) = default_mocks();
    reg.seed(
        "HUGGINGFACE_HUB_CACHE",
        EnvRegistryValue::sz(r"C:\Old\hf\hub"),
    );
    let deps = ConfigRelocateDeps::new(
        &guard,
        &env,
        &sb.data_dir,
        &reg,
        &broadcaster,
        &locks,
        &vol,
        &procs,
    );

    let probed = probe_config_adapter_with(ConfigAdapterId::HuggingFace, &deps).unwrap();
    assert!(probed
        .conflicts
        .iter()
        .any(|c| c.kind == ConfigConflictKind::SecondaryEnvVarSet));

    let mut ledger = RelocationLedgerStore::open_in_memory().unwrap();
    let target = sb.target("hf_home");
    let req = ConfigRelocateRequest::redirect_only(ConfigAdapterId::HuggingFace, &target)
        .with_migration(Some(src.clone()), EnvMigrationMode::MoveToTarget);

    // Pre-cancelled token aborts cleanly before mutating disk or registry.
    let pre_cancelled = CancelToken::new();
    pre_cancelled.cancel();
    let cancel_err =
        execute_config_relocate_with(&req, &deps, &mut ledger, &pre_cancelled, None).unwrap_err();
    assert!(matches!(cancel_err, ActionError::Cancelled { .. }));
    assert!(src.join("hub").join("blobs").join("b1").exists());
    assert!(!target.exists());

    // Normal execution syncs both HF_HOME and HUGGINGFACE_HUB_CACHE.
    let cancel = CancelToken::new();
    let rep = execute_config_relocate_with(&req, &deps, &mut ledger, &cancel, None).unwrap();
    assert_eq!(
        reg.get_value("HF_HOME").unwrap().unwrap().value,
        target.display().to_string()
    );
    assert_eq!(
        reg.get_value("HUGGINGFACE_HUB_CACHE")
            .unwrap()
            .unwrap()
            .value,
        target.join("hub").display().to_string()
    );

    // Rollback restores HUGGINGFACE_HUB_CACHE and removes HF_HOME.
    rollback_config_relocation_with(
        &rep.record_id,
        &ConfigRollbackOptions::default(),
        &deps,
        &mut ledger,
    )
    .unwrap();
    assert!(reg.get_value("HF_HOME").unwrap().is_none());
    assert_eq!(
        reg.get_value("HUGGINGFACE_HUB_CACHE")
            .unwrap()
            .unwrap()
            .value,
        r"C:\Old\hf\hub"
    );

    // Real Windows ToolHelp read-only smoke test.
    let probe = WindowsProcessNameProbe;
    let found = probe
        .find_running_processes(&["__diskpulse_nonexistent_process_99999.exe"])
        .expect("toolhelp snapshot smoke");
    assert!(found.is_empty());
}

#[test]
fn registry_write_failure_rolls_back_already_patched_config_file() {
    let sb = Sandbox::new("reg_fail_rollback");
    let npmrc = sb.user_profile.join(".npmrc");
    let original = "cache=C:\\Old\\npm\nregistry=https://registry.npmjs.org/\n";
    sb.write_file(&npmrc, original.as_bytes());

    let guard = sb.guard();
    let env = sb.env();
    let (reg, broadcaster, locks, vol, procs) = default_mocks();
    reg.fail_next_set("simulated HKCU write failure");

    let deps = ConfigRelocateDeps::new(
        &guard,
        &env,
        &sb.data_dir,
        &reg,
        &broadcaster,
        &locks,
        &vol,
        &procs,
    );
    let mut ledger = RelocationLedgerStore::open_in_memory().unwrap();
    let cancel = CancelToken::new();
    let target = sb.target("npm_fail");
    let req = ConfigRelocateRequest::redirect_only(ConfigAdapterId::Npm, &target);

    let err = execute_config_relocate_with(&req, &deps, &mut ledger, &cancel, None).unwrap_err();
    assert!(matches!(err, ActionError::EnvRegistryFailed { .. }));
    // In-flight rollback must have restored `.npmrc` to its exact original contents!
    assert_eq!(fs::read_to_string(&npmrc).unwrap(), original);
    assert_eq!(broadcaster.broadcast_count(), 0);
}

#[test]
fn p1_2_concurrent_config_modification_during_copy_aborts_without_overwriting() {
    // Scenario A: existing `.npmrc` modified concurrently during long data copy.
    let sb = Sandbox::new("p1_2_concurrent_edit");
    let npmrc = sb.user_profile.join(".npmrc");
    let original = "cache=C:\\Old\\npm\nregistry=https://registry.npmjs.org/\n";
    let user_concurrent_edit =
        "cache=C:\\Old\\npm\nregistry=https://private.corp.example/\n//private.corp.example/:_authToken=keep-me\n";
    sb.write_file(&npmrc, original.as_bytes());

    let src = sb.local_app_data.join("npm-cache");
    sb.write_file(&src.join("pkg1.tgz"), b"payload-1");
    sb.write_file(&src.join("pkg2.tgz"), b"payload-2");

    let guard = sb.guard();
    let env = sb.env();
    let (reg, broadcaster, locks, vol, procs) = default_mocks();
    let deps = ConfigRelocateDeps::new(
        &guard,
        &env,
        &sb.data_dir,
        &reg,
        &broadcaster,
        &locks,
        &vol,
        &procs,
    );
    let mut ledger = RelocationLedgerStore::open_in_memory().unwrap();
    let cancel = CancelToken::new();
    let target = sb.target("npm_concurrent_edit");
    let req = ConfigRelocateRequest::redirect_only(ConfigAdapterId::Npm, &target)
        .with_migration(Some(src.clone()), EnvMigrationMode::CopyAndKeepSource);

    let npmrc_clone = npmrc.clone();
    let mut injected = false;
    let mut on_progress = |_ap: core_actions::ActionProgress| {
        if !injected {
            fs::write(&npmrc_clone, user_concurrent_edit.as_bytes()).unwrap();
            injected = true;
        }
    };

    let err =
        execute_config_relocate_with(&req, &deps, &mut ledger, &cancel, Some(&mut on_progress))
            .expect_err("concurrent edit during copy must abort before overwriting config");
    assert!(injected, "progress hook must have fired during copy");
    assert_eq!(err.code(), "config_relocate_modified_since_apply");
    // User's concurrent edit MUST remain untouched; no stale backup or target should remain.
    assert_eq!(fs::read_to_string(&npmrc).unwrap(), user_concurrent_edit);
    assert!(
        !target.exists(),
        "staged target directory must be cleaned on conflict abort"
    );
    assert!(!sb.data_dir.join("config_backups").exists());
    let recs = ledger.list_records(&Default::default()).unwrap();
    assert_eq!(recs.len(), 1);
    assert_eq!(recs[0].status, core_actions::RelocationStatus::Failed);
    assert!(!recs[0].can_rollback());

    // Scenario B: Maven `settings.xml` did NOT exist before copy (planned as `existed_before=false`
    // file creation), and user created it concurrently during copy.
    let sb2 = Sandbox::new("p1_2_concurrent_create");
    let settings_xml = sb2.user_profile.join(".m2").join("settings.xml");
    let src2 = sb2.user_profile.join(".m2").join("repository");
    sb2.write_file(&src2.join("a.jar"), b"aaa");

    let guard2 = sb2.guard();
    let env2 = sb2.env();
    let (reg2, broadcaster2, locks2, vol2, procs2) = default_mocks();
    let deps2 = ConfigRelocateDeps::new(
        &guard2,
        &env2,
        &sb2.data_dir,
        &reg2,
        &broadcaster2,
        &locks2,
        &vol2,
        &procs2,
    );
    let mut ledger2 = RelocationLedgerStore::open_in_memory().unwrap();
    let target2 = sb2.target("maven_concurrent_create");
    let req2 = ConfigRelocateRequest::redirect_only(ConfigAdapterId::Maven, &target2)
        .with_migration(Some(src2), EnvMigrationMode::CopyAndKeepSource);

    let settings_clone = settings_xml.clone();
    let mut created_concurrently = false;
    let mut on_progress2 = |_ap: core_actions::ActionProgress| {
        if !created_concurrently {
            if let Some(parent) = settings_clone.parent() {
                fs::create_dir_all(parent).unwrap();
            }
            fs::write(
                &settings_clone,
                b"<settings><localRepository>E:\\UserMaven</localRepository></settings>\n",
            )
            .unwrap();
            created_concurrently = true;
        }
    };

    let err2 = execute_config_relocate_with(
        &req2,
        &deps2,
        &mut ledger2,
        &CancelToken::new(),
        Some(&mut on_progress2),
    )
    .expect_err("concurrent config creation during copy must abort without overwriting");
    assert!(created_concurrently);
    assert_eq!(err2.code(), "config_relocate_modified_since_apply");
    assert_eq!(
        fs::read_to_string(&settings_xml).unwrap(),
        "<settings><localRepository>E:\\UserMaven</localRepository></settings>\n"
    );
    assert!(!target2.exists());
}

#[test]
fn p1_3_cancel_before_config_write_marks_failed_and_never_deletes_subsequent_user_config() {
    let sb = Sandbox::new("p1_3_cancel_pre_config");
    let settings_xml = sb.user_profile.join(".m2").join("settings.xml");
    assert!(
        !settings_xml.exists(),
        "precondition: settings.xml does not exist yet"
    );

    let src = sb.user_profile.join(".m2").join("repository");
    sb.write_file(&src.join("f1.jar"), b"chunk-1");
    sb.write_file(&src.join("f2.jar"), b"chunk-2");

    let guard = sb.guard();
    let env = sb.env();
    let (reg, broadcaster, locks, vol, procs) = default_mocks();
    let deps = ConfigRelocateDeps::new(
        &guard,
        &env,
        &sb.data_dir,
        &reg,
        &broadcaster,
        &locks,
        &vol,
        &procs,
    );
    let mut ledger = RelocationLedgerStore::open_in_memory().unwrap();
    let cancel = CancelToken::new();
    let target = sb.target("maven_cancelled");
    let req = ConfigRelocateRequest::redirect_only(ConfigAdapterId::Maven, &target)
        .with_migration(Some(src), EnvMigrationMode::CopyAndKeepSource);

    // Cancel during Step 3 data copy (before any config file or HKCU\Environment write).
    let cancel_in_cb = cancel.clone();
    let mut on_progress = |_ap: core_actions::ActionProgress| {
        cancel_in_cb.cancel();
    };
    let err =
        execute_config_relocate_with(&req, &deps, &mut ledger, &cancel, Some(&mut on_progress))
            .expect_err("cancellation during copy must return Cancelled");
    assert!(matches!(err, ActionError::Cancelled { .. }));
    assert!(!target.exists(), "staged target must be cleaned on cancel");

    // Ledger MUST record `Failed` (NOT rollbackable `Interrupted`).
    let recs = ledger.list_records(&Default::default()).unwrap();
    assert_eq!(recs.len(), 1);
    assert_eq!(recs[0].status, core_actions::RelocationStatus::Failed);
    assert!(
        !recs[0].can_rollback(),
        "pre-config cancel record must never be rollbackable"
    );

    // User subsequently creates their own `settings.xml`; attempting rollback MUST
    // be rejected and MUST NEVER delete the user's newly created config file!
    sb.write_file(
        &settings_xml,
        b"<settings><localRepository>E:\\MyMaven</localRepository></settings>\n",
    );

    let rb_err = rollback_config_relocation_with(
        &recs[0].record_id,
        &ConfigRollbackOptions::default(),
        &deps,
        &mut ledger,
    )
    .expect_err("rollback of a pre-config cancelled record must be rejected");
    assert_eq!(rb_err.code(), "invalid_relocation_state");
    assert_eq!(
        fs::read_to_string(&settings_xml).unwrap(),
        "<settings><localRepository>E:\\MyMaven</localRepository></settings>\n"
    );
}
