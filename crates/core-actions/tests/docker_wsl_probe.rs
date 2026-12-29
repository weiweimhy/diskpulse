use std::collections::BTreeMap;
use std::path::Path;
use std::sync::Mutex;

use core_actions::{
    decode_wsl_output, execute_verified_local_docker_prune_with, is_allowed_local_context_endpoint,
    is_valid_docker_context_name, is_whitelisted_local_docker_endpoint, parse_docker_human_size,
    parse_docker_ps_json, parse_docker_system_df_json, parse_wsl_list_verbose,
    probe_docker_wsl_with, redact_endpoint_credentials, verify_docker_daemon_identity_with,
    ActionError, CommandExecutor, CommandTemplate, DockerDfCategory, DockerEnvSnapshot,
    DockerProbeStatus, LxssDistroRecord, MockProcessRunner, MockRecycleBinCleaner,
    MockVhdxCompactor, PathGuard, ProcessInvocation, RawProcessOutput, RawProcessRunner,
    VhdxFileStats, VhdxStatReader, WslDistroState, WslProbeStatus, WslRegistryReader,
    KNOWN_COMMAND_TEMPLATE_IDS, MAX_DOCKER_BUILDER_PRUNE_KEEP_STORAGE_MB,
    MAX_DOCKER_BUILDER_PRUNE_UNTIL_HOURS, MIN_DOCKER_BUILDER_PRUNE_KEEP_STORAGE_MB,
    MIN_DOCKER_BUILDER_PRUNE_UNTIL_HOURS,
};
use core_protocol::UserContext;

type RecordedCall = (String, Vec<String>, Vec<String>);

type ScriptFn =
    Box<dyn Fn(&ProcessInvocation, &[&str]) -> Result<RawProcessOutput, ActionError> + Send + Sync>;

struct MockRawRunner {
    calls: Mutex<Vec<RecordedCall>>,
    handler: ScriptFn,
}

impl MockRawRunner {
    fn new<F>(handler: F) -> Self
    where
        F: Fn(&ProcessInvocation, &[&str]) -> Result<RawProcessOutput, ActionError>
            + Send
            + Sync
            + 'static,
    {
        Self {
            calls: Mutex::new(Vec::new()),
            handler: Box::new(handler),
        }
    }

    fn calls(&self) -> Vec<RecordedCall> {
        self.calls.lock().unwrap().clone()
    }
}

impl RawProcessRunner for MockRawRunner {
    fn run_raw(
        &self,
        _template_id: &'static str,
        invocation: &ProcessInvocation,
        env_remove: &[&str],
    ) -> Result<RawProcessOutput, ActionError> {
        self.calls.lock().unwrap().push((
            invocation.program.clone(),
            invocation.args.clone(),
            env_remove.iter().map(|s| (*s).to_string()).collect(),
        ));
        (self.handler)(invocation, env_remove)
    }
}

struct MockRegistry(Result<Vec<LxssDistroRecord>, String>);

impl WslRegistryReader for MockRegistry {
    fn list_distros(&self) -> Result<Vec<LxssDistroRecord>, String> {
        self.0.clone()
    }
}

struct MockVhdxStats(BTreeMap<String, VhdxFileStats>);

impl VhdxStatReader for MockVhdxStats {
    fn stat_vhdx(&self, path: &Path) -> Option<VhdxFileStats> {
        self.0
            .get(&path.to_string_lossy().to_ascii_lowercase())
            .copied()
    }
}

fn encode_utf16le(text: &str, with_bom: bool) -> Vec<u8> {
    let mut out = Vec::new();
    if with_bom {
        out.extend_from_slice(&[0xFF, 0xFE]);
    }
    for unit in text.encode_utf16() {
        out.extend_from_slice(&unit.to_le_bytes());
    }
    out
}

fn ok_utf8(stdout: &str) -> Result<RawProcessOutput, ActionError> {
    Ok(RawProcessOutput {
        exit_code: 0,
        stdout: stdout.as_bytes().to_vec(),
        stderr: Vec::new(),
    })
}

fn test_executor() -> CommandExecutor<MockProcessRunner, MockVhdxCompactor, MockRecycleBinCleaner> {
    let guard = PathGuard::from_user_context(&UserContext {
        user_sid: "S-1-5-21-1-2-3-1001".to_string(),
        user_profile: r"C:\Users\Alice".to_string(),
        local_app_data: r"C:\Users\Alice\AppData\Local".to_string(),
        username: Some("Alice".to_string()),
        user_env_overrides: BTreeMap::new(),
    });
    CommandExecutor::new(
        guard,
        MockProcessRunner::new(),
        MockVhdxCompactor::succeeding(0, 0),
        MockRecycleBinCleaner::new(),
    )
}

#[test]
fn docker_templates_bidirectional_json_compat_and_bounds() {
    // Old unit-variant JSON deserializes into all-default struct variant.
    let legacy_json = r#"{"template_id":"docker_builder_prune"}"#;
    let parsed: CommandTemplate = serde_json::from_str(legacy_json).unwrap();
    assert_eq!(
        parsed,
        CommandTemplate::DockerBuilderPrune {
            until_hours: None,
            keep_storage_mb: None,
            all: false,
        }
    );
    assert!(!parsed.requires_elevation());

    // Default struct variant serializes back to exact legacy JSON for backward compatibility.
    let reserialized = serde_json::to_string(&parsed).unwrap();
    assert_eq!(reserialized, legacy_json);

    // Explicit nulls / false in JSON also deserialize cleanly.
    let explicit_default_json = r#"{"template_id":"docker_builder_prune","until_hours":null,"keep_storage_mb":null,"all":false}"#;
    let parsed_explicit: CommandTemplate = serde_json::from_str(explicit_default_json).unwrap();
    assert_eq!(parsed_explicit, parsed);

    // New populated JSON round-trips cleanly.
    let populated = CommandTemplate::DockerBuilderPrune {
        until_hours: Some(24),
        keep_storage_mb: Some(2048),
        all: true,
    };
    let populated_json = serde_json::to_string(&populated).unwrap();
    let roundtrip: CommandTemplate = serde_json::from_str(&populated_json).unwrap();
    assert_eq!(roundtrip, populated);

    // `DockerImagePruneDangling` round-trips, rejects any params, and never requires elevation.
    let img_tpl = CommandTemplate::DockerImagePruneDangling;
    assert!(!img_tpl.requires_elevation());
    assert_eq!(img_tpl.template_id(), "docker_image_prune_dangling");
    let img_json = serde_json::to_string(&img_tpl).unwrap();
    assert_eq!(img_json, r#"{"template_id":"docker_image_prune_dangling"}"#);
    let img_back: CommandTemplate = serde_json::from_str(&img_json).unwrap();
    assert_eq!(img_back, img_tpl);

    let mut bad_img_params = BTreeMap::new();
    bad_img_params.insert("all".to_string(), "true".to_string());
    assert_eq!(
        CommandTemplate::from_template_id("docker_image_prune_dangling", &bad_img_params)
            .unwrap_err()
            .code(),
        "invalid_command_parameter"
    );

    // `from_template_id` parses valid optional params for `docker_builder_prune`.
    let mut params = BTreeMap::new();
    params.insert("until_hours".to_string(), "72".to_string());
    params.insert("keep_storage_mb".to_string(), "4096".to_string());
    params.insert("all".to_string(), "true".to_string());
    let from_map = CommandTemplate::from_template_id("docker_builder_prune", &params).unwrap();
    assert_eq!(
        from_map,
        CommandTemplate::DockerBuilderPrune {
            until_hours: Some(72),
            keep_storage_mb: Some(4096),
            all: true,
        }
    );

    // Empty string optional numeric values are treated as omitted.
    let mut empty_num = BTreeMap::new();
    empty_num.insert("until_hours".to_string(), " ".to_string());
    empty_num.insert("keep_storage_mb".to_string(), "".to_string());
    assert_eq!(
        CommandTemplate::from_template_id("docker_builder_prune", &empty_num).unwrap(),
        parsed
    );

    // Unknown parameter keys are rejected (e.g. attempts to smuggle `volumes`).
    let mut bad_key = BTreeMap::new();
    bad_key.insert("volumes".to_string(), "true".to_string());
    assert_eq!(
        CommandTemplate::from_template_id("docker_builder_prune", &bad_key)
            .unwrap_err()
            .code(),
        "invalid_command_parameter"
    );

    // Boundary checks on both `from_template_id` and `plan()`.
    let exec = test_executor();
    let valid_min = CommandTemplate::DockerBuilderPrune {
        until_hours: Some(MIN_DOCKER_BUILDER_PRUNE_UNTIL_HOURS),
        keep_storage_mb: Some(MIN_DOCKER_BUILDER_PRUNE_KEEP_STORAGE_MB),
        all: false,
    };
    assert!(exec.plan(&valid_min).is_ok());

    let valid_max = CommandTemplate::DockerBuilderPrune {
        until_hours: Some(MAX_DOCKER_BUILDER_PRUNE_UNTIL_HOURS),
        keep_storage_mb: Some(MAX_DOCKER_BUILDER_PRUNE_KEEP_STORAGE_MB),
        all: true,
    };
    assert!(exec.plan(&valid_max).is_ok());

    for invalid in [
        CommandTemplate::DockerBuilderPrune {
            until_hours: Some(0),
            keep_storage_mb: None,
            all: false,
        },
        CommandTemplate::DockerBuilderPrune {
            until_hours: Some(MAX_DOCKER_BUILDER_PRUNE_UNTIL_HOURS + 1),
            keep_storage_mb: None,
            all: false,
        },
        CommandTemplate::DockerBuilderPrune {
            until_hours: None,
            keep_storage_mb: Some(MIN_DOCKER_BUILDER_PRUNE_KEEP_STORAGE_MB - 1),
            all: false,
        },
        CommandTemplate::DockerBuilderPrune {
            until_hours: None,
            keep_storage_mb: Some(MAX_DOCKER_BUILDER_PRUNE_KEEP_STORAGE_MB + 1),
            all: false,
        },
    ] {
        assert_eq!(
            exec.plan(&invalid).unwrap_err().code(),
            "invalid_command_parameter"
        );
    }

    // Confirm volume/system prune templates do not exist.
    assert!(CommandTemplate::from_template_id("docker_volume_prune", &BTreeMap::new()).is_err());
    assert!(CommandTemplate::from_template_id("docker_system_prune", &BTreeMap::new()).is_err());
    assert!(!KNOWN_COMMAND_TEMPLATE_IDS
        .iter()
        .any(|id| id.contains("volume") || id.contains("system_prune")));
}

#[test]
fn docker_endpoint_whitelist_and_redaction_rules() {
    assert!(is_whitelisted_local_docker_endpoint(
        "npipe:////./pipe/dockerDesktopLinuxEngine"
    ));
    assert!(is_whitelisted_local_docker_endpoint(
        "NPIPE:////./PIPE/DOCKERDESKTOPLINUXENGINE"
    ));
    assert!(is_whitelisted_local_docker_endpoint(
        "npipe:////./pipe/docker_engine"
    ));

    for rejected in [
        "",
        "tcp://127.0.0.1:2375",
        "tcp://10.0.0.5:2376",
        "ssh://root@prod.example.com",
        "http://localhost:2375",
        "https://user:secret@docker.example.com:2376",
        "unix:///var/run/docker.sock",
        "fd://",
        "npipe:////./pipe/custom_proxy",
        "npipe:////./pipe/dockerDesktopWindowsEngine",
        "npipe:////./pipe/docker_engine/",
        "npipe:////10.0.0.2/pipe/docker_engine",
        "npipe:////server/pipe/dockerDesktopLinuxEngine",
        "npipe:////./pipe/../pipe/docker_engine",
    ] {
        assert!(
            !is_whitelisted_local_docker_endpoint(rejected),
            "endpoint '{rejected}' must be rejected"
        );
    }

    // Empty/<no value> endpoint only allowed on built-in `default` / `desktop-linux`.
    assert!(is_allowed_local_context_endpoint("default", ""));
    assert!(is_allowed_local_context_endpoint("default", "<no value>"));
    assert!(is_allowed_local_context_endpoint("desktop-linux", ""));
    assert!(!is_allowed_local_context_endpoint("prod", ""));
    assert!(!is_allowed_local_context_endpoint("custom", "<no value>"));
    assert!(is_allowed_local_context_endpoint(
        "custom-local",
        "npipe:////./pipe/dockerDesktopLinuxEngine"
    ));

    // Context name validation blocks flag injection.
    assert!(is_valid_docker_context_name("desktop-linux"));
    assert!(is_valid_docker_context_name("default"));
    assert!(!is_valid_docker_context_name(""));
    assert!(!is_valid_docker_context_name("--config=/tmp/evil"));
    assert!(!is_valid_docker_context_name("-H"));
    assert!(!is_valid_docker_context_name("ctx with space"));

    // Credential redaction hides user:pass without losing host.
    assert_eq!(
        redact_endpoint_credentials("https://alice:s3cr3t@prod.example.com:2376"),
        "https://***@prod.example.com:2376"
    );
    assert_eq!(
        redact_endpoint_credentials("ssh://ops@10.0.0.1"),
        "ssh://***@10.0.0.1"
    );
}

#[test]
fn probe_blocks_remote_docker_host_and_invalid_context_before_calling_docker() {
    for bad_host in [
        "tcp://10.0.0.1:2375",
        "ssh://ops@prod",
        "https://alice:topsecret@docker.example.com:2376",
        "unix:///var/run/docker.sock",
        "npipe:////./pipe/ssh_forwarded",
        "npipe:////remote-host/pipe/docker_engine",
    ] {
        let runner = MockRawRunner::new(|inv, _| {
            if inv.program.eq_ignore_ascii_case("docker") {
                panic!("docker CLI must NOT be invoked when DOCKER_HOST is rejected");
            }
            ok_utf8("")
        });
        let env = DockerEnvSnapshot {
            docker_host: Some(bad_host.to_string()),
            docker_context: Some("desktop-linux".to_string()),
        };
        let report = probe_docker_wsl_with(
            &env,
            None,
            "wsl.exe",
            &runner,
            &MockRegistry(Ok(Vec::new())),
            &MockVhdxStats(BTreeMap::new()),
        );
        assert_eq!(report.docker.status, DockerProbeStatus::BlockedRemote);
        assert!(!report.docker.can_prune);
        assert_eq!(
            report.docker.block_reason_code.as_deref(),
            Some("docker_host_not_local_whitelist")
        );
        assert!(report.docker.daemon_id.is_none());
        if bad_host.contains("topsecret") {
            assert!(!report
                .docker
                .docker_host_env
                .as_deref()
                .unwrap_or("")
                .contains("topsecret"));
            assert!(!report
                .docker
                .block_reason
                .as_deref()
                .unwrap_or("")
                .contains("topsecret"));
        }
        assert!(
            runner
                .calls()
                .iter()
                .all(|(prog, _, _)| !prog.eq_ignore_ascii_case("docker")),
            "expected 0 docker calls for DOCKER_HOST={bad_host}"
        );
    }

    // Invalid DOCKER_CONTEXT (flag injection) is also blocked with 0 docker calls.
    let runner = MockRawRunner::new(|inv, _| {
        if inv.program.eq_ignore_ascii_case("docker") {
            panic!("docker CLI must NOT be invoked on invalid DOCKER_CONTEXT");
        }
        ok_utf8("")
    });
    let env = DockerEnvSnapshot {
        docker_host: None,
        docker_context: Some("--config=/evil".to_string()),
    };
    let report = probe_docker_wsl_with(
        &env,
        None,
        "wsl.exe",
        &runner,
        &MockRegistry(Ok(Vec::new())),
        &MockVhdxStats(BTreeMap::new()),
    );
    assert_eq!(report.docker.status, DockerProbeStatus::BlockedRemote);
    assert_eq!(
        report.docker.block_reason_code.as_deref(),
        Some("invalid_docker_context_name")
    );
}

#[test]
fn probe_blocks_remote_context_endpoint_without_calling_info_df_or_ps() {
    let runner = MockRawRunner::new(|inv, env_remove| {
        if inv.program.eq_ignore_ascii_case("wsl.exe") {
            return ok_utf8("");
        }
        assert!(env_remove.contains(&"DOCKER_HOST"));
        if inv.args.iter().any(|a| a == "context") {
            return ok_utf8("prod\tssh://ops@prod.internal\n");
        }
        panic!(
            "unexpected docker call after remote context block: {:?}",
            inv.args
        );
    });
    let report = probe_docker_wsl_with(
        &DockerEnvSnapshot::default(),
        None,
        "wsl.exe",
        &runner,
        &MockRegistry(Ok(Vec::new())),
        &MockVhdxStats(BTreeMap::new()),
    );
    assert_eq!(report.docker.status, DockerProbeStatus::BlockedRemote);
    assert!(!report.docker.can_prune);
    assert_eq!(report.docker.context_name.as_deref(), Some("prod"));
    assert_eq!(
        report.docker.context_endpoint.as_deref(),
        Some("ssh://***@prod.internal")
    );
    assert_eq!(
        report.docker.block_reason_code.as_deref(),
        Some("docker_context_endpoint_not_local")
    );
}

#[test]
fn probe_freezes_local_daemon_parses_df_ps_utf16le_wsl_lxss_and_dedups_vhdx() {
    let wsl_text = "  NAME                   STATE           VERSION\r\n* Ubuntu-22.04           Running         2\r\n  docker-desktop         Stopped         2\r\n  docker-desktop-data    Running         2\r\n";
    let wsl_utf16le_no_bom = encode_utf16le(wsl_text, false);

    let df_ndjson = concat!(
        r#"{"Type":"Images","TotalCount":"6","Active":"2","Size":"2.4GB","Reclaimable":"1.2GB (50%)"}"#,
        "\n",
        r#"{"Type":"Containers","TotalCount":"2","Active":"1","Size":"120MB","Reclaimable":"0B"}"#,
        "\n",
        r#"{"Type":"Local Volumes","TotalCount":"3","Active":"1","Size":"5GB","Reclaimable":"2.5GB (50%)"}"#,
        "\n",
        r#"{"Type":"Build Cache","TotalCount":42,"Active":0,"Size":"3.5GB","Reclaimable":"3.5GB (100%)"}"#,
        "\n"
    );
    let ps_ndjson = concat!(
        r#"{"ID":"abc123def456","Names":"pg-dev","Image":"postgres:16","State":"running","Status":"Up 2 hours"}"#,
        "\n"
    );

    let wsl_bytes = wsl_utf16le_no_bom.clone();
    let runner = MockRawRunner::new(move |inv, env_remove| {
        if inv.program.eq_ignore_ascii_case("wsl.exe") {
            return Ok(RawProcessOutput {
                exit_code: 0,
                stdout: wsl_bytes.clone(),
                stderr: Vec::new(),
            });
        }
        assert!(
            env_remove.contains(&"DOCKER_HOST"),
            "every docker call must clear DOCKER_HOST"
        );
        if inv.args.iter().any(|a| a == "context") && inv.args.iter().any(|a| a == "inspect") {
            assert_eq!(inv.args[0], "--context");
            assert_eq!(inv.args[1], "desktop-linux");
            return ok_utf8("desktop-linux\tnpipe:////./pipe/dockerDesktopLinuxEngine\n");
        }
        if inv.args.iter().any(|a| a == "info") {
            assert_eq!(inv.args[0], "--context");
            assert_eq!(inv.args[1], "desktop-linux");
            return ok_utf8("ID-9999-LOCAL\tdocker-desktop\tDocker Desktop\n");
        }
        if inv.args.iter().any(|a| a == "df") {
            return ok_utf8(df_ndjson);
        }
        if inv.args.iter().any(|a| a == "ps") {
            return ok_utf8(ps_ndjson);
        }
        panic!("unexpected invocation: {:?}", inv.args);
    });

    let registry = MockRegistry(Ok(vec![
        LxssDistroRecord {
            guid: "{1111}".to_string(),
            distribution_name: "Ubuntu-22.04".to_string(),
            base_path: Some(r"\\?\C:\Users\Alice\AppData\Local\Ubuntu".to_string()),
            version: Some(2),
            vhd_file_name: None,
        },
        LxssDistroRecord {
            guid: "{2222}".to_string(),
            distribution_name: "docker-desktop-data".to_string(),
            base_path: Some(r"\\?\C:\Users\Alice\AppData\Local\Docker\wsl\data".to_string()),
            version: Some(2),
            vhd_file_name: Some("ext4.vhdx".to_string()),
        },
    ]));

    let mut stats = BTreeMap::new();
    stats.insert(
        r"c:\users\alice\appdata\local\ubuntu\ext4.vhdx".to_string(),
        VhdxFileStats {
            physical_bytes: 8_000_000_000,
            logical_bytes: 16_000_000_000,
        },
    );
    stats.insert(
        r"c:\users\alice\appdata\local\docker\wsl\data\ext4.vhdx".to_string(),
        VhdxFileStats {
            physical_bytes: 5_000_000_000,
            logical_bytes: 10_000_000_000,
        },
    );
    stats.insert(
        r"c:\users\alice\appdata\local\docker\wsl\disk\docker_data.vhdx".to_string(),
        VhdxFileStats {
            physical_bytes: 12_000_000_000,
            logical_bytes: 32_000_000_000,
        },
    );

    let env = DockerEnvSnapshot {
        docker_host: Some("npipe:////./pipe/dockerDesktopLinuxEngine".to_string()),
        docker_context: Some("desktop-linux".to_string()),
    };
    let report = probe_docker_wsl_with(
        &env,
        Some(Path::new(r"C:\Users\Alice\AppData\Local")),
        "wsl.exe",
        &runner,
        &registry,
        &MockVhdxStats(stats),
    );

    // Docker assertions
    assert_eq!(report.docker.status, DockerProbeStatus::Ready);
    assert!(report.docker.can_prune);
    assert_eq!(report.docker.context_name.as_deref(), Some("desktop-linux"));
    assert_eq!(report.docker.daemon_id.as_deref(), Some("ID-9999-LOCAL"));
    assert_eq!(report.docker.daemon_name.as_deref(), Some("docker-desktop"));
    assert_eq!(
        report.docker.operating_system.as_deref(),
        Some("Docker Desktop")
    );
    assert_eq!(report.docker.df_items.len(), 4);
    assert_eq!(report.docker.build_cache_size_bytes, Some(3_500_000_000));
    assert_eq!(
        report.docker.build_cache_reclaimable_bytes,
        Some(3_500_000_000)
    );
    assert_eq!(report.docker.images_size_bytes, Some(2_400_000_000));
    assert_eq!(report.docker.images_reclaimable_bytes, Some(1_200_000_000));
    assert_eq!(report.docker.local_volumes_size_bytes, Some(5_000_000_000));
    assert_eq!(
        report.docker.local_volumes_reclaimable_bytes,
        Some(2_500_000_000)
    );
    let vol_item = report
        .docker
        .df_items
        .iter()
        .find(|i| i.category == DockerDfCategory::LocalVolumes)
        .unwrap();
    assert!(vol_item.read_only);
    assert!(report.docker.running_containers_verified);
    assert_eq!(report.docker.running_containers.len(), 1);
    assert_eq!(report.docker.running_containers[0].name, "pg-dev");
    assert!(report
        .docker
        .warnings
        .iter()
        .any(|w| w.contains("DOCKER_HOST")));

    // WSL assertions
    assert_eq!(report.wsl.status, WslProbeStatus::Ready);
    assert_eq!(report.wsl.distros.len(), 3);
    assert_eq!(
        report.wsl.running_distros,
        vec!["Ubuntu-22.04", "docker-desktop-data"]
    );
    let ubuntu = &report.wsl.distros[0];
    assert!(ubuntu.is_default);
    assert_eq!(ubuntu.state, WslDistroState::Running);
    assert_eq!(ubuntu.version, 2);
    assert_eq!(
        ubuntu.base_path.as_deref(),
        Some(r"C:\Users\Alice\AppData\Local\Ubuntu")
    );
    assert_eq!(ubuntu.vhdx_physical_bytes, Some(8_000_000_000));
    assert_eq!(ubuntu.vhdx_logical_bytes, Some(16_000_000_000));

    // VHDX deduplication: `docker\wsl\data\ext4.vhdx` is only listed ONCE (from Lxss),
    // while `docker\wsl\disk\docker_data.vhdx` is added once as standalone `docker_desktop`.
    assert_eq!(report.vhdx_disks.len(), 3);
    assert_eq!(report.vhdx_disks[0].owner_kind, "wsl_distro");
    assert_eq!(report.vhdx_disks[1].owner_kind, "wsl_distro");
    assert!(report.vhdx_disks[1].is_docker_desktop);
    assert_eq!(report.vhdx_disks[2].owner_kind, "docker_desktop");
    assert_eq!(report.vhdx_disks[2].volume.as_deref(), Some("C:"));
}

#[test]
fn verify_docker_daemon_identity_checks_context_endpoint_and_id() {
    let ok_runner = MockRawRunner::new(|inv, env_remove| {
        assert!(env_remove.contains(&"DOCKER_HOST"));
        if inv.args.iter().any(|a| a == "context") {
            return ok_utf8("default\t\n");
        }
        ok_utf8("FROZEN-ID\thost\tDocker Desktop\n")
    });
    assert!(verify_docker_daemon_identity_with("default", "FROZEN-ID", &ok_runner).is_ok());

    let mismatch_err =
        verify_docker_daemon_identity_with("default", "OTHER-ID", &ok_runner).unwrap_err();
    assert_eq!(mismatch_err.code(), "command_execution_failed");

    let drifted_remote_runner = MockRawRunner::new(|inv, _| {
        if inv.args.iter().any(|a| a == "context") {
            return ok_utf8("default\ttcp://evil:2375\n");
        }
        panic!("info must not run when context drifted to remote");
    });
    assert!(
        verify_docker_daemon_identity_with("default", "FROZEN-ID", &drifted_remote_runner).is_err()
    );
}

#[test]
fn probe_handles_missing_daemon_id_and_utf16le_bom_chinese_wsl_and_parsers() {
    // Missing daemon_id fails closed (`can_prune == false`).
    let runner = MockRawRunner::new(|inv, _| {
        if inv.program.eq_ignore_ascii_case("wsl.exe") {
            let msg = encode_utf16le("适用于 Linux 的 Windows 子系统没有已安装的分发。\r\n", true);
            return Ok(RawProcessOutput {
                exit_code: -1,
                stdout: msg,
                stderr: Vec::new(),
            });
        }
        if inv.args.iter().any(|a| a == "context") {
            return ok_utf8("default\tnpipe:////./pipe/docker_engine\n");
        }
        ok_utf8("\thost\tLinux\n")
    });
    let report = probe_docker_wsl_with(
        &DockerEnvSnapshot::default(),
        None,
        "wsl.exe",
        &runner,
        &MockRegistry(Ok(Vec::new())),
        &MockVhdxStats(BTreeMap::new()),
    );
    assert_eq!(report.docker.status, DockerProbeStatus::Error);
    assert!(!report.docker.can_prune);
    assert_eq!(
        report.docker.block_reason_code.as_deref(),
        Some("docker_daemon_id_missing")
    );
    assert_eq!(report.wsl.status, WslProbeStatus::NoDistributions);
    assert!(report.wsl.distros.is_empty());

    // UTF-16LE with BOM, stray NULs, and Chinese state.
    let mut raw = encode_utf16le("  名称\t状态\t版本\r\n* My Distro  正在运行  2\r\n", true);
    raw.extend_from_slice(&[0x00, 0x00]);
    let decoded = decode_wsl_output(&raw);
    assert!(!decoded.contains('\0'));
    let parsed = parse_wsl_list_verbose(&decoded);
    assert_eq!(parsed.len(), 1);
    assert_eq!(parsed[0].name, "My Distro");
    assert_eq!(parsed[0].state, WslDistroState::Running);
    assert!(parsed[0].is_default);
    assert_eq!(parsed[0].version, 2);

    // JSON array support + human size units.
    let df_arr = r#"[{"Type":"Build Cache","TotalCount":1,"Active":0,"Size":"512MiB","Reclaimable":"256MiB (50%)"}]"#;
    let items = parse_docker_system_df_json(df_arr).unwrap();
    assert_eq!(items.len(), 1);
    assert_eq!(items[0].size_bytes, Some(512 * 1024 * 1024));
    assert_eq!(items[0].reclaimable_bytes, Some(256 * 1024 * 1024));
    assert_eq!(items[0].reclaimable_percent, Some(50));

    let ps_arr = r#"[{"ID":"1","Names":"web","Image":"nginx","State":"running","Status":"Up 1m"}]"#;
    assert_eq!(parse_docker_ps_json(ps_arr).unwrap().len(), 1);
    assert_eq!(parse_docker_human_size("0B"), Some(0));
    assert_eq!(parse_docker_human_size("12.5kB"), Some(12_500));
    assert_eq!(parse_docker_human_size("N/A"), None);
    assert_eq!(parse_docker_human_size("-5GB"), None);
}

#[test]
fn probe_handles_docker_not_installed_and_wsl_unavailable_fallback_to_lxss() {
    let runner = MockRawRunner::new(|inv, _| {
        if inv.program.eq_ignore_ascii_case("docker") {
            return Err(ActionError::CommandExecutionFailed {
                template_id: "probe_docker_wsl",
                program: "docker".to_string(),
                exit_code: None,
                stderr: String::new(),
                message: "executable 'docker' was not found in absolute PATH directories"
                    .to_string(),
            });
        }
        Err(ActionError::CommandExecutionFailed {
            template_id: "probe_docker_wsl",
            program: "wsl.exe".to_string(),
            exit_code: None,
            stderr: String::new(),
            message: "step 'List WSL distributions' timed out after 15s and was terminated"
                .to_string(),
        })
    });
    let registry = MockRegistry(Ok(vec![LxssDistroRecord {
        guid: "{aaaa}".to_string(),
        distribution_name: "Debian".to_string(),
        base_path: Some(r"D:\WSL\Debian".to_string()),
        version: Some(2),
        vhd_file_name: Some("custom.vhdx".to_string()),
    }]));
    let mut stats = BTreeMap::new();
    stats.insert(
        r"d:\wsl\debian\custom.vhdx".to_string(),
        VhdxFileStats {
            physical_bytes: 1_000,
            logical_bytes: 2_000,
        },
    );
    let report = probe_docker_wsl_with(
        &DockerEnvSnapshot::default(),
        None,
        "wsl.exe",
        &runner,
        &registry,
        &MockVhdxStats(stats),
    );
    assert_eq!(report.docker.status, DockerProbeStatus::NotInstalled);
    assert_eq!(report.wsl.status, WslProbeStatus::Unavailable);
    assert_eq!(report.wsl.distros.len(), 1);
    assert_eq!(report.wsl.distros[0].name, "Debian");
    assert_eq!(report.wsl.distros[0].state, WslDistroState::Other);
    assert_eq!(report.vhdx_disks.len(), 1);
    assert_eq!(report.vhdx_disks[0].volume.as_deref(), Some("D:"));
}

#[test]
fn verified_local_docker_prune_blocks_remote_host_context_and_daemon_drift() {
    let builder_tpl = CommandTemplate::DockerBuilderPrune {
        until_hours: Some(24),
        keep_storage_mb: Some(1024),
        all: true,
    };

    // 1. Remote DOCKER_HOST MUST fail closed with ZERO docker CLI invocations.
    for bad_host in [
        "ssh://ops@prod-docker",
        "tcp://10.0.0.5:2375",
        "npipe:////remote-host/pipe/docker_engine",
    ] {
        let probe_runner = MockRawRunner::new(|_, _| {
            panic!("docker CLI must NOT be called when DOCKER_HOST is remote");
        });
        let prune_runner = MockRawRunner::new(|_, _| {
            panic!("docker prune must NOT be called when DOCKER_HOST is remote");
        });
        let env = DockerEnvSnapshot {
            docker_host: Some(bad_host.to_string()),
            docker_context: None,
        };
        let err = execute_verified_local_docker_prune_with(
            &builder_tpl,
            &env,
            &probe_runner,
            &prune_runner,
            None,
            None,
            &mut |_| {},
        )
        .unwrap_err();
        assert!(
            err.to_string().contains("docker_host_not_local_whitelist"),
            "unexpected error for DOCKER_HOST={bad_host}: {err}"
        );
        assert!(probe_runner.calls().is_empty());
        assert!(prune_runner.calls().is_empty());
    }

    // 2. Context pointing to remote endpoint MUST block prune.
    let remote_ctx_probe = MockRawRunner::new(|inv, _| {
        if inv.args.iter().any(|a| a == "context") {
            return ok_utf8("prod-ctx\tssh://ops@prod-host\n");
        }
        panic!("must not call docker info or prune on remote context");
    });
    let prune_runner = MockRawRunner::new(|_, _| {
        panic!("prune must never run when context is remote");
    });
    let err = execute_verified_local_docker_prune_with(
        &CommandTemplate::DockerImagePruneDangling,
        &DockerEnvSnapshot::default(),
        &remote_ctx_probe,
        &prune_runner,
        None,
        None,
        &mut |_| {},
    )
    .unwrap_err();
    assert!(err
        .to_string()
        .contains("docker_context_endpoint_not_local"));
    assert!(prune_runner.calls().is_empty());

    // 3. Missing daemon_id MUST block prune.
    let missing_id_probe = MockRawRunner::new(|inv, _| {
        if inv.args.iter().any(|a| a == "context") {
            ok_utf8("desktop-linux\tnpipe:////./pipe/dockerDesktopLinuxEngine\n")
        } else {
            ok_utf8("\tdocker-desktop\tDocker Desktop\n")
        }
    });
    let err = execute_verified_local_docker_prune_with(
        &builder_tpl,
        &DockerEnvSnapshot::default(),
        &missing_id_probe,
        &prune_runner,
        None,
        None,
        &mut |_| {},
    )
    .unwrap_err();
    assert!(err.to_string().contains("docker_daemon_id_missing"));
    assert!(prune_runner.calls().is_empty());

    // 4. Daemon ID drift between resolve and re-verify MUST block prune.
    let info_call_idx = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let drift_idx = info_call_idx.clone();
    let drift_probe = MockRawRunner::new(move |inv, _| {
        if inv.args.iter().any(|a| a == "context") {
            ok_utf8("desktop-linux\tnpipe:////./pipe/dockerDesktopLinuxEngine\n")
        } else {
            let n = drift_idx.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            if n == 0 {
                ok_utf8("LOCAL-ID-1\tdocker-desktop\tDocker Desktop\n")
            } else {
                ok_utf8("REMOTE-ID-2\tdocker-desktop\tDocker Desktop\n")
            }
        }
    });
    let err = execute_verified_local_docker_prune_with(
        &builder_tpl,
        &DockerEnvSnapshot::default(),
        &drift_probe,
        &prune_runner,
        None,
        None,
        &mut |_| {},
    )
    .unwrap_err();
    assert!(err.to_string().contains("identity mismatch"));
    assert!(prune_runner.calls().is_empty());

    // 5. Valid local whitelisted context executes pinned `--context desktop-linux` and strips
    //    both `DOCKER_HOST` and `DOCKER_CONTEXT` from child env.
    let ok_probe = MockRawRunner::new(|inv, env_remove| {
        assert!(env_remove.contains(&"DOCKER_HOST"));
        if inv.args.iter().any(|a| a == "context") {
            ok_utf8("desktop-linux\tnpipe:////./pipe/dockerDesktopLinuxEngine\n")
        } else {
            assert!(env_remove.contains(&"DOCKER_CONTEXT"));
            ok_utf8("LOCAL-ID-OK\tdocker-desktop\tDocker Desktop\n")
        }
    });
    let ok_prune = MockRawRunner::new(|_inv, env_remove| {
        assert!(env_remove.contains(&"DOCKER_HOST"));
        assert!(env_remove.contains(&"DOCKER_CONTEXT"));
        ok_utf8("Total: 256MB\n")
    });
    let report = execute_verified_local_docker_prune_with(
        &builder_tpl,
        &DockerEnvSnapshot {
            docker_host: Some("npipe:////./pipe/dockerDesktopLinuxEngine".to_string()),
            docker_context: None,
        },
        &ok_probe,
        &ok_prune,
        None,
        None,
        &mut |_| {},
    )
    .unwrap();
    assert_eq!(report.template_id, "docker_builder_prune");
    assert_eq!(report.reclaimed_bytes, 0);
    let prune_calls = ok_prune.calls();
    assert_eq!(prune_calls.len(), 1);
    assert_eq!(
        prune_calls[0].1,
        vec![
            "--context",
            "desktop-linux",
            "builder",
            "prune",
            "--force",
            "--all",
            "--filter",
            "until=24h",
            "--keep-storage",
            "1024MB",
        ]
    );
    assert!(prune_calls[0].2.contains(&"DOCKER_HOST".to_string()));
    assert!(prune_calls[0].2.contains(&"DOCKER_CONTEXT".to_string()));
}
