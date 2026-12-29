#![cfg(windows)]

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::time::Duration;

use core_mft::{
    build_tree_from_mft, decode_tree_binary, DataStream, FileNameAttr, FileNameNamespace,
    FileReference, MftRecord, FILE_ATTR_DIRECTORY, FRN_ROOT_DIR,
};
use core_protocol::{
    normalize_volume, BackendKind, ConfigureServiceWatchRequest, HelperConnectionState, IpcCommand,
    IpcErrorCode, PrivilegedBackend, ScanMode, ScanVolumeIpcRequest, SurgeDetectionConfig,
    UsnJournalState, DEFAULT_SERVICE_MEMORY_LIMIT_MB,
};
use core_rules::InstalledSoftwareInventory;
use diskpulse_service::pipe::ServicePipeInstance;
use diskpulse_service::{
    build_compact_topology_and_cold_index, build_service_pipe_sddl, collect_current_user_context,
    query_current_process_creation_time, query_current_process_working_set_bytes,
    read_cold_frn_entry, run_pipe_server_with_handle, trim_current_process_working_set,
    ClientImagePolicy, DirectProcessServiceVerifier, ServiceDataPaths, ServiceServerConfig,
    VolumeColdCachePaths, WindowsServiceBackend, WindowsServiceClientConfig,
};
use windows::Win32::Foundation::HANDLE;
use windows::Win32::System::ProcessStatus::{GetProcessMemoryInfo, PROCESS_MEMORY_COUNTERS};

fn service_exe_path() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_DiskPulseSvc"))
}

struct TempTestDir(PathBuf);

impl TempTestDir {
    fn new(prefix: &str) -> Self {
        let unique = format!(
            "{prefix}_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        );
        let dir = std::env::temp_dir().join(unique);
        fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempTestDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

struct ChildGuard(Child);

impl Drop for ChildGuard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn unique_pipe_name(tag: &str) -> String {
    format!(
        r"\\.\pipe\DiskPulse.SvcTest.{tag}.{}.{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    )
}

fn query_child_working_set_bytes(child: &Child) -> u64 {
    use std::os::windows::io::AsRawHandle;
    let raw = HANDLE(child.as_raw_handle());
    let mut pmc = PROCESS_MEMORY_COUNTERS {
        cb: std::mem::size_of::<PROCESS_MEMORY_COUNTERS>() as u32,
        ..Default::default()
    };
    unsafe {
        GetProcessMemoryInfo(
            raw,
            &mut pmc,
            std::mem::size_of::<PROCESS_MEMORY_COUNTERS>() as u32,
        )
    }
    .expect("GetProcessMemoryInfo on child DiskPulseSvc.exe");
    pmc.WorkingSetSize as u64
}

#[test]
fn end_to_end_real_service_process_ipc_memory_baseline_and_shutdown_semantics() {
    let user_ctx = collect_current_user_context().unwrap();
    let my_pid = std::process::id();
    let my_ft = query_current_process_creation_time().unwrap();
    let current_exe = std::env::current_exe().unwrap();
    let pipe_name = unique_pipe_name("e2e");
    let data_dir = TempTestDir::new("diskpulse_svc_e2e_data");

    let child = Command::new(service_exe_path())
        .args([
            "--test-pipe",
            &pipe_name,
            "--client-pid",
            &my_pid.to_string(),
            "--client-creation-ft",
            &my_ft.to_string(),
            "--client-sid",
            &user_ctx.user_sid,
            "--ui-exe",
            &current_exe.to_string_lossy(),
            "--data-dir",
            &data_dir.path().to_string_lossy(),
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::inherit())
        .spawn()
        .expect("spawn DiskPulseSvc.exe --test-pipe");
    let child_guard = ChildGuard(child);
    let svc_pid = child_guard.0.id();

    let verifier = Arc::new(DirectProcessServiceVerifier::new(
        pipe_name.clone(),
        svc_pid,
        service_exe_path(),
    ));
    let backend = WindowsServiceBackend::with_verifier(
        WindowsServiceClientConfig {
            connect_timeout: Duration::from_secs(5),
            io_timeout: Duration::from_secs(30),
        },
        verifier,
    );

    assert_eq!(backend.backend_kind(), BackendKind::WindowsService);
    assert!(backend.is_ready());

    // 1. Ping verifies kernel GetNamedPipeServerProcessId == svc_pid == PongInfo.helper_pid.
    let pong = backend.ping(&user_ctx).unwrap();
    assert_eq!(pong.helper_pid, svc_pid);
    assert_eq!(pong.helper_version, env!("CARGO_PKG_VERSION"));

    let status = backend.status();
    assert_eq!(status.backend_kind, BackendKind::WindowsService);
    assert_eq!(status.state, HelperConnectionState::Connected);
    assert_eq!(status.helper_pid, Some(svc_pid));

    // 2. Remote GetStatus & ListVolumes
    let remote_status = backend.get_remote_status(&user_ctx).unwrap();
    assert_eq!(remote_status.backend_kind, BackendKind::WindowsService);
    assert_eq!(remote_status.helper_pid, Some(svc_pid));

    let volumes = backend.list_volumes(&user_ctx).unwrap();
    assert!(!volumes.is_empty());
    assert!(volumes.iter().any(|v| v.is_system_drive));

    // 3. ScanVolume (bounded sandbox fallback) + BinaryTreeV1 decode
    let sandbox = TempTestDir::new("diskpulse_svc_scan");
    let nested = sandbox.path().join("sub");
    fs::create_dir_all(&nested).unwrap();
    fs::write(sandbox.path().join("a.bin"), vec![0x11u8; 4096]).unwrap();
    fs::write(nested.join("b.log"), vec![0x22u8; 8192]).unwrap();

    let sandbox_str = sandbox.path().to_string_lossy().into_owned();
    let canonical_vol = normalize_volume(&sandbox_str[..2]).unwrap();
    let mut scan_req = ScanVolumeIpcRequest::new(&canonical_vol);
    scan_req.force_fallback = true;
    scan_req.query_vss = false;
    scan_req.fallback_root_override = Some(sandbox_str);

    let scan_out = backend.scan_volume(&user_ctx, &scan_req).unwrap();
    assert_eq!(scan_out.meta.summary.scan_mode, ScanMode::WalkFallback);
    let tree = decode_tree_binary(&scan_out.binary_tree_payload).unwrap();
    assert_eq!(tree.stats().total_files, 2);

    // 4. CollectSoftwareInventory
    let inv_payload = backend.collect_software_inventory(&user_ctx).unwrap();
    let inv: InstalledSoftwareInventory = serde_json::from_str(&inv_payload.json).unwrap();
    assert!(!inv.uninstall_entries.is_empty() || !inv.appx_packages.is_empty());

    // 5. V1.5 USN Telemetry, ConfigureServiceWatch, AcknowledgeUsnAlerts
    backend
        .configure_service_watch(
            &user_ctx,
            &ConfigureServiceWatchRequest {
                watched_volumes: vec!["C:".to_string()],
                surge_rules: SurgeDetectionConfig::default(),
                enable_usn_journal_if_inactive: false,
            },
        )
        .unwrap();
    let telemetry = backend.query_usn_telemetry(&user_ctx, Some("C:")).unwrap();
    assert_eq!(telemetry.volumes.len(), 1);
    assert_eq!(telemetry.volumes[0].volume, "C:");
    assert_eq!(
        telemetry.volumes[0].journal_status,
        UsnJournalState::JournalInactive
    );
    backend
        .acknowledge_usn_alerts(&user_ctx, &["nonexistent-id".to_string()])
        .unwrap();

    // 6. IPC Shutdown must be rejected by the service (SCM owns service lifecycle)
    let shutdown_cmd_err = backend
        .send_command(
            &user_ctx,
            IpcCommand::Shutdown {
                reason: "test".to_string(),
            },
        )
        .unwrap_err();
    assert_eq!(shutdown_cmd_err.code, IpcErrorCode::UnsupportedCommand);

    // 7. WindowsServiceBackend::shutdown() closes client pipe ONLY and does NOT kill DiskPulseSvc.exe!
    backend.shutdown().unwrap();
    std::thread::sleep(Duration::from_millis(50));
    let pong_again = backend.ping(&user_ctx).unwrap();
    assert_eq!(pong_again.helper_pid, svc_pid);

    // 8. Resident Working Set baseline check (< 30 MiB) on the real DiskPulseSvc.exe process!
    let limit_bytes = DEFAULT_SERVICE_MEMORY_LIMIT_MB * 1024 * 1024;
    let ws_from_telemetry = telemetry.service_memory_working_set_bytes;
    let ws_from_handle = query_child_working_set_bytes(&child_guard.0);
    assert!(ws_from_telemetry > 0 && ws_from_handle > 0);
    assert!(
        ws_from_telemetry < limit_bytes,
        "DiskPulseSvc.exe telemetry working set {ws_from_telemetry} bytes exceeded 30 MiB ({limit_bytes})"
    );
    assert!(
        ws_from_handle < limit_bytes,
        "DiskPulseSvc.exe OS working set {ws_from_handle} bytes exceeded 30 MiB ({limit_bytes})"
    );
}

#[test]
fn rejects_pipe_squatting_with_first_pipe_instance_guard() {
    let user_ctx = collect_current_user_context().unwrap();
    let pipe_name = unique_pipe_name("squat");
    let sddl = build_service_pipe_sddl(std::slice::from_ref(&user_ctx.user_sid)).unwrap();

    // Rogue squatter claims instance #0 first.
    let _squatter = ServicePipeInstance::create(&pipe_name, &sddl, 4, true).unwrap();

    // Service startup MUST abort immediately with AuthRejected instead of attaching!
    let data_dir = TempTestDir::new("diskpulse_svc_squat");
    let cfg = ServiceServerConfig {
        pipe_name,
        allowed_sids: vec![user_ctx.user_sid],
        image_policy: ClientImagePolicy::AllowCurrentProcessForTest,
        data_paths: ServiceDataPaths::from_root(data_dir.path().to_path_buf()),
        enforce_data_acl: false,
        max_instances: 4,
        watched_volumes: vec!["C:".to_string()],
        surge_rules: SurgeDetectionConfig::default(),
        enable_usn_journal_if_inactive: false,
        persist_config_updates: false,
        start_usn_monitor: false,
        pinned_client_pid: None,
    };

    let err = match run_pipe_server_with_handle(cfg) {
        Ok(_) => panic!("service server must fail immediately when pipe is already squatted"),
        Err(err) => err,
    };
    assert_eq!(err.code, IpcErrorCode::AuthRejected);
}

#[test]
fn pre_io_image_pinning_and_layer5_user_sid_spoofing_are_rejected() {
    let user_ctx = collect_current_user_context().unwrap();
    let data_dir = TempTestDir::new("diskpulse_svc_auth");

    // 1. PinnedUiExe mismatch: client is test runner exe, server expects notepad.exe -> Pre-I/O
    //    Layer 4 drops client with 0 bytes read/written.
    let pipe_mismatch = unique_pipe_name("img_mismatch");
    let cfg_mismatch = ServiceServerConfig {
        pipe_name: pipe_mismatch.clone(),
        allowed_sids: vec![user_ctx.user_sid.clone()],
        image_policy: ClientImagePolicy::pinned_ui_only(PathBuf::from(
            r"C:\Windows\System32\notepad.exe",
        )),
        data_paths: ServiceDataPaths::from_root(data_dir.path().join("a")),
        enforce_data_acl: false,
        max_instances: 2,
        watched_volumes: vec!["C:".to_string()],
        surge_rules: SurgeDetectionConfig::default(),
        enable_usn_journal_if_inactive: false,
        persist_config_updates: false,
        start_usn_monitor: false,
        pinned_client_pid: None,
    };
    let srv_mismatch = run_pipe_server_with_handle(cfg_mismatch).unwrap();
    let verifier_mismatch = Arc::new(DirectProcessServiceVerifier::new(
        pipe_mismatch,
        std::process::id(),
        std::env::current_exe().unwrap(),
    ));
    let backend_mismatch = WindowsServiceBackend::with_verifier(
        WindowsServiceClientConfig::default(),
        verifier_mismatch,
    );
    let err = backend_mismatch.ping(&user_ctx).unwrap_err();
    assert_eq!(err.code, IpcErrorCode::PipeBroken);
    srv_mismatch.stop().unwrap();

    // 2. Layer 5 UserContext SID spoofing: client passes Pre-I/O 1..4, then sends a request
    //    forged with a different user_sid -> rejected with AuthRejected.
    let pipe_spoof = unique_pipe_name("sid_spoof");
    let cfg_spoof = ServiceServerConfig {
        pipe_name: pipe_spoof.clone(),
        allowed_sids: vec![user_ctx.user_sid.clone()],
        image_policy: ClientImagePolicy::AllowCurrentProcessForTest,
        data_paths: ServiceDataPaths::from_root(data_dir.path().join("b")),
        enforce_data_acl: false,
        max_instances: 2,
        watched_volumes: vec!["C:".to_string()],
        surge_rules: SurgeDetectionConfig::default(),
        enable_usn_journal_if_inactive: false,
        persist_config_updates: false,
        start_usn_monitor: false,
        pinned_client_pid: None,
    };
    let srv_spoof = run_pipe_server_with_handle(cfg_spoof).unwrap();
    let verifier_spoof = Arc::new(DirectProcessServiceVerifier::new(
        pipe_spoof,
        std::process::id(),
        std::env::current_exe().unwrap(),
    ));
    let backend_spoof =
        WindowsServiceBackend::with_verifier(WindowsServiceClientConfig::default(), verifier_spoof);

    let mut forged_ctx = user_ctx.clone();
    forged_ctx.user_sid = "S-1-5-21-1111111111-2222222222-3333333333-1099".to_string();
    let spoof_err = backend_spoof.ping(&forged_ctx).unwrap_err();
    assert_eq!(spoof_err.code, IpcErrorCode::AuthRejected);

    srv_spoof.stop().unwrap();
}

#[test]
fn multi_instance_concurrent_clients_do_not_block_each_other() {
    let user_ctx = collect_current_user_context().unwrap();
    let pipe_name = unique_pipe_name("multi");
    let data_dir = TempTestDir::new("diskpulse_svc_multi");

    let cfg = ServiceServerConfig {
        pipe_name: pipe_name.clone(),
        allowed_sids: vec![user_ctx.user_sid.clone()],
        image_policy: ClientImagePolicy::AllowCurrentProcessForTest,
        data_paths: ServiceDataPaths::from_root(data_dir.path().to_path_buf()),
        enforce_data_acl: false,
        max_instances: 4,
        watched_volumes: vec!["C:".to_string()],
        surge_rules: SurgeDetectionConfig::default(),
        enable_usn_journal_if_inactive: false,
        persist_config_updates: false,
        start_usn_monitor: false,
        pinned_client_pid: None,
    };
    let srv = run_pipe_server_with_handle(cfg).unwrap();

    let make_backend = || {
        let verifier = Arc::new(DirectProcessServiceVerifier::new(
            pipe_name.clone(),
            std::process::id(),
            std::env::current_exe().unwrap(),
        ));
        WindowsServiceBackend::with_verifier(WindowsServiceClientConfig::default(), verifier)
    };

    let b1 = make_backend();
    let b2 = make_backend();
    // Hold b1 connected while b2 concurrently connects and queries telemetry!
    let p1 = b1.ping(&user_ctx).unwrap();
    let t2 = b2.query_usn_telemetry(&user_ctx, None).unwrap();
    assert_eq!(p1.helper_pid, std::process::id());
    assert_eq!(t2.volumes.len(), 1);

    b1.shutdown().unwrap();
    b2.shutdown().unwrap();
    srv.stop().unwrap();
}

#[test]
fn compact_topology_100k_plus_nodes_converges_below_30mb_working_set() {
    // Construct a 110,001-node DirectoryTree (10,000 dirs * 10 files + root) to validate Spec 07 §3.3
    // memory convergence after dropping the full DirectoryTree and trimming the working set.
    let num_dirs = 10_000usize;
    let files_per_dir = 10usize;
    let mut records = Vec::with_capacity(1 + num_dirs * (1 + files_per_dir));

    records.push(MftRecord {
        frn: FRN_ROOT_DIR,
        sequence_number: 1,
        is_directory: true,
        is_meta: false,
        file_attributes: FILE_ATTR_DIRECTORY,
        created_time: 0,
        modified_time: 0,
        hard_link_count: 1,
        reparse_tag: None,
        names: vec![FileNameAttr {
            parent_ref: FileReference::from_parts(FRN_ROOT_DIR, 1),
            created_time: 0,
            modified_time: 0,
            mft_modified_time: 0,
            accessed_time: 0,
            allocated_size: 0,
            real_size: 0,
            flags: FILE_ATTR_DIRECTORY,
            reparse_value: 0,
            namespace: FileNameNamespace::Win32,
            name: ".".to_string(),
        }],
        streams: Vec::new(),
        allocated_size: 0,
        logical_size: 0,
        is_compressed_or_sparse: false,
        merged_extension_count: 0,
    });

    let mut next_frn = 100u64;
    for d in 0..num_dirs {
        let dir_frn = next_frn;
        next_frn += 1;
        records.push(MftRecord {
            frn: dir_frn,
            sequence_number: 1,
            is_directory: true,
            is_meta: false,
            file_attributes: FILE_ATTR_DIRECTORY,
            created_time: 0,
            modified_time: 0,
            hard_link_count: 1,
            reparse_tag: None,
            names: vec![FileNameAttr {
                parent_ref: FileReference::from_parts(FRN_ROOT_DIR, 1),
                created_time: 0,
                modified_time: 0,
                mft_modified_time: 0,
                accessed_time: 0,
                allocated_size: 0,
                real_size: 0,
                flags: FILE_ATTR_DIRECTORY,
                reparse_value: 0,
                namespace: FileNameNamespace::Win32,
                name: format!("d{d:05}"),
            }],
            streams: Vec::new(),
            allocated_size: 0,
            logical_size: 0,
            is_compressed_or_sparse: false,
            merged_extension_count: 0,
        });

        for f in 0..files_per_dir {
            let file_frn = next_frn;
            next_frn += 1;
            records.push(MftRecord {
                frn: file_frn,
                sequence_number: 1,
                is_directory: false,
                is_meta: false,
                file_attributes: 0x20,
                created_time: 0,
                modified_time: 0,
                hard_link_count: 1,
                reparse_tag: None,
                names: vec![FileNameAttr {
                    parent_ref: FileReference::from_parts(dir_frn, 1),
                    created_time: 0,
                    modified_time: 0,
                    mft_modified_time: 0,
                    accessed_time: 0,
                    allocated_size: 4096,
                    real_size: 4096,
                    flags: 0x20,
                    reparse_value: 0,
                    namespace: FileNameNamespace::Win32,
                    name: format!("f{f}.bin"),
                }],
                streams: vec![DataStream {
                    name: String::new(),
                    is_resident: false,
                    is_compressed: false,
                    is_sparse: false,
                    compression_unit: 0,
                    allocated_size: 4096,
                    logical_size: 4096,
                }],
                allocated_size: 4096,
                logical_size: 4096,
                is_compressed_or_sparse: false,
                merged_extension_count: 0,
            });
        }
    }

    let tmp_dir = TempTestDir::new("diskpulse_mem_100k");
    let cold_paths = VolumeColdCachePaths::for_volume(tmp_dir.path(), "C:").unwrap();

    let (topo, large_files) = {
        let tree = build_tree_from_mft("C:", &records).unwrap();
        assert_eq!(tree.len(), 1 + num_dirs * (1 + files_per_dir));
        drop(records);
        build_compact_topology_and_cold_index(&tree, Some(&cold_paths)).unwrap()
    };

    let _ = trim_current_process_working_set();

    assert_eq!(topo.dir_count(), num_dirs + 1);
    assert!(large_files.is_empty());
    // 10,001 dirs * (48 B + 16 B) ≈ 640 KB, strictly < 2 MiB
    assert!(
        topo.estimated_heap_bytes() < 2 * 1024 * 1024,
        "CompactDirTopology heap {} exceeded 2 MiB",
        topo.estimated_heap_bytes()
    );

    // Cold FRN lookup via File::seek matches exact 28 B/file index.
    assert_eq!(
        fs::metadata(&cold_paths.frn_idx).unwrap().len(),
        (num_dirs * files_per_dir * diskpulse_service::FRN_COLD_ENTRY_BYTES) as u64
    );
    let cold_hit = read_cold_frn_entry(&cold_paths.frn_idx, 105)
        .unwrap()
        .expect("cold FRN lookup must succeed");
    assert_eq!(cold_hit.allocated_bytes, 4096);

    let ws_after_trim = query_current_process_working_set_bytes().unwrap();
    let limit = DEFAULT_SERVICE_MEMORY_LIMIT_MB * 1024 * 1024;
    assert!(
        ws_after_trim < limit,
        "working set after 110k-node convergence + trim ({ws_after_trim} B) exceeded 30 MiB ({limit} B)"
    );
}

#[test]
fn runtime_state_usn_monitor_updates_telemetry_and_acknowledges_alerts() {
    use core_mft::{
        reconcile_scan_result_with_space, ReconcileOptions, VolumeScanResult, VolumeSpaceInfo,
    };
    use diskpulse_service::{
        ParsedUsnRecord, ServiceRuntimeState, UsnFilePhysicalInfo, UsnJournalMeta, UsnQueryError,
        UsnReadBatch, UsnVolumeDriver, VolumeDriveSupport,
    };
    use std::collections::{BTreeMap, VecDeque};
    use std::sync::Mutex;

    struct IntegrationMockDriver {
        batches: Mutex<VecDeque<UsnReadBatch>>,
        files: Mutex<BTreeMap<u64, (UsnFilePhysicalInfo, String)>>,
    }

    impl UsnVolumeDriver for IntegrationMockDriver {
        fn probe_volume_support(&self, _volume: &str) -> Result<VolumeDriveSupport, UsnQueryError> {
            Ok(VolumeDriveSupport {
                is_fixed_ntfs: true,
                reason: None,
                space: Some(VolumeSpaceInfo {
                    total_capacity: 100 * 1024 * 1024 * 1024,
                    free_bytes: 50 * 1024 * 1024 * 1024,
                    available_to_caller: 50 * 1024 * 1024 * 1024,
                }),
            })
        }

        fn query_journal(&self, _volume: &str) -> Result<UsnJournalMeta, UsnQueryError> {
            Ok(UsnJournalMeta {
                journal_id: 4242,
                first_usn: 0,
                next_usn: 100,
                lowest_valid_usn: 0,
            })
        }

        fn create_journal(&self, _: &str, _: u64, _: u64) -> Result<(), UsnQueryError> {
            Ok(())
        }

        fn read_journal_batch(
            &self,
            _: &str,
            _: u64,
            _: i64,
            _: u32,
        ) -> Result<UsnReadBatch, UsnQueryError> {
            Ok(self
                .batches
                .lock()
                .unwrap()
                .pop_front()
                .unwrap_or(UsnReadBatch {
                    next_usn: 200,
                    records: Vec::new(),
                }))
        }

        fn query_file_by_id(
            &self,
            _: &str,
            _: u64,
            frn48: u64,
            resolve_path: bool,
        ) -> Result<Option<UsnFilePhysicalInfo>, UsnQueryError> {
            Ok(self.files.lock().unwrap().get(&frn48).map(|(info, path)| {
                let mut cloned = info.clone();
                if resolve_path {
                    cloned.normalized_path = Some(path.clone());
                }
                cloned
            }))
        }

        fn resolve_path_by_id(&self, _: &str, _: u64, frn48: u64) -> Option<String> {
            self.files
                .lock()
                .unwrap()
                .get(&frn48)
                .map(|(_, path)| path.clone())
        }

        fn scan_baseline_mft(
            &self,
            volume: &str,
        ) -> Result<core_mft::ReconciledVolumeScan, core_protocol::IpcError> {
            let tree = build_tree_from_mft(
                volume,
                &[MftRecord {
                    frn: FRN_ROOT_DIR,
                    sequence_number: 1,
                    is_directory: true,
                    is_meta: false,
                    file_attributes: FILE_ATTR_DIRECTORY,
                    created_time: 0,
                    modified_time: 0,
                    hard_link_count: 1,
                    reparse_tag: None,
                    names: vec![FileNameAttr {
                        parent_ref: FileReference::from_parts(FRN_ROOT_DIR, 1),
                        created_time: 0,
                        modified_time: 0,
                        mft_modified_time: 0,
                        accessed_time: 0,
                        allocated_size: 0,
                        real_size: 0,
                        flags: FILE_ATTR_DIRECTORY,
                        reparse_value: 0,
                        namespace: FileNameNamespace::Win32,
                        name: ".".to_string(),
                    }],
                    streams: Vec::new(),
                    allocated_size: 0,
                    logical_size: 0,
                    is_compressed_or_sparse: false,
                    merged_extension_count: 0,
                }],
            )
            .unwrap();
            let scan = VolumeScanResult {
                volume: volume.to_string(),
                volume_label: None,
                filesystem: Some("NTFS".to_string()),
                scan_mode: ScanMode::MftRaw,
                tree,
                mft_stats: None,
                fallback_reason: None,
                scan_duration_ms: 1,
            };
            let summary = reconcile_scan_result_with_space(
                &scan,
                VolumeSpaceInfo {
                    total_capacity: 100 * 1024 * 1024 * 1024,
                    free_bytes: 50 * 1024 * 1024 * 1024,
                    available_to_caller: 50 * 1024 * 1024 * 1024,
                },
                None,
                1_700_000_000_000,
                &ReconcileOptions::default(),
            );
            Ok(core_mft::ReconciledVolumeScan { scan, summary })
        }

        fn query_volume_space(&self, _: &str) -> Result<VolumeSpaceInfo, UsnQueryError> {
            Ok(VolumeSpaceInfo {
                total_capacity: 100 * 1024 * 1024 * 1024,
                free_bytes: 50 * 1024 * 1024 * 1024,
                available_to_caller: 50 * 1024 * 1024 * 1024,
            })
        }
    }

    let user_ctx = collect_current_user_context().unwrap();
    let data_dir = TempTestDir::new("diskpulse_svc_rt_usn");
    let cfg = ServiceServerConfig {
        pipe_name: unique_pipe_name("rt_usn"),
        allowed_sids: vec![user_ctx.user_sid],
        image_policy: ClientImagePolicy::AllowCurrentProcessForTest,
        data_paths: ServiceDataPaths::from_root(data_dir.path().to_path_buf()),
        enforce_data_acl: false,
        max_instances: 2,
        watched_volumes: vec!["C:".to_string()],
        surge_rules: SurgeDetectionConfig::default(),
        enable_usn_journal_if_inactive: false,
        persist_config_updates: false,
        start_usn_monitor: false,
        pinned_client_pid: None,
    };

    let gib3 = 3u64 * 1024 * 1024 * 1024;
    let now_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as i64;
    let mut files = BTreeMap::new();
    files.insert(
        500,
        (
            UsnFilePhysicalInfo {
                is_dir: false,
                file_attributes: 0x20,
                reparse_tag: None,
                is_name_surrogate_reparse: false,
                is_cloud_placeholder: false,
                is_compressed_or_sparse: false,
                allocated_bytes: gib3,
                logical_bytes: gib3,
                hard_link_count: 1,
                normalized_path: None,
            },
            r"C:\huge_dump.bin".to_string(),
        ),
    );
    let mut batches = VecDeque::new();
    batches.push_back(UsnReadBatch {
        next_usn: 200,
        records: vec![ParsedUsnRecord {
            raw_frn64: 500,
            frn48: 500,
            raw_parent_frn64: FRN_ROOT_DIR,
            parent_frn48: FRN_ROOT_DIR,
            usn: 150,
            timestamp_ms: now_ms,
            reason: 0x0000_0100 | 0x0000_0002 | 0x8000_0000,
            file_attributes: 0x20,
            file_name: "huge_dump.bin".to_string(),
        }],
    });

    let driver = Arc::new(IntegrationMockDriver {
        batches: Mutex::new(batches),
        files: Mutex::new(files),
    });
    let runtime = ServiceRuntimeState::with_driver(&cfg, driver);
    runtime.step_usn_monitor(now_ms);

    let snap = runtime.query_telemetry(Some("C:")).unwrap();
    assert_eq!(snap.volumes[0].journal_status, UsnJournalState::Tracking);
    assert_eq!(snap.volumes[0].window_10m_net_bytes, gib3 as i64);
    assert_eq!(snap.alerts.len(), 1);
    assert!(!snap.alerts[0].acknowledged);

    let alert_id = snap.alerts[0].alert_id.clone();
    assert_eq!(runtime.acknowledge_alerts(&[alert_id]), 1);
    let snap2 = runtime.query_telemetry(Some("C:")).unwrap();
    assert!(snap2.alerts[0].acknowledged);

    let (live_meta, live_bytes) = runtime.try_read_live_tree_snapshot("C:").unwrap();
    let decoded = decode_tree_binary(&live_bytes).unwrap();
    assert_eq!(decoded.stats().total_files, 1);
    assert_eq!(decoded.stats().file_allocated, gib3);
    assert_eq!(live_meta.summary.file_allocated, gib3);
    assert!(decoded.find_by_path(r"C:\huge_dump.bin").is_some());
}

#[test]
fn e43b_service_rejects_compact_vhdx_wsl_shutdown_and_non_elevated_docker_templates() {
    use core_actions::CommandTemplate;

    let user_ctx = collect_current_user_context().unwrap();
    let my_pid = std::process::id();
    let my_ft = query_current_process_creation_time().unwrap();
    let current_exe = std::env::current_exe().unwrap();
    let pipe_name = unique_pipe_name("e43b_neg");
    let data_dir = TempTestDir::new("diskpulse_svc_e43b_data");

    let child = Command::new(service_exe_path())
        .args([
            "--test-pipe",
            &pipe_name,
            "--client-pid",
            &my_pid.to_string(),
            "--client-creation-ft",
            &my_ft.to_string(),
            "--client-sid",
            &user_ctx.user_sid,
            "--ui-exe",
            &current_exe.to_string_lossy(),
            "--data-dir",
            &data_dir.path().to_string_lossy(),
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::inherit())
        .spawn()
        .expect("spawn DiskPulseSvc.exe --test-pipe");
    let child_guard = ChildGuard(child);
    let svc_pid = child_guard.0.id();

    let verifier = Arc::new(DirectProcessServiceVerifier::new(
        pipe_name,
        svc_pid,
        service_exe_path(),
    ));
    let backend = WindowsServiceBackend::with_verifier(
        WindowsServiceClientConfig {
            connect_timeout: Duration::from_secs(5),
            io_timeout: Duration::from_secs(30),
        },
        verifier,
    );

    // 1. Non-dry-run CompactVhdx with shutdown_wsl_first=true MUST be rejected in Service.
    let compact_wsl = CommandTemplate::CompactVhdx {
        vhdx_path: PathBuf::from(r"C:\Users\Alice\AppData\Local\Docker\wsl\disk\docker_data.vhdx"),
        shutdown_wsl_first: true,
        allow_diskpart_fallback: true,
    };
    let compact_json = serde_json::to_string(&compact_wsl).unwrap();
    let err = backend
        .execute_command_template(&user_ctx, &compact_json, false)
        .unwrap_err();
    assert_eq!(err.code, IpcErrorCode::InvalidRequest);
    assert!(
        err.message.contains("shutdown_wsl_first"),
        "expected shutdown_wsl_first rejection, got: {}",
        err.message
    );
    // Dry-run remains allowed.
    let preview = backend
        .execute_command_template(&user_ctx, &compact_json, true)
        .unwrap();
    assert!(preview.contains("compact_vhdx"));

    // 2. Non-elevated Docker templates MUST be rejected for both dry_run=false and dry_run=true.
    let docker_templates = [
        CommandTemplate::DockerBuilderPrune {
            until_hours: None,
            keep_storage_mb: None,
            all: false,
        },
        CommandTemplate::DockerBuilderPrune {
            until_hours: Some(24),
            keep_storage_mb: Some(1024),
            all: true,
        },
        CommandTemplate::DockerImagePruneDangling,
    ];
    for tpl in &docker_templates {
        let json = serde_json::to_string(tpl).unwrap();
        for dry_run in [false, true] {
            let err = backend
                .execute_command_template(&user_ctx, &json, dry_run)
                .unwrap_err();
            assert_eq!(
                err.code,
                IpcErrorCode::InvalidRequest,
                "service must reject {} (dry_run={dry_run})",
                tpl.template_id()
            );
            assert!(
                err.message.contains("does not require elevation"),
                "unexpected message: {}",
                err.message
            );
        }
    }

    backend.shutdown().unwrap();
}

#[test]
fn e44c_service_wof_capability_authorization_boundaries_and_oversized_frame_rejection() {
    use core_actions::{
        CommandTemplate, WofAlgorithm, WofCompactBatchRequest, WofCompactMode,
        WofExpectedBeforeState, WofTargetEntry,
    };
    use core_protocol::{
        require_backend_capability, CAP_WOF_COMPACT_PRIVILEGED_V1, MAX_JSON_CONTROL_FRAME_BYTES,
    };

    let user_ctx = collect_current_user_context().unwrap();
    let my_pid = std::process::id();
    let my_ft = query_current_process_creation_time().expect("query creation ft");
    let current_exe = std::env::current_exe().expect("current test exe path");
    let pipe_name = unique_pipe_name("e44c_wof");
    let data_dir = TempTestDir::new("diskpulse_svc_e44c_wof");

    let child = Command::new(service_exe_path())
        .args([
            "--test-pipe",
            &pipe_name,
            "--client-pid",
            &my_pid.to_string(),
            "--client-creation-ft",
            &my_ft.to_string(),
            "--client-sid",
            &user_ctx.user_sid,
            "--ui-exe",
            &current_exe.to_string_lossy(),
            "--data-dir",
            &data_dir.path().to_string_lossy(),
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::inherit())
        .spawn()
        .expect("spawn DiskPulseSvc.exe --test-pipe");
    let child_guard = ChildGuard(child);
    let svc_pid = child_guard.0.id();

    let verifier = Arc::new(DirectProcessServiceVerifier::new(
        pipe_name,
        svc_pid,
        service_exe_path(),
    ));
    let backend = WindowsServiceBackend::with_verifier(
        WindowsServiceClientConfig {
            connect_timeout: Duration::from_secs(5),
            io_timeout: Duration::from_secs(30),
        },
        verifier,
    );

    // 1. Ping advertises `wof_compact_privileged_v1`.
    let pong = require_backend_capability(&backend, &user_ctx, CAP_WOF_COMPACT_PRIVILEGED_V1)
        .expect("Service must advertise wof_compact_privileged_v1");
    assert!(pong.has_capability(CAP_WOF_COMPACT_PRIVILEGED_V1));

    let make_req = |root: &str, rel: &str| WofCompactBatchRequest {
        mode: WofCompactMode::Compress,
        algorithm: WofAlgorithm::Xpress8k,
        target_root: root.to_string(),
        relative_paths: vec![WofTargetEntry {
            rel_path: rel.to_string(),
            file_id: 99,
            volume_serial: 0x1234_5678,
            expected_before_state: WofExpectedBeforeState::Uncompressed {
                logical_bytes: Some(65_536),
            },
        }],
        allow_compact_fallback: true,
    };

    // 2. WofCompactUser MUST be rejected by Service for both dry_run=false and dry_run=true.
    let user_json = serde_json::to_string(&CommandTemplate::WofCompactUser(make_req(
        r"D:\Apps\Demo",
        r"bin\app.dll",
    )))
    .unwrap();
    for dry_run in [false, true] {
        let err = backend
            .execute_command_template(&user_ctx, &user_json, dry_run)
            .unwrap_err();
        assert_eq!(err.code, IpcErrorCode::InvalidRequest);
        assert!(err.message.contains("does not require elevation"));
    }

    // 3. WofCompactPrivileged MUST reject non-whitelisted roots, blacklisted roots, and bad rel_paths.
    for (root, rel) in [
        (r"C:\Temp\ArbitraryApp", r"bin\app.dll"),
        (r"C:\Windows\System32", r"kernel32.dll"),
        (r"C:\Program Files\WindowsApps\SomePkg", r"app.dll"),
        (r"C:\Program Files\MyGame\EasyAntiCheat", r"eac.dll"),
        (r"C:\Program Files\MyGame", r"EasyAntiCheat\eac.dll"),
        (r"C:\Program Files\MyApp", r"..\escape.dll"),
        (r"C:\Program Files\MyApp", r"bin\app.dll:ads"),
        (r"C:\Program Files\MyApp", r"bin\*.dll"),
    ] {
        let json =
            serde_json::to_string(&CommandTemplate::WofCompactPrivileged(make_req(root, rel)))
                .unwrap();
        let err = backend
            .execute_command_template(&user_ctx, &json, true)
            .expect_err(&format!("Service must reject root='{root}' rel='{rel}'"));
        assert_eq!(err.code, IpcErrorCode::InvalidRequest);
    }

    // 4. Valid WofCompactPrivileged dry-run inside Program Files succeeds.
    let ok_json = serde_json::to_string(&CommandTemplate::WofCompactPrivileged(make_req(
        r"C:\Program Files\DiskPulseE44cSvcTestApp",
        r"bin\app.dll",
    )))
    .unwrap();
    let preview = backend
        .execute_command_template(&user_ctx, &ok_json, true)
        .expect("valid WofCompactPrivileged dry-run should succeed on Service");
    assert!(preview.contains("wof_compact_privileged"));

    // 4b. P1-2: Spoofing client `local_app_data` / `user_profile` with a valid SID MUST NOT
    //     expand the Service's privileged WOF app-root whitelist.
    let mut spoofed_ctx = user_ctx.clone();
    spoofed_ctx.local_app_data = r"C:\Temp".to_string();
    spoofed_ctx.user_profile = r"C:\SpoofedProfile".to_string();
    for forged_root in [
        r"C:\Temp\Programs\InjectedApp",
        r"C:\SpoofedProfile\AppData\Local\Programs\InjectedApp",
    ] {
        let forged_json = serde_json::to_string(&CommandTemplate::WofCompactPrivileged(make_req(
            forged_root,
            r"bin\app.dll",
        )))
        .unwrap();
        let err = backend
            .execute_command_template(&spoofed_ctx, &forged_json, true)
            .expect_err(&format!(
                "Service MUST reject spoofed user_context root '{forged_root}'"
            ));
        assert_eq!(err.code, IpcErrorCode::InvalidRequest);
        assert!(
            err.detail
                .as_deref()
                .unwrap_or("")
                .contains("privileged_root_not_allowed"),
            "expected privileged_root_not_allowed for '{forged_root}', got: {err:?}"
        );
    }

    // 5. Oversized > 16 MiB JSON control frame is cleanly rejected with InvalidRequest.
    let huge = "B".repeat(MAX_JSON_CONTROL_FRAME_BYTES + 128);
    let huge_err = backend
        .execute_command_template(&user_ctx, &huge, true)
        .unwrap_err();
    assert_eq!(huge_err.code, IpcErrorCode::InvalidRequest);

    backend.shutdown().unwrap();
}

#[cfg(windows)]
#[test]
fn e51b_service_privileged_junction_capability_dry_run_consistency_and_negative_security_gates() {
    use core_actions::{
        JunctionLedgerEntry, JunctionState, PrivilegedJunctionOp, RecoveryStrategy,
    };
    use core_protocol::{
        require_backend_capability, CancelToken, CAP_JUNCTION_PRIVILEGED_V1,
        MAX_JSON_CONTROL_FRAME_BYTES,
    };

    let user_ctx = collect_current_user_context().unwrap();
    let my_pid = std::process::id();
    let my_ft = query_current_process_creation_time().expect("query creation ft");
    let current_exe = std::env::current_exe().expect("current test exe path");
    let pipe_name = unique_pipe_name("e51b_junction");
    let data_dir = TempTestDir::new("diskpulse_svc_e51b_junction");

    let child = Command::new(service_exe_path())
        .args([
            "--test-pipe",
            &pipe_name,
            "--client-pid",
            &my_pid.to_string(),
            "--client-creation-ft",
            &my_ft.to_string(),
            "--client-sid",
            &user_ctx.user_sid,
            "--ui-exe",
            &current_exe.to_string_lossy(),
            "--data-dir",
            &data_dir.path().to_string_lossy(),
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::inherit())
        .spawn()
        .expect("spawn DiskPulseSvc.exe --test-pipe");
    let child_guard = ChildGuard(child);
    let svc_pid = child_guard.0.id();

    let verifier = Arc::new(DirectProcessServiceVerifier::new(
        pipe_name,
        svc_pid,
        service_exe_path(),
    ));
    let backend = WindowsServiceBackend::with_verifier(
        WindowsServiceClientConfig {
            connect_timeout: Duration::from_secs(5),
            io_timeout: Duration::from_secs(30),
        },
        verifier,
    );

    // 1. Ping advertises `junction_privileged_v1`.
    let pong = require_backend_capability(&backend, &user_ctx, CAP_JUNCTION_PRIVILEGED_V1)
        .expect("Service must advertise junction_privileged_v1");
    assert!(pong.has_capability(CAP_JUNCTION_PRIVILEGED_V1));

    // 2. dry_run consistency check.
    let plan_json = serde_json::to_string(&PrivilegedJunctionOp::PlanMigrate {
        source_path: PathBuf::from(r"C:\Program Files\DiskPulseE51bSvcApp"),
        target_path: PathBuf::from(r"C:\DiskPulseE51bSvcTarget"),
    })
    .unwrap();
    let err = backend
        .execute_junction_action(&user_ctx, &plan_json, false)
        .unwrap_err();
    assert_eq!(err.code, IpcErrorCode::InvalidRequest);
    assert!(err.message.contains("dry_run"));

    let copy_json = serde_json::to_string(&PrivilegedJunctionOp::CopyAndVerifyStaging {
        source_path: PathBuf::from(r"C:\Program Files\DiskPulseE51bSvcApp"),
        target_path: PathBuf::from(r"C:\DiskPulseE51bSvcTarget"),
    })
    .unwrap();
    let err = backend
        .execute_junction_action(&user_ctx, &copy_json, true)
        .unwrap_err();
    assert_eq!(err.code, IpcErrorCode::InvalidRequest);
    assert!(err.message.contains("dry_run"));

    // 3. Negative security gates on Service backend (non-whitelisted, OS-excluded, anti-cheat, cross-user, UNC).
    for (src, dst) in [
        (r"C:\Temp\ArbitraryApp", r"C:\Moved\App"),
        (r"C:\Windows\System32", r"C:\Moved\Sys32"),
        (r"C:\Program Files\WindowsApps\SomePkg", r"C:\Moved\Pkg"),
        (r"C:\Program Files\Windows Defender\Defs", r"C:\Moved\Def"),
        (
            r"C:\ProgramData\Microsoft\Windows\Caches",
            r"C:\Moved\PDCache",
        ),
        (r"C:\ProgramData\Package Cache\vs", r"C:\Moved\PkgCache"),
        (r"C:\ProgramData\ssh", r"C:\Moved\Ssh"),
        (r"C:\Program Files\MyGame\EasyAntiCheat", r"C:\Moved\EAC"),
        (r"C:\Program Files\MyApp", r"C:\Moved\Riot Vanguard"),
        (
            r"C:\Users\OtherUserSvc\AppData\Local\Programs\App",
            r"C:\Moved\Other",
        ),
        (r"C:\Program Files\MyApp", r"C:\Users\OtherUserSvc\MovedApp"),
        (r"\\server\share\App", r"C:\Moved\Unc"),
    ] {
        let json = serde_json::to_string(&PrivilegedJunctionOp::PlanMigrate {
            source_path: PathBuf::from(src),
            target_path: PathBuf::from(dst),
        })
        .unwrap();
        let err = backend
            .execute_junction_action(&user_ctx, &json, true)
            .expect_err(&format!("Service MUST reject src='{src}' dst='{dst}'"));
        assert_eq!(err.code, IpcErrorCode::InvalidRequest);
    }

    // 4. Spoofing client `user_profile` / `local_app_data` MUST NOT expand Service allowlist.
    let mut spoofed_ctx = user_ctx.clone();
    spoofed_ctx.user_profile = r"C:\SpoofedSvcProfile".to_string();
    spoofed_ctx.local_app_data = r"C:\Temp".to_string();
    for forged_src in [
        r"C:\SpoofedSvcProfile\AppData\Local\Programs\InjectedApp",
        r"C:\Temp\Programs\InjectedApp",
    ] {
        let json = serde_json::to_string(&PrivilegedJunctionOp::PlanMigrate {
            source_path: PathBuf::from(forged_src),
            target_path: PathBuf::from(r"C:\Moved\Forged"),
        })
        .unwrap();
        let err = backend
            .execute_junction_action(&spoofed_ctx, &json, true)
            .expect_err(&format!(
                "Service MUST reject spoofed user_context root '{forged_src}'"
            ));
        assert_eq!(err.code, IpcErrorCode::InvalidRequest);
    }

    // 5. Tampered RecoverInterrupted / RestoreActive MUST be rejected by Service.
    let rec_json = serde_json::to_string(&PrivilegedJunctionOp::RecoverInterrupted {
        entry: JunctionLedgerEntry {
            id: "jnc-svc-tampered".to_string(),
            source_path: r"C:\Program Files\Game\mhyprot".to_string(),
            target_path: r"C:\Moved\Tampered".to_string(),
            size_bytes: 128,
            state: JunctionState::Copying,
            sha256_root: None,
            created_at: 1,
            updated_at: 1,
        },
        strategy: RecoveryStrategy::Rollback,
    })
    .unwrap();
    let rec_err = backend
        .execute_junction_action(&user_ctx, &rec_json, false)
        .unwrap_err();
    assert_eq!(rec_err.code, IpcErrorCode::InvalidRequest);

    // 6. Cooperative cancellation & oversized > 16 MiB frame rejection.
    let pre_cancelled = CancelToken::new();
    pre_cancelled.cancel();
    let cancel_err = backend
        .execute_junction_action_with_progress(
            &user_ctx,
            &copy_json,
            false,
            Some(&pre_cancelled),
            &mut |_| {},
        )
        .unwrap_err();
    assert_eq!(cancel_err.code, IpcErrorCode::OperationCancelled);

    let huge = "K".repeat(MAX_JSON_CONTROL_FRAME_BYTES + 128);
    let huge_err = backend
        .execute_junction_action(&user_ctx, &huge, true)
        .unwrap_err();
    assert_eq!(huge_err.code, IpcErrorCode::InvalidRequest);

    // 7. E5.5b: LocalSystem Service MUST unconditionally reject CommandTemplate::MsixMovePackage
    //    in both dry-run and execute modes (`msix_blocked_cross_account_or_service`) and never
    //    advertise `msix_same_user_elevated_v1`.
    assert!(!pong.has_capability(core_protocol::CAP_MSIX_SAME_USER_ELEVATED_V1));
    let msix_json = serde_json::to_string(&core_actions::CommandTemplate::MsixMovePackage(
        core_actions::MsixMoveRequest {
            package_full_name: "StudioAlpha.SpaceGame_2.1.0.0_x64__abc123def456".to_string(),
            target_volume: "D:".to_string(),
            add_package_volume_if_missing: false,
            probe_only: false,
        },
    ))
    .unwrap();
    for dry_run in [true, false] {
        let msix_err = backend
            .execute_command_template(&user_ctx, &msix_json, dry_run)
            .unwrap_err();
        assert_eq!(msix_err.code, IpcErrorCode::InvalidRequest);
        assert!(
            msix_err.message.contains("msix_blocked_cross_account_or_service"),
            "Service must reject MSIX move with msix_blocked_cross_account_or_service, got: {msix_err:?}"
        );
    }

    backend.shutdown().unwrap();
}

#[test]
fn e65a_service_enforces_cli_readonly_command_subset_over_named_pipe() {
    let user_ctx = collect_current_user_context().unwrap();
    let pipe_name = unique_pipe_name("e65a_cli_ro");
    let data_dir = TempTestDir::new("diskpulse_svc_e65a_cli_ro");

    let cfg = ServiceServerConfig {
        pipe_name: pipe_name.clone(),
        allowed_sids: vec![user_ctx.user_sid.clone()],
        image_policy: ClientImagePolicy::AllowCurrentProcessAsCliForTest,
        data_paths: ServiceDataPaths::from_root(data_dir.path().to_path_buf()),
        enforce_data_acl: false,
        max_instances: 2,
        watched_volumes: vec!["C:".to_string()],
        surge_rules: SurgeDetectionConfig::default(),
        enable_usn_journal_if_inactive: false,
        persist_config_updates: false,
        start_usn_monitor: false,
        pinned_client_pid: None,
    };
    let srv = run_pipe_server_with_handle(cfg).unwrap();

    let verifier = Arc::new(DirectProcessServiceVerifier::new(
        pipe_name,
        std::process::id(),
        std::env::current_exe().unwrap(),
    ));
    let backend = WindowsServiceBackend::with_verifier(
        WindowsServiceClientConfig {
            connect_timeout: Duration::from_secs(5),
            io_timeout: Duration::from_secs(30),
        },
        verifier,
    );

    // 1. Allowed read-only command #1: Ping succeeds and advertises ZERO privileged write capabilities!
    let pong = backend.ping(&user_ctx).unwrap();
    assert_eq!(pong.helper_pid, std::process::id());
    assert!(
        pong.capabilities.is_empty(),
        "HeadlessCliReadOnly MUST NOT be advertised privileged write capabilities: {:?}",
        pong.capabilities
    );

    // 2. Allowed read-only command #2: GetUsnTelemetry succeeds.
    let telemetry = backend.query_usn_telemetry(&user_ctx, Some("C:")).unwrap();
    assert_eq!(telemetry.volumes.len(), 1);

    // 3. Allowed read-only command #3: ScanVolume (bounded sandbox) succeeds.
    let sandbox = TempTestDir::new("diskpulse_e65a_cli_scan");
    fs::write(sandbox.path().join("sample.bin"), vec![0x33u8; 4096]).unwrap();
    let sandbox_str = sandbox.path().to_string_lossy().into_owned();
    let canonical_vol = normalize_volume(&sandbox_str[..2]).unwrap();
    let mut scan_req = ScanVolumeIpcRequest::new(&canonical_vol);
    scan_req.force_fallback = true;
    scan_req.query_vss = false;
    scan_req.fallback_root_override = Some(sandbox_str);
    let scan_out = backend.scan_volume(&user_ctx, &scan_req).unwrap();
    let tree = decode_tree_binary(&scan_out.binary_tree_payload).unwrap();
    assert_eq!(tree.stats().total_files, 1);

    // 4. Allowed read-only command #4: CollectSoftwareInventory succeeds.
    let inv = backend.collect_software_inventory(&user_ctx).unwrap();
    assert!(!inv.json.is_empty());

    // 5. HARD NEGATIVE SECURITY MATRIX: Every write / privileged / config / ack / lifecycle RPC
    //    sent over a HeadlessCliReadOnly connection MUST be denied with AuthRejected
    //    (`cli_readonly_access_denied`) BEFORE reaching any executor!
    let denied_commands = vec![
        IpcCommand::ExecuteCommandTemplate {
            template_json: serde_json::to_string(
                &core_actions::CommandTemplate::WindowsUpdateCacheClean,
            )
            .unwrap(),
            dry_run: true,
            stream_progress: false,
        },
        IpcCommand::ExecuteCommandTemplate {
            template_json: serde_json::to_string(
                &core_actions::CommandTemplate::WindowsUpdateCacheClean,
            )
            .unwrap(),
            dry_run: false,
            stream_progress: false,
        },
        IpcCommand::ExecuteQuarantineAction {
            action_json: "{}".to_string(),
            dry_run: true,
        },
        IpcCommand::ExecuteQuarantineAction {
            action_json: "{}".to_string(),
            dry_run: false,
        },
        IpcCommand::ExecuteJunctionAction {
            action_json: "{}".to_string(),
            dry_run: true,
            stream_progress: false,
        },
        IpcCommand::ExecuteJunctionAction {
            action_json: "{}".to_string(),
            dry_run: false,
            stream_progress: false,
        },
        IpcCommand::ConfigureServiceWatch(ConfigureServiceWatchRequest {
            watched_volumes: vec!["C:".to_string()],
            surge_rules: SurgeDetectionConfig::default(),
            enable_usn_journal_if_inactive: false,
        }),
        IpcCommand::AcknowledgeUsnAlerts {
            alert_ids: vec!["alert-1".to_string()],
        },
        IpcCommand::Shutdown {
            reason: "cli-attempt".to_string(),
        },
        IpcCommand::GetStatus,
        IpcCommand::ListVolumes,
        IpcCommand::ReservedAction {
            action: "forbidden".to_string(),
        },
        IpcCommand::ReservedUsn {
            operation: "forbidden".to_string(),
        },
    ];

    for cmd in denied_commands {
        let err = backend
            .send_command(&user_ctx, cmd.clone())
            .expect_err(&format!("CLI read-only connection MUST reject {cmd:?}"));
        assert_eq!(
            err.code,
            IpcErrorCode::AuthRejected,
            "expected AuthRejected for {cmd:?}, got {err:?}"
        );
        assert!(
            err.message.contains("cli_readonly_access_denied"),
            "expected cli_readonly_access_denied detail for {cmd:?}, got {err:?}"
        );
    }

    backend.shutdown().unwrap();
    srv.stop().unwrap();
}
