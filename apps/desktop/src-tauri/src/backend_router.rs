//! Transparent V1 -> V1.5 [`PrivilegedBackend`] router (`PrivilegedBackendRouter`).
//!
//! Routes privileged operations to [`WindowsServiceBackend`] (zero UAC) whenever `DiskPulseService`
//! is installed, running, and passes SCM PID verification; automatically falls back to
//! `OnDemandHelperBackend` (on-demand UAC) when the service is absent or stopped.

use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use core_protocol::{
    BackendKind, CancelToken, ConfigureServiceWatchRequest, HelperStatus,
    InstalledSoftwareInventoryPayload, IpcError, IpcErrorCode, IpcProgressEvent, PongInfo,
    PrivilegedBackend, ScanVolumeIpcOutput, ScanVolumeIpcRequest, UserContext,
    UsnTelemetrySnapshot,
};
use diskpulse_service::WindowsServiceBackend;

const DEFAULT_READINESS_PROBE_TTL: Duration = Duration::from_secs(2);

/// Unified [`PrivilegedBackend`] delegating to `WindowsServiceBackend` when online and falling
/// back seamlessly to `OnDemandHelperBackend` otherwise (Spec 07 §2.3).
pub struct PrivilegedBackendRouter {
    service: Arc<WindowsServiceBackend>,
    helper: Arc<dyn PrivilegedBackend>,
    readiness_cache: Mutex<Option<(Instant, bool)>>,
    probe_ttl: Duration,
}

impl PrivilegedBackendRouter {
    pub fn new(service: Arc<WindowsServiceBackend>, helper: Arc<dyn PrivilegedBackend>) -> Self {
        Self::with_probe_ttl(service, helper, DEFAULT_READINESS_PROBE_TTL)
    }

    pub fn with_probe_ttl(
        service: Arc<WindowsServiceBackend>,
        helper: Arc<dyn PrivilegedBackend>,
        probe_ttl: Duration,
    ) -> Self {
        Self {
            service,
            helper,
            readiness_cache: Mutex::new(None),
            probe_ttl,
        }
    }

    /// Invalidates the cached service readiness probe so the next call re-checks SCM immediately.
    pub fn invalidate_service_probe(&self) {
        self.service.invalidate_connection();
        if let Ok(mut guard) = self.readiness_cache.lock() {
            *guard = None;
        }
    }

    /// Returns `true` if `WindowsServiceBackend` is currently online and verified.
    pub fn is_service_ready(&self) -> bool {
        if !self.probe_ttl.is_zero() {
            if let Ok(guard) = self.readiness_cache.lock() {
                if let Some((checked_at, ready)) = *guard {
                    if checked_at.elapsed() < self.probe_ttl {
                        return ready;
                    }
                }
            }
        }
        let ready = self.service.is_ready();
        if !self.probe_ttl.is_zero() {
            if let Ok(mut guard) = self.readiness_cache.lock() {
                *guard = Some((Instant::now(), ready));
            }
        }
        ready
    }

    fn handle_service_result<T>(&self, res: Result<T, IpcError>) -> Result<T, IpcError> {
        if let Err(ref err) = res {
            if matches!(
                err.code,
                IpcErrorCode::PipeBroken
                    | IpcErrorCode::HelperNotFound
                    | IpcErrorCode::AuthRejected
            ) {
                self.invalidate_service_probe();
            }
        }
        res
    }
}

impl PrivilegedBackend for PrivilegedBackendRouter {
    fn backend_kind(&self) -> BackendKind {
        if self.is_service_ready() {
            BackendKind::WindowsService
        } else {
            self.helper.backend_kind()
        }
    }

    fn status(&self) -> HelperStatus {
        if self.is_service_ready() {
            self.service.status()
        } else {
            self.helper.status()
        }
    }

    fn ping(&self, user_ctx: &UserContext) -> Result<PongInfo, IpcError> {
        if self.is_service_ready() {
            self.handle_service_result(self.service.ping(user_ctx))
        } else {
            self.helper.ping(user_ctx)
        }
    }

    fn scan_volume(
        &self,
        user_ctx: &UserContext,
        req: &ScanVolumeIpcRequest,
    ) -> Result<ScanVolumeIpcOutput, IpcError> {
        if self.is_service_ready() {
            self.handle_service_result(self.service.scan_volume(user_ctx, req))
        } else {
            self.helper.scan_volume(user_ctx, req)
        }
    }

    fn scan_volume_with_progress(
        &self,
        user_ctx: &UserContext,
        req: &ScanVolumeIpcRequest,
        cancel: Option<&CancelToken>,
        on_progress: &mut dyn FnMut(IpcProgressEvent),
    ) -> Result<ScanVolumeIpcOutput, IpcError> {
        if self.is_service_ready() {
            self.handle_service_result(self.service.scan_volume_with_progress(
                user_ctx,
                req,
                cancel,
                on_progress,
            ))
        } else {
            self.helper
                .scan_volume_with_progress(user_ctx, req, cancel, on_progress)
        }
    }

    fn collect_software_inventory(
        &self,
        user_ctx: &UserContext,
    ) -> Result<InstalledSoftwareInventoryPayload, IpcError> {
        if self.is_service_ready() {
            self.handle_service_result(self.service.collect_software_inventory(user_ctx))
        } else {
            self.helper.collect_software_inventory(user_ctx)
        }
    }

    fn execute_command_template(
        &self,
        user_ctx: &UserContext,
        template_json: &str,
        dry_run: bool,
    ) -> Result<String, IpcError> {
        if self.is_service_ready() {
            self.handle_service_result(self.service.execute_command_template(
                user_ctx,
                template_json,
                dry_run,
            ))
        } else {
            self.helper
                .execute_command_template(user_ctx, template_json, dry_run)
        }
    }

    fn execute_command_template_with_progress(
        &self,
        user_ctx: &UserContext,
        template_json: &str,
        dry_run: bool,
        cancel: Option<&CancelToken>,
        on_progress: &mut dyn FnMut(IpcProgressEvent),
    ) -> Result<String, IpcError> {
        if self.is_service_ready() {
            self.handle_service_result(self.service.execute_command_template_with_progress(
                user_ctx,
                template_json,
                dry_run,
                cancel,
                on_progress,
            ))
        } else {
            self.helper.execute_command_template_with_progress(
                user_ctx,
                template_json,
                dry_run,
                cancel,
                on_progress,
            )
        }
    }

    fn execute_quarantine_action(
        &self,
        user_ctx: &UserContext,
        action_json: &str,
        dry_run: bool,
    ) -> Result<String, IpcError> {
        if self.is_service_ready() {
            self.handle_service_result(self.service.execute_quarantine_action(
                user_ctx,
                action_json,
                dry_run,
            ))
        } else {
            self.helper
                .execute_quarantine_action(user_ctx, action_json, dry_run)
        }
    }

    fn execute_junction_action(
        &self,
        user_ctx: &UserContext,
        action_json: &str,
        dry_run: bool,
    ) -> Result<String, IpcError> {
        if self.is_service_ready() {
            self.handle_service_result(self.service.execute_junction_action(
                user_ctx,
                action_json,
                dry_run,
            ))
        } else {
            self.helper
                .execute_junction_action(user_ctx, action_json, dry_run)
        }
    }

    fn execute_junction_action_with_progress(
        &self,
        user_ctx: &UserContext,
        action_json: &str,
        dry_run: bool,
        cancel: Option<&CancelToken>,
        on_progress: &mut dyn FnMut(IpcProgressEvent),
    ) -> Result<String, IpcError> {
        if self.is_service_ready() {
            self.handle_service_result(self.service.execute_junction_action_with_progress(
                user_ctx,
                action_json,
                dry_run,
                cancel,
                on_progress,
            ))
        } else {
            self.helper.execute_junction_action_with_progress(
                user_ctx,
                action_json,
                dry_run,
                cancel,
                on_progress,
            )
        }
    }

    fn query_usn_telemetry(
        &self,
        user_ctx: &UserContext,
        volume: Option<&str>,
    ) -> Result<UsnTelemetrySnapshot, IpcError> {
        if self.is_service_ready() {
            self.handle_service_result(self.service.query_usn_telemetry(user_ctx, volume))
        } else {
            self.helper.query_usn_telemetry(user_ctx, volume)
        }
    }

    fn get_live_tree_snapshot(
        &self,
        user_ctx: &UserContext,
        volume: &str,
        force_rescan: bool,
    ) -> Result<ScanVolumeIpcOutput, IpcError> {
        if self.is_service_ready() {
            self.handle_service_result(self.service.get_live_tree_snapshot(
                user_ctx,
                volume,
                force_rescan,
            ))
        } else {
            self.helper
                .get_live_tree_snapshot(user_ctx, volume, force_rescan)
        }
    }

    fn acknowledge_usn_alerts(
        &self,
        user_ctx: &UserContext,
        alert_ids: &[String],
    ) -> Result<(), IpcError> {
        if self.is_service_ready() {
            self.handle_service_result(self.service.acknowledge_usn_alerts(user_ctx, alert_ids))
        } else {
            self.helper.acknowledge_usn_alerts(user_ctx, alert_ids)
        }
    }

    fn configure_service_watch(
        &self,
        user_ctx: &UserContext,
        req: &ConfigureServiceWatchRequest,
    ) -> Result<(), IpcError> {
        if self.is_service_ready() {
            self.handle_service_result(self.service.configure_service_watch(user_ctx, req))
        } else {
            self.helper.configure_service_watch(user_ctx, req)
        }
    }

    fn shutdown(&self) -> Result<(), IpcError> {
        // Close local service client pipe handle (never stops the Windows Service), and also shut
        // down any lingering on-demand UAC Helper session.
        let svc_res = self.service.shutdown();
        let helper_res = self.helper.shutdown();
        svc_res.and(helper_res)
    }
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use core_protocol::HelperConnectionState;
    use diskpulse_service::{
        run_pipe_server_with_handle, ClientImagePolicy, DirectProcessServiceVerifier,
        ServiceDataPaths, ServiceServerConfig, WindowsServiceClientConfig,
    };

    use super::*;

    struct CountingHelperStub {
        ping_calls: AtomicUsize,
        shutdown_calls: AtomicUsize,
    }

    impl CountingHelperStub {
        fn new() -> Self {
            Self {
                ping_calls: AtomicUsize::new(0),
                shutdown_calls: AtomicUsize::new(0),
            }
        }
    }

    impl PrivilegedBackend for CountingHelperStub {
        fn backend_kind(&self) -> BackendKind {
            BackendKind::OnDemandHelper
        }

        fn status(&self) -> HelperStatus {
            HelperStatus::stopped(BackendKind::OnDemandHelper, 300_000)
        }

        fn ping(&self, _user_ctx: &UserContext) -> Result<PongInfo, IpcError> {
            self.ping_calls.fetch_add(1, Ordering::SeqCst);
            Ok(PongInfo {
                helper_pid: 9999,
                helper_version: "1.3.0".to_string(),
                is_elevated: true,
                uptime_ms: 10,
                idle_timeout_ms: 300_000,
                remaining_idle_ms: 300_000,
                capabilities: Vec::new(),
            })
        }

        fn scan_volume(
            &self,
            _user_ctx: &UserContext,
            _req: &ScanVolumeIpcRequest,
        ) -> Result<ScanVolumeIpcOutput, IpcError> {
            Err(IpcError::new(
                IpcErrorCode::UnsupportedCommand,
                "stub helper",
            ))
        }

        fn collect_software_inventory(
            &self,
            _user_ctx: &UserContext,
        ) -> Result<InstalledSoftwareInventoryPayload, IpcError> {
            Err(IpcError::new(
                IpcErrorCode::UnsupportedCommand,
                "stub helper",
            ))
        }

        fn shutdown(&self) -> Result<(), IpcError> {
            self.shutdown_calls.fetch_add(1, Ordering::SeqCst);
            Ok(())
        }
    }

    #[cfg(windows)]
    #[test]
    fn router_prefers_service_when_ready_and_invalidates_to_helper_on_pipe_broken() {
        let user_ctx = diskpulse_service::collect_current_user_context().unwrap();
        let pipe_name = format!(
            r"\\.\pipe\DiskPulse.RouterTest.{}.{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        );
        let data_dir = std::env::temp_dir().join(format!(
            "diskpulse_router_test_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));

        let server_cfg = ServiceServerConfig {
            pipe_name: pipe_name.clone(),
            allowed_sids: vec![user_ctx.user_sid.clone()],
            image_policy: ClientImagePolicy::AllowCurrentProcessForTest,
            data_paths: ServiceDataPaths::from_root(data_dir.clone()),
            enforce_data_acl: false,
            max_instances: 2,
            watched_volumes: vec!["C:".to_string()],
            surge_rules: Default::default(),
            enable_usn_journal_if_inactive: false,
            persist_config_updates: false,
            start_usn_monitor: false,
            pinned_client_pid: None,
        };
        let server_handle = run_pipe_server_with_handle(server_cfg).unwrap();

        let verifier = Arc::new(DirectProcessServiceVerifier::new(
            pipe_name,
            std::process::id(),
            std::env::current_exe().unwrap_or_else(|_| PathBuf::from(".")),
        ));
        let active_flag = Arc::clone(&verifier.active);
        let service_backend = Arc::new(WindowsServiceBackend::with_verifier(
            WindowsServiceClientConfig::default(),
            verifier,
        ));
        let helper_stub = Arc::new(CountingHelperStub::new());

        let router = PrivilegedBackendRouter::with_probe_ttl(
            Arc::clone(&service_backend),
            Arc::clone(&helper_stub) as Arc<dyn PrivilegedBackend>,
            Duration::from_secs(30),
        );

        // 1. Service ready -> routes to WindowsService without touching helper.
        assert_eq!(router.backend_kind(), BackendKind::WindowsService);
        let pong = router.ping(&user_ctx).unwrap();
        assert_eq!(pong.helper_pid, std::process::id());
        assert_eq!(helper_stub.ping_calls.load(Ordering::SeqCst), 0);
        assert_eq!(router.status().state, HelperConnectionState::Connected);

        // 2. Router shutdown() closes client pipe handle, does NOT stop the running service.
        router.shutdown().unwrap();
        assert_eq!(helper_stub.shutdown_calls.load(Ordering::SeqCst), 1);
        let telemetry = router.query_usn_telemetry(&user_ctx, None).unwrap();
        assert!(!telemetry.volumes.is_empty());

        // 3. Stop service server -> PipeBroken invalidates readiness cache immediately even with
        //    30s TTL, falling back to OnDemandHelperBackend on the very next call!
        server_handle.stop().unwrap();
        active_flag.store(false, Ordering::Release);
        let err = router.query_usn_telemetry(&user_ctx, None).unwrap_err();
        assert_eq!(err.code, IpcErrorCode::PipeBroken);

        assert_eq!(router.backend_kind(), BackendKind::OnDemandHelper);
        let helper_pong = router.ping(&user_ctx).unwrap();
        assert_eq!(helper_pong.helper_pid, 9999);
        assert_eq!(helper_stub.ping_calls.load(Ordering::SeqCst), 1);

        let _ = std::fs::remove_dir_all(&data_dir);
    }
}
