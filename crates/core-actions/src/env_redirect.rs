use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::Mutex;

use core_protocol::is_valid_sid_syntax;
use serde::{Deserialize, Serialize};

use crate::audit::{AuditActionType, AuditLogStore, NewAuditLog};
use crate::command::validate_drive_letter;
use crate::error::ActionError;
use crate::guardrails::{
    is_exact_or_under, is_metadata_reparse_point, is_reparse_entry_allowed,
    resolve_real_path_if_exists, PathGuard, ReparseOperation,
};
use crate::junction::{compute_sha256_tree, verify_sha256_trees};
use crate::quarantine::{
    current_epoch_ms, normalize_display_path, paths_on_same_drive, physical_file_size,
    remove_path_cleanly, VolumeProbe, WindowsVolumeProbe, DEFAULT_FREE_SPACE_MARGIN_PERCENT,
};
use crate::restart_manager::{LockCheckOptions, LockInspector, WindowsRestartManager};

/// Default timeout (ms) for `SendMessageTimeoutW(HWND_BROADCAST, WM_SETTINGCHANGE, ...)`.
pub const DEFAULT_ENV_BROADCAST_TIMEOUT_MS: u32 = 5_000;
/// Maximum allowed length of a Windows environment variable name.
pub const MAX_ENV_VAR_NAME_LEN: usize = 128;

/// Protected Windows system/profile/security environment variables that `EnvRedirector` strictly
/// refuses to overwrite or delete (defense-in-depth against OS breakage or binary hijacking).
pub const PROTECTED_ENV_VARS: &[&str] = &[
    "ALLUSERSPROFILE",
    "APPDATA",
    "COMMONPROGRAMFILES",
    "COMMONPROGRAMFILES(X86)",
    "COMMONPROGRAMW6432",
    "COMPUTERNAME",
    "COMSPEC",
    "DRIVERDATA",
    "HOME",
    "HOMEDRIVE",
    "HOMEPATH",
    "LOCALAPPDATA",
    "LOGONSERVER",
    "NUMBER_OF_PROCESSORS",
    "ONEDRIVE",
    "ONEDRIVECOMMERCIAL",
    "ONEDRIVECONSUMER",
    "OS",
    "PATH",
    "PATHEXT",
    "PROCESSOR_ARCHITECTURE",
    "PROCESSOR_IDENTIFIER",
    "PROCESSOR_LEVEL",
    "PROCESSOR_REVISION",
    "PROGRAMDATA",
    "PROGRAMFILES",
    "PROGRAMFILES(X86)",
    "PROGRAMW6432",
    "PSMODULEPATH",
    "PUBLIC",
    "SESSIONNAME",
    "SYSTEMDRIVE",
    "SYSTEMROOT",
    "TEMP",
    "TMP",
    "USERDOMAIN",
    "USERDOMAIN_ROAMINGPROFILE",
    "USERNAME",
    "USERPROFILE",
    "WINDIR",
];

/// Windows Registry string value type for `HKCU\Environment` entries.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EnvRegistryValueType {
    /// `REG_SZ` (standard null-terminated UTF-16 string).
    Sz,
    /// `REG_EXPAND_SZ` (expandable `%VAR%` UTF-16 string).
    ExpandSz,
}

/// Stored value read from or written to `HKCU\Environment`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnvRegistryValue {
    pub value: String,
    pub value_type: EnvRegistryValueType,
}

impl EnvRegistryValue {
    pub fn sz(value: impl Into<String>) -> Self {
        Self {
            value: value.into(),
            value_type: EnvRegistryValueType::Sz,
        }
    }

    pub fn expand_sz(value: impl Into<String>) -> Self {
        Self {
            value: value.into(),
            value_type: EnvRegistryValueType::ExpandSz,
        }
    }
}

/// Target Windows Registry hive/subkey scope for user environment persistence.
///
/// By architectural invariant (`AGENTS.md §3.1`), `HKCU\Environment` should always be written by
/// the normal-privilege UI process (`CurrentUser`). `UserSid` exists so callers with an explicit
/// `UserContext` SID can target `HKEY_USERS\<sid>\Environment` without ever touching `Administrator`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum EnvRegistryScope {
    /// Normal-privilege interactive user's `HKEY_CURRENT_USER\Environment`.
    CurrentUser,
    /// Explicit user SID's `HKEY_USERS\<sid>\Environment`.
    UserSid { sid: String },
    /// Custom subkey under `HKEY_CURRENT_USER` (intended for isolated Windows Registry tests).
    CurrentUserSubkey { subkey: String },
}

/// Data handling strategy when redirecting an environment variable to a new directory.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EnvMigrationMode {
    /// Only create `target_dir` (if configured), write `HKCU\Environment`, and broadcast
    /// `WM_SETTINGCHANGE`; do not touch existing data.
    #[default]
    RedirectOnly,
    /// Copy existing `source_dir` into `target_dir` with SHA-256 verification before updating
    /// `HKCU\Environment`, leaving `source_dir` intact.
    CopyAndKeepSource,
    /// Lock-check `source_dir`, copy into `target_dir` with SHA-256 verification, write
    /// `HKCU\Environment` + broadcast `WM_SETTINGCHANGE`, and only then remove `source_dir`.
    MoveToTarget,
}

/// Input specification for [`EnvRedirector::plan`] and [`EnvRedirector::apply`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnvRedirectRequest {
    /// Environment variable name (e.g. `"UV_CACHE_DIR"`, `"OLLAMA_MODELS"`, `"HF_HOME"`).
    pub env_var: String,
    /// Target directory on a local drive (e.g. `D:\DevCache\uv`).
    pub target_dir: PathBuf,
    /// Optional existing directory to copy or move when `migration_mode != RedirectOnly`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_dir: Option<PathBuf>,
    #[serde(default)]
    pub migration_mode: EnvMigrationMode,
    /// When `true` (default), ensures `target_dir` exists on disk before updating Registry.
    #[serde(default = "default_true")]
    pub create_target_dir: bool,
}

const fn default_true() -> bool {
    true
}

impl EnvRedirectRequest {
    /// Builds a redirect-only request (`HKCU\Environment` write + `WM_SETTINGCHANGE` broadcast).
    pub fn redirect_only(env_var: impl Into<String>, target_dir: impl Into<PathBuf>) -> Self {
        Self {
            env_var: env_var.into(),
            target_dir: target_dir.into(),
            source_dir: None,
            migration_mode: EnvMigrationMode::RedirectOnly,
            create_target_dir: true,
        }
    }

    /// Attaches an existing source directory to copy or move alongside the registry redirect.
    pub fn with_migration(
        mut self,
        source_dir: impl Into<PathBuf>,
        mode: EnvMigrationMode,
    ) -> Self {
        self.source_dir = Some(source_dir.into());
        self.migration_mode = mode;
        self
    }

    pub fn with_create_target_dir(mut self, create: bool) -> Self {
        self.create_target_dir = create;
        self
    }
}

/// Dry-run preview plan returned by [`EnvRedirector::plan`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnvRedirectPlan {
    pub env_var: String,
    pub target_dir: PathBuf,
    pub previous_value: Option<EnvRegistryValue>,
    pub migration_mode: EnvMigrationMode,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_dir: Option<PathBuf>,
    pub source_bytes: u64,
    pub expected_reclaimed_bytes: u64,
    pub target_exists: bool,
    pub will_broadcast_setting_change: bool,
}

/// Outcome of broadcasting `WM_SETTINGCHANGE("Environment")`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnvBroadcastResult {
    pub delivered: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub warning: Option<String>,
}

/// Execution report returned by [`EnvRedirector::apply`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnvRedirectReport {
    pub env_var: String,
    pub target_dir: PathBuf,
    pub previous_value: Option<EnvRegistryValue>,
    pub migration_mode: EnvMigrationMode,
    pub migrated_files: u64,
    pub migrated_bytes: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha256_root: Option<String>,
    pub reclaimed_bytes: u64,
    pub source_removed: bool,
    pub broadcast: EnvBroadcastResult,
    pub warnings: Vec<String>,
}

/// Execution report returned by [`EnvRedirector::revert`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnvRevertReport {
    pub env_var: String,
    pub restored_value: Option<EnvRegistryValue>,
    pub deleted_value: bool,
    pub broadcast: EnvBroadcastResult,
}

/// Registry persistence abstraction for `HKCU\Environment` (mockable for unit tests).
pub trait EnvRegistryStore: Send + Sync {
    fn get_value(&self, var_name: &str) -> Result<Option<EnvRegistryValue>, ActionError>;
    fn set_value(&self, var_name: &str, value: &EnvRegistryValue) -> Result<(), ActionError>;
    fn delete_value(&self, var_name: &str) -> Result<bool, ActionError>;
}

/// `WM_SETTINGCHANGE` broadcast abstraction (mockable for deterministic tests).
pub trait EnvChangeBroadcaster: Send + Sync {
    fn broadcast_environment_change(&self) -> Result<EnvBroadcastResult, ActionError>;
}

/// Real Windows Registry store backed by `advapi32.dll` (`RegCreateKeyExW` / `RegQueryValueExW` /
/// `RegSetValueExW` / `RegDeleteValueW`).
#[derive(Debug, Clone)]
pub struct WindowsEnvRegistryStore {
    scope: EnvRegistryScope,
}

impl WindowsEnvRegistryStore {
    /// Targets the current interactive user's `HKEY_CURRENT_USER\Environment`.
    pub fn current_user() -> Self {
        Self {
            scope: EnvRegistryScope::CurrentUser,
        }
    }

    /// Targets `HKEY_USERS\<sid>\Environment` after validating SID syntax.
    pub fn for_user_sid(sid: impl Into<String>) -> Result<Self, ActionError> {
        let sid = sid.into();
        if !is_valid_sid_syntax(&sid) {
            return Err(ActionError::EnvRegistryFailed {
                operation: "open_scope",
                var_name: String::new(),
                win32_code: None,
                message: format!("invalid Windows SID syntax: '{sid}'"),
            });
        }
        Ok(Self {
            scope: EnvRegistryScope::UserSid { sid },
        })
    }

    /// Targets a custom subkey under `HKEY_CURRENT_USER` (intended for isolated registry tests).
    pub fn current_user_subkey(subkey: impl Into<String>) -> Result<Self, ActionError> {
        let subkey = subkey.into();
        if subkey.trim().is_empty() || subkey.contains('\0') {
            return Err(ActionError::EnvRegistryFailed {
                operation: "open_scope",
                var_name: String::new(),
                win32_code: None,
                message: "registry subkey must be non-empty without NUL bytes".to_string(),
            });
        }
        Ok(Self {
            scope: EnvRegistryScope::CurrentUserSubkey { subkey },
        })
    }

    pub fn scope(&self) -> &EnvRegistryScope {
        &self.scope
    }
}

impl EnvRegistryStore for WindowsEnvRegistryStore {
    fn get_value(&self, var_name: &str) -> Result<Option<EnvRegistryValue>, ActionError> {
        #[cfg(windows)]
        {
            win_env_reg::get_value(&self.scope, var_name)
        }
        #[cfg(not(windows))]
        {
            let _ = var_name;
            Err(ActionError::EnvRegistryFailed {
                operation: "query_value",
                var_name: var_name.to_string(),
                win32_code: None,
                message: "Windows Registry operations are only supported on Windows".to_string(),
            })
        }
    }

    fn set_value(&self, var_name: &str, value: &EnvRegistryValue) -> Result<(), ActionError> {
        #[cfg(windows)]
        {
            win_env_reg::set_value(&self.scope, var_name, value)
        }
        #[cfg(not(windows))]
        {
            let _ = value;
            Err(ActionError::EnvRegistryFailed {
                operation: "set_value",
                var_name: var_name.to_string(),
                win32_code: None,
                message: "Windows Registry operations are only supported on Windows".to_string(),
            })
        }
    }

    fn delete_value(&self, var_name: &str) -> Result<bool, ActionError> {
        #[cfg(windows)]
        {
            win_env_reg::delete_value(&self.scope, var_name)
        }
        #[cfg(not(windows))]
        {
            Err(ActionError::EnvRegistryFailed {
                operation: "delete_value",
                var_name: var_name.to_string(),
                win32_code: None,
                message: "Windows Registry operations are only supported on Windows".to_string(),
            })
        }
    }
}

/// Real Windows `WM_SETTINGCHANGE("Environment")` broadcaster using `SendMessageTimeoutW` with
/// `SMTO_ABORTIFHUNG` so hung desktop windows never block DiskPulse.
#[derive(Debug, Clone, Copy)]
pub struct WindowsEnvBroadcaster {
    timeout_ms: u32,
}

impl Default for WindowsEnvBroadcaster {
    fn default() -> Self {
        Self {
            timeout_ms: DEFAULT_ENV_BROADCAST_TIMEOUT_MS,
        }
    }
}

impl WindowsEnvBroadcaster {
    pub fn with_timeout_ms(timeout_ms: u32) -> Self {
        Self {
            timeout_ms: timeout_ms.clamp(100, 30_000),
        }
    }
}

impl EnvChangeBroadcaster for WindowsEnvBroadcaster {
    fn broadcast_environment_change(&self) -> Result<EnvBroadcastResult, ActionError> {
        #[cfg(windows)]
        {
            Ok(win_env_reg::broadcast_setting_change(self.timeout_ms))
        }
        #[cfg(not(windows))]
        {
            Ok(EnvBroadcastResult {
                delivered: false,
                warning: Some(
                    "WM_SETTINGCHANGE broadcast is only supported on Windows".to_string(),
                ),
            })
        }
    }
}

/// In-memory case-insensitive [`EnvRegistryStore`] mock for deterministic testing.
#[derive(Debug, Default)]
pub struct MockEnvRegistryStore {
    /// Map keyed by uppercase variable name -> `(original_name, value)`.
    values: Mutex<BTreeMap<String, (String, EnvRegistryValue)>>,
    fail_next_set: Mutex<Option<String>>,
}

impl MockEnvRegistryStore {
    pub fn new() -> Self {
        Self::default()
    }

    /// Pre-populates an existing environment variable in the mock store.
    pub fn seed(&self, name: impl Into<String>, value: EnvRegistryValue) {
        let name = name.into();
        self.values
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .insert(name.to_ascii_uppercase(), (name, value));
    }

    /// Injects a one-shot failure on the next `set_value` call (tests non-deletion safety).
    pub fn fail_next_set(&self, reason: impl Into<String>) {
        *self.fail_next_set.lock().unwrap_or_else(|p| p.into_inner()) = Some(reason.into());
    }

    /// Returns a snapshot of all stored variables (`name -> value`).
    pub fn snapshot(&self) -> BTreeMap<String, EnvRegistryValue> {
        self.values
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .values()
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect()
    }
}

impl EnvRegistryStore for MockEnvRegistryStore {
    fn get_value(&self, var_name: &str) -> Result<Option<EnvRegistryValue>, ActionError> {
        let key = var_name.to_ascii_uppercase();
        Ok(self
            .values
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .get(&key)
            .map(|(_, v)| v.clone()))
    }

    fn set_value(&self, var_name: &str, value: &EnvRegistryValue) -> Result<(), ActionError> {
        if let Some(reason) = self
            .fail_next_set
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .take()
        {
            return Err(ActionError::EnvRegistryFailed {
                operation: "set_value",
                var_name: var_name.to_string(),
                win32_code: None,
                message: reason,
            });
        }
        self.values
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .insert(
                var_name.to_ascii_uppercase(),
                (var_name.to_string(), value.clone()),
            );
        Ok(())
    }

    fn delete_value(&self, var_name: &str) -> Result<bool, ActionError> {
        Ok(self
            .values
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .remove(&var_name.to_ascii_uppercase())
            .is_some())
    }
}

/// Deterministic mock [`EnvChangeBroadcaster`] tracking how many `WM_SETTINGCHANGE` broadcasts occurred.
#[derive(Debug, Default)]
pub struct MockEnvBroadcaster {
    count: AtomicUsize,
}

impl MockEnvBroadcaster {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn broadcast_count(&self) -> usize {
        self.count.load(Ordering::SeqCst)
    }
}

impl EnvChangeBroadcaster for MockEnvBroadcaster {
    fn broadcast_environment_change(&self) -> Result<EnvBroadcastResult, ActionError> {
        self.count.fetch_add(1, Ordering::SeqCst);
        Ok(EnvBroadcastResult {
            delivered: true,
            warning: None,
        })
    }
}

/// Source-redirection manager for `HKCU\Environment` variables (`Spec 02 §1.1`, `architecture.md §3.4`).
///
/// Combines:
/// - Variable name syntax & protected system variable blacklist checks,
/// - [`PathGuard`] validation on `target_dir` and optional `source_dir`,
/// - Optional Restart Manager lock check + free-space headroom (`> 1.1x`) + SHA-256 verified
///   migration before writing `HKCU\Environment` and broadcasting `WM_SETTINGCHANGE`,
/// - Immutable [`AuditLogStore`] recording (`AuditActionType::EnvRedirect`) and clean `revert()`.
pub struct EnvRedirector<
    S: EnvRegistryStore = WindowsEnvRegistryStore,
    B: EnvChangeBroadcaster = WindowsEnvBroadcaster,
    L: LockInspector = WindowsRestartManager,
    V: VolumeProbe = WindowsVolumeProbe,
> {
    guard: PathGuard,
    store: S,
    broadcaster: B,
    lock_inspector: L,
    volume_probe: V,
    lock_options: LockCheckOptions,
    free_space_margin_percent: u64,
}

impl
    EnvRedirector<
        WindowsEnvRegistryStore,
        WindowsEnvBroadcaster,
        WindowsRestartManager,
        WindowsVolumeProbe,
    >
{
    /// Creates a production Windows [`EnvRedirector`] targeting `HKEY_CURRENT_USER\Environment`.
    pub fn new_windows(guard: PathGuard) -> Self {
        Self::new(
            guard,
            WindowsEnvRegistryStore::current_user(),
            WindowsEnvBroadcaster::default(),
            WindowsRestartManager,
            WindowsVolumeProbe,
        )
    }
}

impl<S: EnvRegistryStore, B: EnvChangeBroadcaster, L: LockInspector, V: VolumeProbe>
    EnvRedirector<S, B, L, V>
{
    pub fn new(
        guard: PathGuard,
        store: S,
        broadcaster: B,
        lock_inspector: L,
        volume_probe: V,
    ) -> Self {
        Self {
            guard,
            store,
            broadcaster,
            lock_inspector,
            volume_probe,
            lock_options: LockCheckOptions::default(),
            free_space_margin_percent: DEFAULT_FREE_SPACE_MARGIN_PERCENT,
        }
    }

    pub fn with_lock_options(mut self, options: LockCheckOptions) -> Self {
        self.lock_options = options;
        self
    }

    pub fn with_free_space_margin_percent(mut self, percent: u64) -> Self {
        self.free_space_margin_percent = percent;
        self
    }

    pub fn store(&self) -> &S {
        &self.store
    }

    pub fn broadcaster(&self) -> &B {
        &self.broadcaster
    }

    /// Reads the current value of `env_var` from the configured registry scope after validating its name.
    pub fn read_current(&self, env_var: &str) -> Result<Option<EnvRegistryValue>, ActionError> {
        let clean_var = validate_env_var_name(env_var)?;
        self.store.get_value(&clean_var)
    }

    /// Validates all guardrails and computes a non-mutating Dry-run [`EnvRedirectPlan`].
    pub fn plan(&self, req: &EnvRedirectRequest) -> Result<EnvRedirectPlan, ActionError> {
        let clean_var = validate_env_var_name(&req.env_var)?;
        let (canon_target, clean_target) =
            validate_env_redirect_target(&req.target_dir, &self.guard)?;
        let previous_value = self.store.get_value(&clean_var)?;
        let target_exists = clean_target.exists();

        let (source_dir, source_bytes, expected_reclaimed_bytes) = match req.migration_mode {
            EnvMigrationMode::RedirectOnly => (None, 0, 0),
            EnvMigrationMode::CopyAndKeepSource | EnvMigrationMode::MoveToTarget => {
                let src = req
                    .source_dir
                    .as_deref()
                    .ok_or_else(|| ActionError::InvalidPath {
                        path: String::new(),
                        reason: format!(
                            "migration_mode {:?} requires a non-empty source_dir",
                            req.migration_mode
                        ),
                    })?;
                let (canon_src, clean_src) = self.validate_source_for_migration(
                    src,
                    &canon_target,
                    req.migration_mode == EnvMigrationMode::MoveToTarget,
                )?;
                let _ = canon_src;
                ensure_migration_target_available(&clean_target)?;

                // Dry-run preflight MUST NOT hash every byte of a multi-GB source tree; inspect
                // metadata only (still rejecting nested reparse points) and defer SHA-256 to apply.
                let (src_bytes, logical_bytes) = measure_dir_no_reparse(&clean_src)?;
                let copy_budget = src_bytes.max(logical_bytes);

                // Both `CopyAndKeepSource` and `MoveToTarget` perform a full verified copy BEFORE
                // deleting source (even on the same drive), so target volume must always have
                // sufficient free space for the copy + safety margin.
                self.ensure_target_free_space(&clean_target, copy_budget)?;

                if req.migration_mode == EnvMigrationMode::MoveToTarget {
                    let lock_report = self
                        .lock_inspector
                        .inspect_path(&clean_src, &self.lock_options)?;
                    lock_report.ensure_unlocked()?;
                }

                let reclaimed = if req.migration_mode == EnvMigrationMode::MoveToTarget
                    && !paths_on_same_drive(&clean_src, &clean_target)
                {
                    src_bytes
                } else {
                    0
                };
                (Some(clean_src), src_bytes, reclaimed)
            }
        };

        Ok(EnvRedirectPlan {
            env_var: clean_var,
            target_dir: clean_target,
            previous_value,
            migration_mode: req.migration_mode,
            source_dir,
            source_bytes,
            expected_reclaimed_bytes,
            target_exists,
            will_broadcast_setting_change: true,
        })
    }

    /// Executes the validated `HKCU\Environment` redirect (plus optional SHA-256 verified data
    /// migration) and records an immutable [`AuditActionType::EnvRedirect`] entry.
    pub fn apply(
        &self,
        req: &EnvRedirectRequest,
        audit: Option<&mut AuditLogStore>,
    ) -> Result<EnvRedirectReport, ActionError> {
        self.apply_with_broadcast(req, audit, true)
    }

    /// Executes the validated `HKCU\Environment` redirect while allowing batch callers to defer
    /// `WM_SETTINGCHANGE` broadcast until all items complete (Spec 06 §4.3).
    pub fn apply_with_broadcast(
        &self,
        req: &EnvRedirectRequest,
        audit: Option<&mut AuditLogStore>,
        broadcast: bool,
    ) -> Result<EnvRedirectReport, ActionError> {
        let plan = match self.plan(req) {
            Ok(p) => p,
            Err(err) => {
                if let Some(store) = audit {
                    let target = format!("{}={}", req.env_var.trim(), req.target_dir.display());
                    let _ = store.append(&NewAuditLog::failure(
                        AuditActionType::EnvRedirect,
                        target,
                        format!("env redirect blocked during preflight: {err}"),
                    ));
                }
                return Err(err);
            }
        };

        let result = self.execute_plan(&plan, req.create_target_dir, broadcast);
        let target_label = format!(
            "{}={}",
            plan.env_var,
            normalize_display_path(&plan.target_dir)
        );

        match result {
            Ok(report) => {
                if let Some(store) = audit {
                    let detail = format!(
                        "mode={:?} prev={:?} migrated_files={} migrated_bytes={} source_removed={} broadcast_ok={}",
                        report.migration_mode,
                        report.previous_value.as_ref().map(|v| v.value.as_str()),
                        report.migrated_files,
                        report.migrated_bytes,
                        report.source_removed,
                        report.broadcast.delivered
                    );
                    let _ = store.append(&NewAuditLog::success(
                        AuditActionType::EnvRedirect,
                        target_label,
                        detail,
                        report.reclaimed_bytes,
                    ));
                }
                Ok(report)
            }
            Err(err) => {
                if let Some(store) = audit {
                    let _ = store.append(&NewAuditLog::failure(
                        AuditActionType::EnvRedirect,
                        target_label,
                        format!("env redirect failed: {err}"),
                    ));
                }
                Err(err)
            }
        }
    }

    /// Sends a single `WM_SETTINGCHANGE("Environment")` broadcast (used after batch env writes).
    pub fn broadcast_environment_change(&self) -> Result<EnvBroadcastResult, ActionError> {
        self.broadcaster.broadcast_environment_change()
    }

    /// Reverts `env_var` back to `previous_value` (or deletes it if `previous_value` is `None`),
    /// broadcasts `WM_SETTINGCHANGE("Environment")`, and logs to `audit_logs`.
    pub fn revert(
        &self,
        env_var: &str,
        previous_value: Option<&EnvRegistryValue>,
        audit: Option<&mut AuditLogStore>,
    ) -> Result<EnvRevertReport, ActionError> {
        let clean_var = validate_env_var_name(env_var)?;

        let deleted_value = match previous_value {
            Some(prev) => {
                self.store.set_value(&clean_var, prev)?;
                false
            }
            None => self.store.delete_value(&clean_var)?,
        };

        let broadcast = self.broadcaster.broadcast_environment_change()?;
        let report = EnvRevertReport {
            env_var: clean_var.clone(),
            restored_value: previous_value.cloned(),
            deleted_value,
            broadcast,
        };

        if let Some(store) = audit {
            let detail = match previous_value {
                Some(v) => format!("reverted {} to '{}'", clean_var, v.value),
                None => format!("removed {} (deleted={})", clean_var, deleted_value),
            };
            let _ = store.append(&NewAuditLog::success(
                AuditActionType::EnvRedirect,
                clean_var,
                detail,
                0,
            ));
        }

        Ok(report)
    }

    fn execute_plan(
        &self,
        plan: &EnvRedirectPlan,
        create_target_dir: bool,
        do_broadcast: bool,
    ) -> Result<EnvRedirectReport, ActionError> {
        let mut warnings = Vec::new();
        let mut migrated_files = 0u64;
        let mut migrated_bytes = 0u64;
        let mut sha256_root = None;
        let mut source_removed = false;

        // Track whether we created target_dir (or if it was a pre-existing empty directory) so we
        // can roll back cleanly on copy/verify/registry failure without leaving partial copies.
        // Use `symlink_metadata` so a dangling symlink is treated as existing/occupied rather than absent.
        let target_existed_before = match fs::symlink_metadata(&plan.target_dir) {
            Ok(_) => true,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => false,
            Err(err) => return Err(ActionError::Io(err)),
        };
        let target_was_preexisting_empty = target_existed_before
            && fs::read_dir(&plan.target_dir)
                .ok()
                .is_some_and(|mut it| it.next().is_none());

        let cleanup_target_on_failure = |target_dir: &Path| {
            if !target_existed_before {
                let _ = remove_path_cleanly(target_dir);
            } else if target_was_preexisting_empty {
                if let Ok(entries) = fs::read_dir(target_dir) {
                    for entry in entries.flatten() {
                        let _ = remove_path_cleanly(&entry.path());
                    }
                }
            }
        };

        match plan.migration_mode {
            EnvMigrationMode::RedirectOnly => {
                if create_target_dir {
                    fs::create_dir_all(&plan.target_dir)?;
                }
            }
            EnvMigrationMode::CopyAndKeepSource | EnvMigrationMode::MoveToTarget => {
                let src = plan
                    .source_dir
                    .as_deref()
                    .ok_or_else(|| ActionError::InvalidPath {
                        path: String::new(),
                        reason: "missing source_dir in migration plan".to_string(),
                    })?;

                if plan.migration_mode == EnvMigrationMode::MoveToTarget {
                    let lock_report = self.lock_inspector.inspect_path(src, &self.lock_options)?;
                    lock_report.ensure_unlocked()?;
                }

                let src_manifest = compute_sha256_tree(src)?;
                if let Err(err) = copy_dir_no_reparse(src, &plan.target_dir) {
                    cleanup_target_on_failure(&plan.target_dir);
                    return Err(err);
                }
                let dst_manifest = match compute_sha256_tree(&plan.target_dir) {
                    Ok(m) => m,
                    Err(err) => {
                        cleanup_target_on_failure(&plan.target_dir);
                        return Err(err);
                    }
                };
                if let Err(err) =
                    verify_sha256_trees(src, &plan.target_dir, &src_manifest, &dst_manifest)
                {
                    cleanup_target_on_failure(&plan.target_dir);
                    return Err(err);
                }

                migrated_files = src_manifest.file_count;
                migrated_bytes = src_manifest.physical_bytes;
                sha256_root = Some(src_manifest.sha256_root);
            }
        }

        // Write HKCU\Environment BEFORE removing source_dir so registry failure never loses data.
        let display_target = normalize_display_path(&plan.target_dir);
        let new_val = EnvRegistryValue::sz(display_target);
        if let Err(err) = self.store.set_value(&plan.env_var, &new_val) {
            if plan.migration_mode != EnvMigrationMode::RedirectOnly {
                cleanup_target_on_failure(&plan.target_dir);
            }
            return Err(err);
        }

        let broadcast = if do_broadcast {
            let res = self.broadcaster.broadcast_environment_change()?;
            if let Some(ref w) = res.warning {
                warnings.push(w.clone());
            }
            res
        } else {
            EnvBroadcastResult {
                delivered: false,
                warning: None,
            }
        };

        let mut reclaimed_bytes = 0u64;
        if plan.migration_mode == EnvMigrationMode::MoveToTarget {
            if let Some(src) = plan.source_dir.as_deref() {
                // Rename `src` to a unique sibling temp directory atomically before recursive
                // removal so a late lock error can NEVER leave a half-deleted directory at `src`,
                // and a previous leftover sibling never blocks retries.
                static ENV_DELETING_SIBLING_SEQ: AtomicU64 = AtomicU64::new(1);
                let deleting_sibling = src.parent().and_then(|parent| {
                    src.file_name().and_then(|n| n.to_str()).map(|leaf| {
                        let seq = ENV_DELETING_SIBLING_SEQ.fetch_add(1, Ordering::Relaxed);
                        parent.join(format!(
                            "{leaf}.diskpulse_env_deleting_{}_{}_{}",
                            std::process::id(),
                            current_epoch_ms(),
                            seq
                        ))
                    })
                });
                match deleting_sibling {
                    Some(ref sib) => match fs::rename(src, sib) {
                        Ok(()) => {
                            // REV-R1-036: Re-verify `sib` SHA-256 AFTER atomic rename off `src`
                            // before deleting so any concurrent writes made during multi-GB copy
                            // are preserved instead of permanently destroyed.
                            let expected_hash = sha256_root.as_deref();
                            let sib_matches = match (expected_hash, compute_sha256_tree(sib)) {
                                (Some(exp), Ok(sib_manifest)) => sib_manifest.sha256_root == exp,
                                _ => false,
                            };
                            if !sib_matches {
                                warnings.push(format!(
                                    "环境变量已切换且目标数据校验完成，但在复制期间源目录检测到新增或变更写入，已完整保留旧目录快照 '{}'（不执行删除，暂不计入释放空间）以防止新写入丢失。",
                                    sib.display()
                                ));
                            } else {
                                match remove_path_cleanly(sib) {
                                    Ok(()) => {
                                        source_removed = true;
                                        if !paths_on_same_drive(src, &plan.target_dir) {
                                            reclaimed_bytes = migrated_bytes;
                                        }
                                    }
                                    Err(err) => {
                                        warnings.push(format!(
                                            "环境变量已切换且目标数据校验完成，但清理暂存旧目录 '{}' 未完全成功（已保留目标副本，暂不计入释放空间）：{err}",
                                            sib.display()
                                        ));
                                    }
                                }
                            }
                        }
                        Err(err) => {
                            // Never fall back to in-place recursive deletion of `src`!
                            warnings.push(format!(
                                "环境变量已切换且目标数据校验完成，但旧源目录 '{}' 无法原子改名（可能仍被进程占用），已保留原目录完整不执行原地半删：{err}",
                                src.display()
                            ));
                        }
                    },
                    None => {
                        warnings.push(format!(
                            "环境变量已切换且目标数据校验完成，但无法为 '{}' 构造同级暂存删除路径，已保留原目录完整不执行原地半删。",
                            src.display()
                        ));
                    }
                }
            }
        }

        Ok(EnvRedirectReport {
            env_var: plan.env_var.clone(),
            target_dir: plan.target_dir.clone(),
            previous_value: plan.previous_value.clone(),
            migration_mode: plan.migration_mode,
            migrated_files,
            migrated_bytes,
            sha256_root,
            reclaimed_bytes,
            source_removed,
            broadcast,
            warnings,
        })
    }

    fn validate_source_for_migration(
        &self,
        source: &Path,
        canon_target: &str,
        _will_delete_source: bool,
    ) -> Result<(String, PathBuf), ActionError> {
        let raw = source.to_str().ok_or_else(|| ActionError::InvalidPath {
            path: source.display().to_string(),
            reason: "source path is not valid UTF-8".to_string(),
        })?;
        // REV-R1-036: Enforce `PathGuard` AND UNC rejection across ALL migration modes
        // (including `CopyAndKeepSource`) so UNC shares or OS core directories (`C:\Windows\System32`)
        // can never be copied as migration sources.
        let canon_src = self.guard.ensure_delete_allowed_on_disk(source)?;
        if canon_src.starts_with(r"\\") {
            return Err(ActionError::InvalidPath {
                path: raw.to_string(),
                reason: "UNC network paths are not permitted as env_redirect migration sources"
                    .to_string(),
            });
        }

        if canon_src == canon_target
            || is_exact_or_under(canon_target, &canon_src)
            || is_exact_or_under(&canon_src, canon_target)
        {
            return Err(ActionError::InvalidPath {
                path: raw.to_string(),
                reason:
                    "source_dir and target_dir must not be identical or nested inside each other"
                        .to_string(),
            });
        }

        let meta = fs::symlink_metadata(source).map_err(|err| {
            if err.kind() == std::io::ErrorKind::NotFound {
                ActionError::PathNotFound {
                    path: source.to_path_buf(),
                }
            } else {
                ActionError::Io(err)
            }
        })?;

        if is_metadata_reparse_point(&meta) {
            return Err(ActionError::InvalidPath {
                path: raw.to_string(),
                reason:
                    "source_dir is a reparse point (Junction or symlink) and cannot be migrated"
                        .to_string(),
            });
        }
        if !meta.is_dir() {
            return Err(ActionError::InvalidPath {
                path: raw.to_string(),
                reason: "source_dir must be an existing directory".to_string(),
            });
        }

        Ok((canon_src, PathBuf::from(normalize_display_path(source))))
    }

    fn ensure_target_free_space(
        &self,
        target_dir: &Path,
        source_bytes: u64,
    ) -> Result<(), ActionError> {
        let required = source_bytes
            .saturating_mul(100u64.saturating_add(self.free_space_margin_percent))
            .div_ceil(100);
        if required == 0 {
            return Ok(());
        }
        let available = self.volume_probe.available_space(target_dir)?;
        if available <= required {
            return Err(ActionError::InsufficientSpace {
                path: target_dir.to_path_buf(),
                required_bytes: required.saturating_add(1),
                available_bytes: available,
            });
        }
        Ok(())
    }
}

/// Validates a Windows environment variable name (`^[A-Za-z_][A-Za-z0-9_]{0,127}$`) and rejects
/// hardcoded protected OS/profile/security variables (see [`PROTECTED_ENV_VARS`]).
pub fn validate_env_var_name(raw: &str) -> Result<String, ActionError> {
    let trimmed = raw.trim();
    let bytes = trimmed.as_bytes();
    if bytes.is_empty() || bytes.len() > MAX_ENV_VAR_NAME_LEN {
        return Err(ActionError::InvalidEnvVar {
            name: raw.to_string(),
            reason: format!(
                "variable name length must be 1..={MAX_ENV_VAR_NAME_LEN}, got {}",
                bytes.len()
            ),
        });
    }
    if !(bytes[0].is_ascii_alphabetic() || bytes[0] == b'_')
        || !bytes
            .iter()
            .all(|&b| b.is_ascii_alphanumeric() || b == b'_')
    {
        return Err(ActionError::InvalidEnvVar {
            name: raw.to_string(),
            reason: "variable name must match ^[A-Za-z_][A-Za-z0-9_]*$".to_string(),
        });
    }

    let upper = trimmed.to_ascii_uppercase();
    if is_protected_env_var(&upper) {
        return Err(ActionError::ProtectedEnvVar {
            name: trimmed.to_string(),
            reason: "modifying core Windows system, PATH, or user profile variables via EnvRedirector is strictly forbidden".to_string(),
        });
    }

    Ok(trimmed.to_string())
}

/// Returns `true` if `name` (case-insensitive) belongs to [`PROTECTED_ENV_VARS`].
pub fn is_protected_env_var(name: &str) -> bool {
    let upper = name.trim().to_ascii_uppercase();
    PROTECTED_ENV_VARS.iter().any(|&p| p == upper)
}

/// Composes a validated absolute redirect target path from a rule's `default_subdir` and user's
/// chosen destination drive (e.g. `"D:"` + `"DevCache\\uv"` -> `D:\DevCache\uv`).
pub fn resolve_env_redirect_target(
    target_drive: &str,
    default_subdir: &str,
) -> Result<PathBuf, ActionError> {
    let drive = validate_drive_letter(target_drive, "env_redirect", "target_drive")?;
    let trimmed = default_subdir.trim();
    if trimmed.is_empty()
        || trimmed.starts_with('\\')
        || trimmed.starts_with('/')
        || trimmed.contains(':')
        || trimmed.contains('%')
    {
        return Err(ActionError::InvalidPath {
            path: default_subdir.to_string(),
            reason: "default_subdir must be a safe relative directory without drive root, leading slash, or '%'".to_string(),
        });
    }
    let normalized = trimmed.replace('/', "\\");
    let mut joined = PathBuf::from(format!(r"{drive}\"));
    for seg in normalized.split('\\') {
        if seg.is_empty()
            || seg == "."
            || seg == ".."
            || seg
                .chars()
                .any(|c| c.is_control() || matches!(c, '<' | '>' | '"' | '|' | '?' | '*'))
        {
            return Err(ActionError::InvalidPath {
                path: default_subdir.to_string(),
                reason: format!("invalid relative subdirectory segment '{seg}'"),
            });
        }
        joined.push(seg);
    }
    Ok(joined)
}

/// Validates a concrete `HKCU\Environment` redirect destination path against [`PathGuard`].
pub fn validate_env_redirect_target(
    target_dir: &Path,
    guard: &PathGuard,
) -> Result<(String, PathBuf), ActionError> {
    let raw = target_dir
        .to_str()
        .ok_or_else(|| ActionError::InvalidPath {
            path: target_dir.display().to_string(),
            reason: "target_dir is not valid UTF-8".to_string(),
        })?;
    if raw.contains('%') {
        return Err(ActionError::InvalidPath {
            path: raw.to_string(),
            reason: "target_dir must be a concrete expanded path without '%' placeholders"
                .to_string(),
        });
    }
    let canonical = guard.ensure_junction_allowed(raw)?;
    if canonical.starts_with(r"\\") {
        return Err(ActionError::InvalidPath {
            path: raw.to_string(),
            reason: "environment redirect target must be a local drive path, not a UNC share"
                .to_string(),
        });
    }
    // Check nearest existing ancestor on disk so symlinks pointing into blacklisted trees or UNC shares fail closed.
    if let Some(resolved) = resolve_nearest_existing_ancestor(target_dir)? {
        if let Some(resolved_str) = resolved.to_str() {
            let resolved_canonical = guard.ensure_junction_allowed(resolved_str)?;
            if resolved_canonical.starts_with(r"\\") {
                return Err(ActionError::InvalidPath {
                    path: raw.to_string(),
                    reason:
                        "environment redirect target resolves to a UNC share, which is forbidden"
                            .to_string(),
                });
            }
        }
    }
    Ok((canonical, PathBuf::from(normalize_display_path(target_dir))))
}

fn resolve_nearest_existing_ancestor(path: &Path) -> Result<Option<PathBuf>, ActionError> {
    resolve_real_path_if_exists(path)
}

fn measure_dir_no_reparse(dir: &Path) -> Result<(u64, u64), ActionError> {
    let mut physical_total = 0u64;
    let mut logical_total = 0u64;
    let mut stack = vec![dir.to_path_buf()];
    while let Some(cur) = stack.pop() {
        for entry_res in fs::read_dir(&cur)? {
            let entry = entry_res?;
            let path = entry.path();
            let meta = fs::symlink_metadata(&path)?;
            if !is_reparse_entry_allowed(&path, &meta, ReparseOperation::MigrationCopyAndHash) {
                return Err(ActionError::InvalidPath {
                    path: path.display().to_string(),
                    reason:
                        "encountered nested reparse point during environment redirect preflight"
                            .to_string(),
                });
            }
            if meta.is_file() {
                logical_total = logical_total.saturating_add(meta.len());
                physical_total =
                    physical_total.saturating_add(physical_file_size(&path, meta.len()));
            } else if meta.is_dir() {
                stack.push(path);
            }
        }
    }
    Ok((physical_total, logical_total))
}

fn ensure_migration_target_available(target_dir: &Path) -> Result<(), ActionError> {
    let meta = match fs::symlink_metadata(target_dir) {
        Ok(m) => m,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(err) => return Err(ActionError::Io(err)),
    };
    if is_metadata_reparse_point(&meta) || !meta.is_dir() {
        return Err(ActionError::EnvRedirectTargetOccupied {
            path: target_dir.to_path_buf(),
        });
    }
    let mut entries = fs::read_dir(target_dir)?;
    if entries.next().transpose()?.is_some() {
        return Err(ActionError::EnvRedirectTargetOccupied {
            path: target_dir.to_path_buf(),
        });
    }
    Ok(())
}

fn copy_dir_no_reparse(src_dir: &Path, dst_dir: &Path) -> Result<(), ActionError> {
    fs::create_dir_all(dst_dir)?;
    for entry_res in fs::read_dir(src_dir)? {
        let entry = entry_res?;
        let src_entry = entry.path();
        let meta = fs::symlink_metadata(&src_entry)?;
        if !is_reparse_entry_allowed(&src_entry, &meta, ReparseOperation::MigrationCopyAndHash) {
            return Err(ActionError::InvalidPath {
                path: src_entry.display().to_string(),
                reason: "encountered nested reparse point during environment redirect migration"
                    .to_string(),
            });
        }
        let dst_entry = dst_dir.join(entry.file_name());
        if meta.is_file() {
            fs::copy(&src_entry, &dst_entry)?;
        } else if meta.is_dir() {
            copy_dir_no_reparse(&src_entry, &dst_entry)?;
        }
    }
    Ok(())
}

#[cfg(windows)]
mod win_env_reg {
    use windows::core::PCWSTR;
    use windows::Win32::Foundation::{
        ERROR_FILE_NOT_FOUND, ERROR_MORE_DATA, ERROR_SUCCESS, LPARAM, WPARAM,
    };
    use windows::Win32::System::Registry::{
        RegCloseKey, RegCreateKeyExW, RegDeleteValueW, RegOpenKeyExW, RegQueryValueExW,
        RegSetValueExW, HKEY, HKEY_CURRENT_USER, HKEY_USERS, KEY_QUERY_VALUE, KEY_SET_VALUE,
        REG_EXPAND_SZ, REG_OPTION_NON_VOLATILE, REG_SAM_FLAGS, REG_SZ, REG_VALUE_TYPE,
    };
    use windows::Win32::UI::WindowsAndMessaging::{
        SendMessageTimeoutW, HWND_BROADCAST, SMTO_ABORTIFHUNG, WM_SETTINGCHANGE,
    };

    use super::{EnvBroadcastResult, EnvRegistryScope, EnvRegistryValue, EnvRegistryValueType};
    use crate::error::ActionError;

    struct OwnedHkey(HKEY);

    impl Drop for OwnedHkey {
        fn drop(&mut self) {
            unsafe {
                let _ = RegCloseKey(self.0);
            }
        }
    }

    fn scope_root_and_subkey(scope: &EnvRegistryScope) -> (HKEY, String) {
        match scope {
            EnvRegistryScope::CurrentUser => (HKEY_CURRENT_USER, "Environment".to_string()),
            EnvRegistryScope::UserSid { sid } => (HKEY_USERS, format!(r"{sid}\Environment")),
            EnvRegistryScope::CurrentUserSubkey { subkey } => (HKEY_CURRENT_USER, subkey.clone()),
        }
    }

    fn encode_wide_nul(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    fn open_key(
        scope: &EnvRegistryScope,
        sam: REG_SAM_FLAGS,
        create: bool,
        var_name: &str,
    ) -> Result<Option<OwnedHkey>, ActionError> {
        let (root, subkey) = scope_root_and_subkey(scope);
        let subkey_w = encode_wide_nul(&subkey);
        let mut hkey = HKEY::default();

        let status = if create {
            unsafe {
                RegCreateKeyExW(
                    root,
                    PCWSTR(subkey_w.as_ptr()),
                    None,
                    PCWSTR::null(),
                    REG_OPTION_NON_VOLATILE,
                    sam,
                    None,
                    &mut hkey,
                    None,
                )
            }
        } else {
            unsafe { RegOpenKeyExW(root, PCWSTR(subkey_w.as_ptr()), None, sam, &mut hkey) }
        };

        if status == ERROR_FILE_NOT_FOUND && !create {
            return Ok(None);
        }
        if status != ERROR_SUCCESS {
            return Err(ActionError::EnvRegistryFailed {
                operation: if create { "create_key" } else { "open_key" },
                var_name: var_name.to_string(),
                win32_code: Some(status.0),
                message: format!("failed to access registry subkey '{subkey}'"),
            });
        }
        Ok(Some(OwnedHkey(hkey)))
    }

    pub(super) fn get_value(
        scope: &EnvRegistryScope,
        var_name: &str,
    ) -> Result<Option<EnvRegistryValue>, ActionError> {
        let Some(key) = open_key(scope, KEY_QUERY_VALUE, false, var_name)? else {
            return Ok(None);
        };
        let name_w = encode_wide_nul(var_name);
        let mut reg_type = REG_VALUE_TYPE(0);
        let mut byte_len: u32 = 0;

        let first = unsafe {
            RegQueryValueExW(
                key.0,
                PCWSTR(name_w.as_ptr()),
                None,
                Some(&mut reg_type),
                None,
                Some(&mut byte_len),
            )
        };
        if first == ERROR_FILE_NOT_FOUND {
            return Ok(None);
        }
        if first != ERROR_SUCCESS && first != ERROR_MORE_DATA {
            return Err(ActionError::EnvRegistryFailed {
                operation: "query_value_size",
                var_name: var_name.to_string(),
                win32_code: Some(first.0),
                message: "RegQueryValueExW failed while querying value length".to_string(),
            });
        }

        let parse_reg_value_type =
            |ty: REG_VALUE_TYPE| -> Result<EnvRegistryValueType, ActionError> {
                match ty {
                    REG_SZ => Ok(EnvRegistryValueType::Sz),
                    REG_EXPAND_SZ => Ok(EnvRegistryValueType::ExpandSz),
                    other => Err(ActionError::EnvRegistryFailed {
                        operation: "query_value_type",
                        var_name: var_name.to_string(),
                        win32_code: None,
                        message: format!(
                            "unsupported registry value type {} (expected REG_SZ or REG_EXPAND_SZ)",
                            other.0
                        ),
                    }),
                }
            };
        let _initial_type = parse_reg_value_type(reg_type)?;

        let mut buf = vec![0u8; byte_len as usize];
        let mut attempts = 0usize;
        loop {
            let status = unsafe {
                RegQueryValueExW(
                    key.0,
                    PCWSTR(name_w.as_ptr()),
                    None,
                    Some(&mut reg_type),
                    Some(buf.as_mut_ptr()),
                    Some(&mut byte_len),
                )
            };
            if status == ERROR_SUCCESS {
                break;
            }
            if status == windows::Win32::Foundation::ERROR_MORE_DATA && attempts < 6 {
                attempts += 1;
                buf.resize(byte_len as usize, 0);
                continue;
            }
            return Err(ActionError::EnvRegistryFailed {
                operation: "query_value_data",
                var_name: var_name.to_string(),
                win32_code: Some(status.0),
                message: "RegQueryValueExW failed while reading value data".to_string(),
            });
        }

        // REV-R1-041: Re-validate final `reg_type` observed on the successful read in case the
        // value type changed concurrently between size probe and data read.
        let value_type = parse_reg_value_type(reg_type)?;

        buf.truncate(byte_len as usize);
        let u16_units: Vec<u16> = buf
            .as_chunks::<2>()
            .0
            .iter()
            .map(|c| u16::from_le_bytes(*c))
            .collect();
        let trimmed_len = u16_units
            .iter()
            .position(|&c| c == 0)
            .unwrap_or(u16_units.len());
        let decoded = String::from_utf16_lossy(&u16_units[..trimmed_len]);

        Ok(Some(EnvRegistryValue {
            value: decoded,
            value_type,
        }))
    }

    pub(super) fn set_value(
        scope: &EnvRegistryScope,
        var_name: &str,
        value: &EnvRegistryValue,
    ) -> Result<(), ActionError> {
        let key = open_key(scope, KEY_SET_VALUE, true, var_name)?.ok_or_else(|| {
            ActionError::EnvRegistryFailed {
                operation: "create_key",
                var_name: var_name.to_string(),
                win32_code: None,
                message: "registry key unexpectedly absent after RegCreateKeyExW".to_string(),
            }
        })?;
        let name_w = encode_wide_nul(var_name);
        let value_w = encode_wide_nul(&value.value);
        let mut bytes = Vec::with_capacity(value_w.len() * 2);
        for unit in value_w {
            bytes.extend_from_slice(&unit.to_le_bytes());
        }
        let reg_type = match value.value_type {
            EnvRegistryValueType::Sz => REG_SZ,
            EnvRegistryValueType::ExpandSz => REG_EXPAND_SZ,
        };

        let status =
            unsafe { RegSetValueExW(key.0, PCWSTR(name_w.as_ptr()), None, reg_type, Some(&bytes)) };
        if status != ERROR_SUCCESS {
            return Err(ActionError::EnvRegistryFailed {
                operation: "set_value",
                var_name: var_name.to_string(),
                win32_code: Some(status.0),
                message: "RegSetValueExW failed".to_string(),
            });
        }
        Ok(())
    }

    pub(super) fn delete_value(
        scope: &EnvRegistryScope,
        var_name: &str,
    ) -> Result<bool, ActionError> {
        let Some(key) = open_key(scope, KEY_SET_VALUE, false, var_name)? else {
            return Ok(false);
        };
        let name_w = encode_wide_nul(var_name);
        let status = unsafe { RegDeleteValueW(key.0, PCWSTR(name_w.as_ptr())) };
        if status == ERROR_FILE_NOT_FOUND {
            return Ok(false);
        }
        if status != ERROR_SUCCESS {
            return Err(ActionError::EnvRegistryFailed {
                operation: "delete_value",
                var_name: var_name.to_string(),
                win32_code: Some(status.0),
                message: "RegDeleteValueW failed".to_string(),
            });
        }
        Ok(true)
    }

    pub(super) fn broadcast_setting_change(timeout_ms: u32) -> EnvBroadcastResult {
        let env_w = encode_wide_nul("Environment");
        let mut result: usize = 0;
        let lres = unsafe {
            SendMessageTimeoutW(
                HWND_BROADCAST,
                WM_SETTINGCHANGE,
                WPARAM(0),
                LPARAM(env_w.as_ptr() as isize),
                SMTO_ABORTIFHUNG,
                timeout_ms,
                Some(&mut result),
            )
        };
        if lres.0 == 0 {
            EnvBroadcastResult {
                delivered: false,
                warning: Some(
                    "WM_SETTINGCHANGE broadcast timed out on at least one desktop window; open a new terminal to pick up the updated variable".to_string(),
                ),
            }
        } else {
            EnvBroadcastResult {
                delivered: true,
                warning: None,
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn env_var_validation_allows_dev_vars_and_blocks_protected_vars() {
        for ok_var in [
            "UV_CACHE_DIR",
            "OLLAMA_MODELS",
            "HF_HOME",
            "PIP_CACHE_DIR",
            "CARGO_HOME",
            "PLAYWRIGHT_BROWSERS_PATH",
        ] {
            assert_eq!(validate_env_var_name(ok_var).unwrap(), ok_var);
        }

        for protected in [
            "PATH",
            "path",
            "SystemRoot",
            "USERPROFILE",
            "LOCALAPPDATA",
            "COMSPEC",
            "TEMP",
            "OneDrive",
        ] {
            let err = validate_env_var_name(protected).unwrap_err();
            assert_eq!(err.code(), "protected_env_var");
        }

        for invalid in ["", "1BAD", "A=B", "UV CACHE", "A;B"] {
            let err = validate_env_var_name(invalid).unwrap_err();
            assert_eq!(err.code(), "invalid_env_var");
        }
    }

    #[test]
    fn resolve_env_redirect_target_validates_drive_and_subdir() {
        assert_eq!(
            resolve_env_redirect_target("d:", r"DevCache\uv").unwrap(),
            PathBuf::from(r"D:\DevCache\uv")
        );
        assert_eq!(
            resolve_env_redirect_target("E:", "AIModels/Ollama").unwrap(),
            PathBuf::from(r"E:\AIModels\Ollama")
        );
        assert!(resolve_env_redirect_target("D:\\", r"DevCache\uv").is_err());
        assert!(resolve_env_redirect_target("D:", r"..\escape").is_err());
        assert!(resolve_env_redirect_target("D:", r"C:\absolute").is_err());
        assert!(resolve_env_redirect_target("D:", r"%USERPROFILE%\uv").is_err());
    }

    #[cfg(windows)]
    #[test]
    fn move_to_target_preserves_intact_source_when_atomic_rename_fails() {
        use std::os::windows::fs::OpenOptionsExt;

        let pid = std::process::id();
        let base = std::env::temp_dir().join(format!("diskpulse-env-p1-rename-{pid}"));
        let _ = remove_path_cleanly(&base);
        let src = base.join("src_cache");
        let dst = base.join("dst_cache");
        fs::create_dir_all(&src).unwrap();
        fs::write(src.join("a_removable.bin"), b"keep-me-intact").unwrap();
        fs::write(src.join("z_locked.bin"), b"blocks-dir-rename").unwrap();

        // Hold an open handle WITHOUT FILE_SHARE_DELETE on a file inside `src` so `fs::rename(src, sib)`
        // fails on Windows while MockLockInspector simulates a late lock appearing after preflight.
        let held_lock = fs::OpenOptions::new()
            .read(true)
            .share_mode(0x0000_0001)
            .open(src.join("z_locked.bin"))
            .unwrap();

        let guard = PathGuard::from_current_process();
        let reg = MockEnvRegistryStore::default();
        let bc = MockEnvBroadcaster::default();
        let rm = crate::restart_manager::MockLockInspector::unlocked();
        let vol = crate::quarantine::MockVolumeProbe::new(vec![
            crate::quarantine::VolumeCandidate::fixed("C:", 50 * 1024 * 1024 * 1024),
            crate::quarantine::VolumeCandidate::fixed("D:", 50 * 1024 * 1024 * 1024),
        ]);
        let redir = EnvRedirector::new(guard, reg, bc, rm, vol);

        let req = EnvRedirectRequest::redirect_only("UV_CACHE_DIR", dst.clone())
            .with_migration(src.clone(), EnvMigrationMode::MoveToTarget);
        let report = redir.apply(&req, None).unwrap();

        assert!(
            !report.source_removed,
            "must not claim source was removed when rename failed"
        );
        assert_eq!(report.reclaimed_bytes, 0);
        assert!(
            report.warnings.iter().any(|w| w.contains("保留原目录完整")),
            "expected explicit warning about preserving intact source"
        );
        // Critical invariant: `a_removable.bin` MUST NOT have been deleted by an in-place fallback!
        assert!(
            src.join("a_removable.bin").is_file(),
            "source must stay intact, never half-deleted"
        );
        assert_eq!(
            fs::read(dst.join("a_removable.bin")).unwrap(),
            b"keep-me-intact"
        );

        drop(held_lock);
        let _ = remove_path_cleanly(&base);
    }
}
