//! Config-aware relocation engine for AI models, toolchains, and package managers
//! (`E5.3a`, Spec 09 §6).
//!
//! **Execution context invariant**: Config-aware probing, preflight, patching, migration, and
//! rollback MUST ONLY execute inside the normal-privilege real interactive user process
//! (`diskpulse.exe`), NEVER routed to Helper or Service.
//!
//! Covers all 18 V1.7 adapters (`Spec 09 §6.2`):
//! - AI model / inference caches: `cfg:ollama`, `cfg:huggingface`, `cfg:modelscope`, `cfg:torch`,
//!   `cfg:triton`, `cfg:lm_studio`, `cfg:jan`
//! - Toolchains & package managers: `cfg:uv`, `cfg:uv_python`, `cfg:pnpm`, `cfg:npm`, `cfg:pip`,
//!   `cfg:conda_pkgs`, `cfg:conda_envs`, `cfg:maven`, `cfg:go`, `cfg:gradle`, `cfg:cargo`
//!
//! Five hard guardrails (`Spec 09 §6.3`):
//! 1. **Bounded read (`<= 1 MiB`) & symlink rejection**: Application config files are strictly
//!    capped at [`MAX_CONFIG_FILE_BYTES`] (`1 MiB`) and rejected if they are symlinks/reparse
//!    points or resolve into protected/UNC locations.
//! 2. **Mandatory SHA-256 backup + atomic replacement**: Every modified config file is backed up
//!    to `<data_dir>/config_backups/<record_id>/<filename>.bak` with verified SHA-256 BEFORE
//!    writing a sibling `.diskpulse_tmp` and atomically replacing the target.
//! 3. **Protected system env var denylist**: All registry writes pass through
//!    [`validate_env_var_name`] enforcing [`crate::env_redirect::PROTECTED_ENV_VARS`].
//! 4. **Three migration modes**: [`EnvMigrationMode::RedirectOnly`],
//!    [`EnvMigrationMode::CopyAndKeepSource`], and [`EnvMigrationMode::MoveToTarget`] (with
//!    Restart Manager + named-process lock checks, SHA-256 verification, atomic-rename post-copy
//!    re-check, and honest cross-volume vs same-volume accounting).
//! 5. **Drift-aware one-click rollback**: Verifies current config/env hashes against
//!    `after_state_json` (refusing to silently clobber manual user edits unless
//!    `force_overwrite_modified` is confirmed), verifies `.bak` SHA-256 integrity, restores
//!    config files and `HKCU\Environment`, broadcasts `WM_SETTINGCHANGE`, and settles
//!    `relocation_records` + `audit_logs` atomically.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Component, Path, PathBuf};
use std::str::FromStr;
use std::sync::atomic::{AtomicU64, Ordering};

use core_protocol::{CancelToken, UserContext};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::env_redirect::{
    validate_env_redirect_target, validate_env_var_name, EnvBroadcastResult, EnvChangeBroadcaster,
    EnvMigrationMode, EnvRegistryStore, EnvRegistryValue, WindowsEnvBroadcaster,
    WindowsEnvRegistryStore,
};
use crate::error::ActionError;
use crate::guardrails::{
    canonicalize_action_path, is_exact_or_under, is_metadata_reparse_point,
    is_reparse_entry_allowed, resolve_real_path_if_exists, PathGuard, ReparseOperation,
};
use crate::quarantine::{
    current_epoch_ms, normalize_display_path, paths_on_same_drive, physical_file_size,
    remove_path_cleanly, VolumeProbe, WindowsVolumeProbe, DEFAULT_FREE_SPACE_MARGIN_PERCENT,
};
use crate::relocation_ledger::{
    generate_relocation_record_id, NewRelocationRecord, RelocationCompletion, RelocationKind,
    RelocationLedgerStore, RelocationRecord, RelocationStatus,
};
use crate::restart_manager::{
    LockCheckOptions, LockInspector, LockingAppType, LockingProcess, WindowsRestartManager,
};
use crate::ActionProgress;

/// Hard read size limit (`1 MiB`) for any application config file (Spec 09 §6.3 item 1).
pub const MAX_CONFIG_FILE_BYTES: u64 = 1024 * 1024;

/// Subdirectory inside `<data_dir>` storing verified `.bak` config backups (`<data_dir>/config_backups/<record_id>/`).
pub const CONFIG_BACKUPS_SUBDIR: &str = "config_backups";

/// Mandatory confirmation key for relocating `CARGO_HOME` due to `%CARGO_HOME%\bin` PATH impact.
pub const CONFIRM_CARGO_HOME_PATH_IMPACT: &str = "confirm_cargo_home_path_impact";

/// Confirmation key for rolling back a relocation when the user manually edited the config/env after apply.
pub const CONFIRM_CONFIG_ROLLBACK_MODIFIED: &str = "confirm_config_rollback_modified";

/// Required free-space safety margin percentage (`> max(logical, physical) * 1.1`).
pub const CONFIG_RELOCATE_FREE_SPACE_MARGIN_PERCENT: u64 = DEFAULT_FREE_SPACE_MARGIN_PERCENT;

const STREAM_BUFFER_BYTES: usize = 64 * 1024;
static ATOMIC_TMP_SEQ: AtomicU64 = AtomicU64::new(1);
static DELETING_SIBLING_SEQ: AtomicU64 = AtomicU64::new(1);

const fn default_true() -> bool {
    true
}

/// Canonical identifier for all 18 V1.7 config-aware adapters (Spec 09 §6.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConfigAdapterId {
    Ollama,
    HuggingFace,
    ModelScope,
    Torch,
    Triton,
    Uv,
    UvPython,
    Pnpm,
    Npm,
    Pip,
    CondaPkgs,
    CondaEnvs,
    Maven,
    Go,
    Gradle,
    Cargo,
    LmStudio,
    Jan,
}

impl ConfigAdapterId {
    /// All 18 V1.7 adapters in deterministic display order.
    pub const ALL: [ConfigAdapterId; 18] = [
        Self::Ollama,
        Self::HuggingFace,
        Self::ModelScope,
        Self::Torch,
        Self::Triton,
        Self::LmStudio,
        Self::Jan,
        Self::Uv,
        Self::UvPython,
        Self::Pnpm,
        Self::Npm,
        Self::Pip,
        Self::CondaPkgs,
        Self::CondaEnvs,
        Self::Maven,
        Self::Go,
        Self::Gradle,
        Self::Cargo,
    ];

    /// Short snake_case slug (e.g. `"ollama"`, `"lm_studio"`).
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Ollama => "ollama",
            Self::HuggingFace => "huggingface",
            Self::ModelScope => "modelscope",
            Self::Torch => "torch",
            Self::Triton => "triton",
            Self::Uv => "uv",
            Self::UvPython => "uv_python",
            Self::Pnpm => "pnpm",
            Self::Npm => "npm",
            Self::Pip => "pip",
            Self::CondaPkgs => "conda_pkgs",
            Self::CondaEnvs => "conda_envs",
            Self::Maven => "maven",
            Self::Go => "go",
            Self::Gradle => "gradle",
            Self::Cargo => "cargo",
            Self::LmStudio => "lm_studio",
            Self::Jan => "jan",
        }
    }

    /// Canonical `relocation_records.adapter_id` (e.g. `"cfg:ollama"`, Spec 09 §3.2 & §6.2).
    pub const fn adapter_id(self) -> &'static str {
        match self {
            Self::Ollama => "cfg:ollama",
            Self::HuggingFace => "cfg:huggingface",
            Self::ModelScope => "cfg:modelscope",
            Self::Torch => "cfg:torch",
            Self::Triton => "cfg:triton",
            Self::Uv => "cfg:uv",
            Self::UvPython => "cfg:uv_python",
            Self::Pnpm => "cfg:pnpm",
            Self::Npm => "cfg:npm",
            Self::Pip => "cfg:pip",
            Self::CondaPkgs => "cfg:conda_pkgs",
            Self::CondaEnvs => "cfg:conda_envs",
            Self::Maven => "cfg:maven",
            Self::Go => "cfg:go",
            Self::Gradle => "cfg:gradle",
            Self::Cargo => "cfg:cargo",
            Self::LmStudio => "cfg:lm_studio",
            Self::Jan => "cfg:jan",
        }
    }

    /// User-facing display name.
    pub const fn display_name(self) -> &'static str {
        match self {
            Self::Ollama => "Ollama 本地大模型库",
            Self::HuggingFace => "Hugging Face Hub 模型缓存",
            Self::ModelScope => "魔搭 ModelScope 模型缓存",
            Self::Torch => "PyTorch Hub 模型与缓存",
            Self::Triton => "PyTorch Triton 编译缓存",
            Self::Uv => "uv / uvx Python 包缓存",
            Self::UvPython => "uv 托管 Python 解释器",
            Self::Pnpm => "pnpm 全局内容寻址包仓",
            Self::Npm => "npm 全局包缓存",
            Self::Pip => "pip Python 包缓存",
            Self::CondaPkgs => "Conda 包缓存 (pkgs)",
            Self::CondaEnvs => "Conda 虚拟环境 (envs)",
            Self::Maven => "Maven 本地构件仓库 (.m2)",
            Self::Go => "Go Module 依赖与构建缓存",
            Self::Gradle => "Gradle 构建与依赖目录",
            Self::Cargo => "Rust Cargo 主目录 (CARGO_HOME)",
            Self::LmStudio => "LM Studio 本地模型仓库",
            Self::Jan => "Jan 本地模型数据目录",
        }
    }

    /// Associated built-in YAML rule ID from `rules/ai.yaml` or `rules/dev.yaml`.
    pub const fn rule_id(self) -> &'static str {
        match self {
            Self::Ollama => "ai-ollama-models",
            Self::HuggingFace => "ai-huggingface-hub",
            Self::ModelScope => "ai-modelscope-cache",
            Self::Torch => "ai-torch-cache",
            Self::Triton => "ai-triton-inductor-cache",
            Self::Uv => "ai-uv-cache",
            Self::UvPython => "dev-uv-python",
            Self::Pnpm => "dev-pnpm-store",
            Self::Npm => "dev-npm-cache",
            Self::Pip => "dev-pip-cache",
            Self::CondaPkgs => "dev-conda-pkgs",
            Self::CondaEnvs => "dev-conda-envs",
            Self::Maven => "dev-maven-repo",
            Self::Go => "dev-go-mod-cache",
            Self::Gradle => "dev-gradle-cache",
            Self::Cargo => "dev-cargo-registry-cache",
            Self::LmStudio => "ai-lmstudio-models",
            Self::Jan => "ai-jan-models",
        }
    }

    /// Recommended relative target subdirectory on a secondary drive.
    pub const fn default_subdir(self) -> &'static str {
        match self {
            Self::Ollama => r"AIModels\Ollama",
            Self::HuggingFace => r"AIModels\HuggingFace",
            Self::ModelScope => r"AIModels\ModelScope",
            Self::Torch => r"AIModels\Torch",
            Self::Triton => r"DevCache\triton",
            Self::Uv => r"DevCache\uv",
            Self::UvPython => r"DevTools\uv-python",
            Self::Pnpm => r"DevCache\pnpm-store",
            Self::Npm => r"DevCache\npm-cache",
            Self::Pip => r"DevCache\pip",
            Self::CondaPkgs => r"DevCache\conda-pkgs",
            Self::CondaEnvs => r"DevTools\conda-envs",
            Self::Maven => r"DevCache\m2\repository",
            Self::Go => r"DevCache\go-mod",
            Self::Gradle => r"DevCache\gradle",
            Self::Cargo => r"DevCache\cargo",
            Self::LmStudio => r"AIModels\LMStudio",
            Self::Jan => r"AIModels\Jan",
        }
    }

    /// Mechanism used by this adapter to redirect future writes.
    pub const fn mechanism(self) -> ConfigRelocateMechanism {
        match self {
            Self::Ollama
            | Self::HuggingFace
            | Self::ModelScope
            | Self::Torch
            | Self::Triton
            | Self::Gradle
            | Self::Cargo => ConfigRelocateMechanism::EnvOnly,
            Self::Pnpm | Self::Maven | Self::Go | Self::LmStudio | Self::Jan => {
                ConfigRelocateMechanism::ConfigFileOnly
            }
            Self::Uv
            | Self::UvPython
            | Self::Npm
            | Self::Pip
            | Self::CondaPkgs
            | Self::CondaEnvs => ConfigRelocateMechanism::EnvAndConfigFile,
        }
    }

    /// Primary `HKCU\Environment` variable written by this adapter (if any).
    pub const fn primary_env_var(self) -> Option<&'static str> {
        match self {
            Self::Ollama => Some("OLLAMA_MODELS"),
            Self::HuggingFace => Some("HF_HOME"),
            Self::ModelScope => Some("MODELSCOPE_CACHE"),
            Self::Torch => Some("TORCH_HOME"),
            Self::Triton => Some("TRITON_CACHE_DIR"),
            Self::Uv => Some("UV_CACHE_DIR"),
            Self::UvPython => Some("UV_PYTHON_INSTALL_DIR"),
            Self::Npm => Some("NPM_CONFIG_CACHE"),
            Self::Pip => Some("PIP_CACHE_DIR"),
            Self::CondaPkgs => Some("CONDA_PKGS_DIRS"),
            Self::CondaEnvs => Some("CONDA_ENVS_DIRS"),
            Self::Gradle => Some("GRADLE_USER_HOME"),
            Self::Cargo => Some("CARGO_HOME"),
            Self::Pnpm | Self::Maven | Self::Go | Self::LmStudio | Self::Jan => None,
        }
    }

    /// Executable names checked for running-process conflict before modifying config or moving data.
    pub const fn process_names(self) -> &'static [&'static str] {
        match self {
            Self::Ollama => &["ollama.exe", "ollama app.exe"],
            Self::LmStudio => &["LM Studio.exe"],
            Self::Jan => &["Jan.exe"],
            _ => &[],
        }
    }

    /// Whether running processes MUST block even `RedirectOnly` config patching (e.g. Electron
    /// desktop apps that overwrite `settings.json` on exit).
    pub const fn requires_process_stopped_for_config_patch(self) -> bool {
        matches!(self, Self::LmStudio | Self::Jan)
    }

    /// Mandatory secondary confirmation key if required by this adapter.
    pub const fn required_confirmation_key(self) -> Option<&'static str> {
        match self {
            Self::Cargo => Some(CONFIRM_CARGO_HOME_PATH_IMPACT),
            _ => None,
        }
    }

    /// Recommended default migration mode for this adapter.
    pub const fn default_migration_mode(self) -> EnvMigrationMode {
        match self {
            Self::Cargo | Self::Pnpm | Self::Go => EnvMigrationMode::RedirectOnly,
            _ => EnvMigrationMode::MoveToTarget,
        }
    }

    /// User-facing manual fallback guidance when automatic config editing is downgraded.
    pub const fn manual_guide(self) -> &'static str {
        match self {
            Self::Ollama => {
                "退出系统托盘 Ollama 后，在用户环境变量中设置 OLLAMA_MODELS 指向数据盘目录并平移原 models 目录，再重新启动 Ollama。"
            }
            Self::HuggingFace => {
                "在用户环境变量中设置 HF_HOME 指向数据盘目录；若 hub 目录含符号链接快照，请开启 Windows 开发者模式或以仅改道模式切换。"
            }
            Self::ModelScope => "在用户环境变量中设置 MODELSCOPE_CACHE 指向数据盘目录。",
            Self::Torch => "在用户环境变量中设置 TORCH_HOME 指向数据盘目录。",
            Self::Triton => "在用户环境变量中设置 TRITON_CACHE_DIR 指向数据盘目录。",
            Self::Uv => {
                "在用户环境变量设置 UV_CACHE_DIR，并检查 %APPDATA%\\uv\\uv.toml 中是否声明了 cache-dir 覆盖项。"
            }
            Self::UvPython => {
                "在用户环境变量设置 UV_PYTHON_INSTALL_DIR，并检查 %APPDATA%\\uv\\uv.toml 中是否声明了 python-install-dir 覆盖项。"
            }
            Self::Pnpm => {
                "在终端执行 pnpm config set store-dir <目标路径>（对应 %LOCALAPPDATA%\\pnpm\\config\\rc）；跨盘后硬链接将退化为复制，旧仓可用 pnpm store prune 回收。"
            }
            Self::Npm => {
                "请人工检查 %USERPROFILE%\\.npmrc 语法并更新 cache=<目标路径>，同时设置用户环境变量 NPM_CONFIG_CACHE。"
            }
            Self::Pip => {
                "请人工检查 %APPDATA%\\pip\\pip.ini 的 [global] 节下 cache-dir 配置，同时设置用户环境变量 PIP_CACHE_DIR。"
            }
            Self::CondaPkgs => {
                "请人工检查 %USERPROFILE%\\.condarc 中 pkgs_dirs 列表（将目标路径置于首位），并设置用户环境变量 CONDA_PKGS_DIRS。"
            }
            Self::CondaEnvs => {
                "请人工检查 %USERPROFILE%\\.condarc 中 envs_dirs 列表（将目标路径置于首位），并设置用户环境变量 CONDA_ENVS_DIRS。"
            }
            Self::Maven => {
                "请人工编辑 %USERPROFILE%\\.m2\\settings.xml，在 <settings> 根节点内设置 <localRepository><目标路径></localRepository> 并平移现有仓库。"
            }
            Self::Go => {
                "在终端执行 go env -w GOMODCACHE=<目标路径>（可选 GOCACHE=<编译缓存路径>），并检查系统/用户环境变量是否覆盖了同名键。"
            }
            Self::Gradle => {
                "先执行 gradle --stop 并关闭 IDE，在用户环境变量中设置 GRADLE_USER_HOME 指向数据盘目录并平移 .gradle。"
            }
            Self::Cargo => {
                "在用户环境变量中设置 CARGO_HOME 指向数据盘目录，并核对 PATH 中 %CARGO_HOME%\\bin 条目以免已安装 CLI 工具找不到。"
            }
            Self::LmStudio => {
                "打开 LM Studio → My Models → 修改 Models Directory 至数据盘目录（当前 settings.json 未找到已知路径字段或版本结构已变更，已自动降级为只读指引）。"
            }
            Self::Jan => {
                "打开 Jan → Settings → Advanced Settings → 修改 Jan Data Folder 至数据盘目录（当前 settings.json 未找到已知 data_folder 字段或版本结构已变更，已自动降级为只读指引）。"
            }
        }
    }

    /// Post-apply operational advisory shown to the user.
    pub const fn restart_advisory(self) -> Option<&'static str> {
        match self {
            Self::Ollama => Some("请完全退出并重启系统托盘中的 Ollama 服务以加载新的 OLLAMA_MODELS 路径。"),
            Self::Gradle => Some("请执行 gradle --stop 并重启 IDE/终端，使新的 GRADLE_USER_HOME 生效。"),
            Self::Cargo => Some("请核对 PATH 环境变量中的 %CARGO_HOME%\\bin 条目，并重新打开终端以生效。"),
            Self::Pnpm => Some("跨盘迁移 pnpm store 后，不同卷之间硬链接复用将退化为文件复制；旧 store 可按需通过 pnpm store prune 清理。"),
            Self::LmStudio => Some("请重新启动 LM Studio 并核对 My Models 目录列表。"),
            Self::Jan => Some("请重新启动 Jan 客户端并核对模型与数据目录。"),
            _ => Some("新开的终端或重启对应应用后即可自动写入新目标路径。"),
        }
    }
}

impl fmt::Display for ConfigAdapterId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.adapter_id())
    }
}

impl FromStr for ConfigAdapterId {
    type Err = ActionError;

    fn from_str(raw: &str) -> Result<Self, Self::Err> {
        let lower = raw.trim().to_ascii_lowercase();
        let trimmed = lower.strip_prefix("cfg:").unwrap_or(&lower);
        match trimmed {
            "ollama" => Ok(Self::Ollama),
            "huggingface" | "hf" => Ok(Self::HuggingFace),
            "modelscope" => Ok(Self::ModelScope),
            "torch" | "pytorch" => Ok(Self::Torch),
            "triton" => Ok(Self::Triton),
            "uv" => Ok(Self::Uv),
            "uv_python" => Ok(Self::UvPython),
            "pnpm" => Ok(Self::Pnpm),
            "npm" => Ok(Self::Npm),
            "pip" => Ok(Self::Pip),
            "conda_pkgs" => Ok(Self::CondaPkgs),
            "conda_envs" => Ok(Self::CondaEnvs),
            "maven" | "m2" => Ok(Self::Maven),
            "go" | "golang" => Ok(Self::Go),
            "gradle" => Ok(Self::Gradle),
            "cargo" => Ok(Self::Cargo),
            "lm_studio" | "lmstudio" => Ok(Self::LmStudio),
            "jan" => Ok(Self::Jan),
            other => Err(ActionError::InvalidCommandParameter {
                template_id: "config_relocate",
                parameter: "adapter_id",
                reason: format!("unknown config relocation adapter '{other}'"),
            }),
        }
    }
}

/// Primary configuration medium mutated by an adapter.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConfigRelocateMechanism {
    EnvOnly,
    ConfigFileOnly,
    EnvAndConfigFile,
}

/// Whether an adapter can perform automated config/env patching or must downgrade to manual guidance.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConfigRelocateAvailability {
    Ready,
    DowngradedToGuide,
}

/// Structured precedence / safety conflict detected while probing an adapter.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConfigConflictKind {
    /// A higher-precedence or parallel config file overrides or contradicts the env var.
    ConfigOverridesEnv,
    /// An `HKCU\Environment` variable overrides the tool's config file (e.g. `GOMODCACHE` vs `go/env`).
    EnvOverridesConfig,
    /// A secondary narrower env var is set (e.g. `HUGGINGFACE_HUB_CACHE` overrides `HF_HOME/hub`).
    SecondaryEnvVarSet,
    /// HuggingFace `hub/` contains symlink snapshots requiring careful symlink-aware handling.
    SymlinkSnapshotTree,
    /// Changing `CARGO_HOME` impacts `%CARGO_HOME%\bin` entries in `PATH`.
    CargoBinPathImpact,
    /// Moving `pnpm` store to another volume causes cross-volume hardlink fallback to file copy.
    CrossVolumeHardlinkDegradation,
}

/// Individual conflict item surfaced during probe and preflight.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConfigConflict {
    pub kind: ConfigConflictKind,
    pub source_label: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub current_value: Option<String>,
    pub auto_resolvable: bool,
    pub message: String,
}

/// Process match returned by [`ProcessNameProbe`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RunningProcessInfo {
    pub pid: u32,
    pub exe_name: String,
}

/// Abstraction for detecting running processes by executable name (mockable for unit tests).
pub trait ProcessNameProbe: Send + Sync {
    fn find_running_processes(
        &self,
        exe_names: &[&str],
    ) -> Result<Vec<RunningProcessInfo>, ActionError>;
}

/// Real Windows ToolHelp process name probe (`CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0)`).
#[derive(Debug, Clone, Copy, Default)]
pub struct WindowsProcessNameProbe;

impl ProcessNameProbe for WindowsProcessNameProbe {
    fn find_running_processes(
        &self,
        exe_names: &[&str],
    ) -> Result<Vec<RunningProcessInfo>, ActionError> {
        if exe_names.is_empty() {
            return Ok(Vec::new());
        }
        #[cfg(windows)]
        {
            win_process_probe::find_running_processes(exe_names)
        }
        #[cfg(not(windows))]
        {
            let _ = exe_names;
            Ok(Vec::new())
        }
    }
}

/// Deterministic mock [`ProcessNameProbe`] for tests.
#[derive(Debug, Clone, Default)]
pub struct MockProcessNameProbe {
    running: Vec<RunningProcessInfo>,
}

impl MockProcessNameProbe {
    pub fn none() -> Self {
        Self {
            running: Vec::new(),
        }
    }

    pub fn with_running(running: Vec<RunningProcessInfo>) -> Self {
        Self { running }
    }
}

impl ProcessNameProbe for MockProcessNameProbe {
    fn find_running_processes(
        &self,
        exe_names: &[&str],
    ) -> Result<Vec<RunningProcessInfo>, ActionError> {
        let targets: Vec<String> = exe_names.iter().map(|s| s.to_ascii_lowercase()).collect();
        Ok(self
            .running
            .iter()
            .filter(|p| {
                targets
                    .iter()
                    .any(|t| t == &p.exe_name.to_ascii_lowercase())
            })
            .cloned()
            .collect())
    }
}

/// Explicit user profile/AppData roots used by config-aware relocation so tests stay isolated
/// and production always honors the real interactive user's [`UserContext`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConfigRelocateEnv {
    pub user_profile: PathBuf,
    pub app_data: PathBuf,
    pub local_app_data: PathBuf,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path_env: Option<String>,
}

impl ConfigRelocateEnv {
    /// Derives profile roots from [`UserContext`] and optional current `PATH`.
    pub fn from_user_context(ctx: &UserContext) -> Self {
        let user_profile = PathBuf::from(ctx.user_profile.trim());
        let local_app_data = if ctx.local_app_data.trim().is_empty() {
            user_profile.join("AppData").join("Local")
        } else {
            PathBuf::from(ctx.local_app_data.trim())
        };
        let app_data = ctx
            .user_env_overrides
            .iter()
            .find(|(k, v)| k.eq_ignore_ascii_case("APPDATA") && !v.trim().is_empty())
            .map(|(_, v)| PathBuf::from(v.trim()))
            .unwrap_or_else(|| user_profile.join("AppData").join("Roaming"));
        let path_env = ctx
            .user_env_overrides
            .iter()
            .find(|(k, v)| k.eq_ignore_ascii_case("PATH") && !v.trim().is_empty())
            .map(|(_, v)| v.clone())
            .or_else(|| std::env::var("PATH").ok());
        Self {
            user_profile,
            app_data,
            local_app_data,
            path_env,
        }
    }

    /// Constructs explicit roots (ideal for isolated temp-dir fixture tests).
    pub fn from_roots(
        user_profile: impl Into<PathBuf>,
        app_data: impl Into<PathBuf>,
        local_app_data: impl Into<PathBuf>,
    ) -> Self {
        Self {
            user_profile: user_profile.into(),
            app_data: app_data.into(),
            local_app_data: local_app_data.into(),
            path_env: None,
        }
    }

    pub fn with_path_env(mut self, path_env: impl Into<String>) -> Self {
        self.path_env = Some(path_env.into());
        self
    }
}

/// Scope for `cfg:cargo` data migration (Spec 09 §6.2: default redirect-only or migrate `registry`+`git`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CargoMigrationScope {
    #[default]
    RedirectOnly,
    /// Migrate only `registry/` and `git/` subdirectories, keeping `.cargo\bin` intact so `PATH` never breaks.
    RegistryAndGitOnly,
    /// Migrate the entire `CARGO_HOME` directory.
    FullCargoHome,
}

/// Dependency bundle for config-aware relocation probing, preflight, apply, and rollback.
pub struct ConfigRelocateDeps<
    'a,
    S: EnvRegistryStore = WindowsEnvRegistryStore,
    B: EnvChangeBroadcaster = WindowsEnvBroadcaster,
    L: LockInspector = WindowsRestartManager,
    V: VolumeProbe = WindowsVolumeProbe,
    P: ProcessNameProbe = WindowsProcessNameProbe,
> {
    pub guard: &'a PathGuard,
    pub env: &'a ConfigRelocateEnv,
    pub data_dir_root: &'a Path,
    pub reg_store: &'a S,
    pub broadcaster: &'a B,
    pub lock_inspector: &'a L,
    pub volume_probe: &'a V,
    pub process_probe: &'a P,
    pub lock_options: LockCheckOptions,
    pub free_space_margin_percent: u64,
}

impl<'a, S, B, L, V, P> ConfigRelocateDeps<'a, S, B, L, V, P>
where
    S: EnvRegistryStore,
    B: EnvChangeBroadcaster,
    L: LockInspector,
    V: VolumeProbe,
    P: ProcessNameProbe,
{
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        guard: &'a PathGuard,
        env: &'a ConfigRelocateEnv,
        data_dir_root: &'a Path,
        reg_store: &'a S,
        broadcaster: &'a B,
        lock_inspector: &'a L,
        volume_probe: &'a V,
        process_probe: &'a P,
    ) -> Self {
        Self {
            guard,
            env,
            data_dir_root,
            reg_store,
            broadcaster,
            lock_inspector,
            volume_probe,
            process_probe,
            lock_options: LockCheckOptions::default(),
            free_space_margin_percent: CONFIG_RELOCATE_FREE_SPACE_MARGIN_PERCENT,
        }
    }
}

/// Probe result for a single config-aware adapter.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConfigAdapterProbeItem {
    pub adapter: ConfigAdapterId,
    pub adapter_id: String,
    pub display_name: String,
    pub rule_id: String,
    pub default_subdir: String,
    pub mechanism: ConfigRelocateMechanism,
    pub availability: ConfigRelocateAvailability,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub downgrade_reason: Option<String>,
    pub manual_guide: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub primary_env_var: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub current_env_value: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub config_file_path: Option<PathBuf>,
    pub config_file_exists: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub current_config_value: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detected_source_dir: Option<PathBuf>,
    pub source_exists: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub effective_current_path: Option<PathBuf>,
    pub default_migration_mode: EnvMigrationMode,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub required_confirmation_key: Option<String>,
    #[serde(default)]
    pub running_processes: Vec<RunningProcessInfo>,
    #[serde(default)]
    pub conflicts: Vec<ConfigConflict>,
    #[serde(default)]
    pub advisories: Vec<String>,
    pub has_hub_symlinks: bool,
    pub hub_symlink_count: u64,
}

/// Aggregated probe report across all 18 adapters.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConfigRelocationProbeReport {
    pub adapters: Vec<ConfigAdapterProbeItem>,
    pub ready_count: usize,
    pub downgraded_count: usize,
    pub conflict_count: usize,
}

/// Request payload for preflight and execution of a config-aware relocation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConfigRelocateRequest {
    pub adapter: ConfigAdapterId,
    pub target_dir: PathBuf,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_dir: Option<PathBuf>,
    #[serde(default)]
    pub migration_mode: EnvMigrationMode,
    /// Optional secondary `GOCACHE` target directory when `adapter == ConfigAdapterId::Go`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub go_cache_target: Option<PathBuf>,
    /// Selective data migration scope when `adapter == ConfigAdapterId::Cargo`.
    #[serde(default)]
    pub cargo_scope: CargoMigrationScope,
    /// Explicit confirmation tokens acknowledged by the user (e.g. `confirm_cargo_home_path_impact`).
    #[serde(default)]
    pub confirmations: Vec<String>,
    /// Whether to resolve detected secondary env/config conflicts automatically (default `true`).
    #[serde(default = "default_true")]
    pub resolve_conflicts: bool,
    /// Whether to create `target_dir` if absent (default `true`).
    #[serde(default = "default_true")]
    pub create_target_dir: bool,
}

impl ConfigRelocateRequest {
    pub fn redirect_only(adapter: ConfigAdapterId, target_dir: impl Into<PathBuf>) -> Self {
        Self {
            adapter,
            target_dir: target_dir.into(),
            source_dir: None,
            migration_mode: EnvMigrationMode::RedirectOnly,
            go_cache_target: None,
            cargo_scope: CargoMigrationScope::RedirectOnly,
            confirmations: Vec::new(),
            resolve_conflicts: true,
            create_target_dir: true,
        }
    }

    pub fn with_migration(mut self, source_dir: Option<PathBuf>, mode: EnvMigrationMode) -> Self {
        self.source_dir = source_dir;
        self.migration_mode = mode;
        self
    }

    pub fn with_confirmation(mut self, token: impl Into<String>) -> Self {
        self.confirmations.push(token.into());
        self
    }

    pub fn with_go_cache_target(mut self, target: impl Into<PathBuf>) -> Self {
        self.go_cache_target = Some(target.into());
        self
    }

    pub fn with_cargo_scope(mut self, scope: CargoMigrationScope) -> Self {
        self.cargo_scope = scope;
        self
    }
}

/// Planned single `HKCU\Environment` mutation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlannedEnvMutation {
    pub var_name: String,
    pub new_value: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub previous_value: Option<EnvRegistryValue>,
}

/// Planned single structured config file mutation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlannedConfigFileMutation {
    pub config_path: PathBuf,
    pub format_label: String,
    pub existed_before: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub previous_value: Option<String>,
    pub new_value: String,
}

/// Dry-run preflight output returned by [`preflight_config_relocate_with`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConfigRelocatePreflightReport {
    pub adapter: ConfigAdapterId,
    pub adapter_id: String,
    pub display_name: String,
    pub target_dir: PathBuf,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_dir: Option<PathBuf>,
    pub migration_mode: EnvMigrationMode,
    pub cargo_scope: CargoMigrationScope,
    pub env_mutations: Vec<PlannedEnvMutation>,
    pub config_mutations: Vec<PlannedConfigFileMutation>,
    pub source_physical_bytes: u64,
    pub source_logical_bytes: u64,
    pub source_file_count: u64,
    pub is_cross_volume: bool,
    /// Honest immediate source-volume reclaim estimate (`0` unless `MoveToTarget && is_cross_volume`).
    pub expected_reclaimed_bytes: u64,
    pub lock_truncated: bool,
    pub conflicts: Vec<ConfigConflict>,
    pub advisories: Vec<String>,
    pub warnings: Vec<String>,
    pub has_hub_symlinks: bool,
    pub hub_symlink_count: u64,
}

/// Persisted snapshot of a single environment variable before apply.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConfigEnvBeforeSnapshot {
    pub var_name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub previous_value: Option<EnvRegistryValue>,
}

/// Persisted snapshot of a single config file before apply.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConfigFileBeforeSnapshot {
    pub config_path: String,
    pub existed_before: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub original_sha256: Option<String>,
    /// Relative path inside `<data_dir>` (e.g. `config_backups/<record_id>/settings.xml.bak`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub backup_file_rel: Option<String>,
}

/// Complete `before_state_json` stored in `relocation_records` for `RelocationKind::ConfigRelocate`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConfigRelocateBeforeState {
    pub adapter: ConfigAdapterId,
    pub adapter_id: String,
    pub migration_mode: EnvMigrationMode,
    pub source_path: String,
    pub target_path: String,
    pub env_vars: Vec<ConfigEnvBeforeSnapshot>,
    pub config_files: Vec<ConfigFileBeforeSnapshot>,
}

/// Persisted snapshot of a single environment variable after apply.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConfigEnvAfterSnapshot {
    pub var_name: String,
    pub new_value: String,
}

/// Persisted snapshot of a single config file after apply.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConfigFileAfterSnapshot {
    pub config_path: String,
    pub after_sha256: String,
}

/// Complete `after_state_json` stored in `relocation_records` for `RelocationKind::ConfigRelocate`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConfigRelocateAfterState {
    pub adapter: ConfigAdapterId,
    pub adapter_id: String,
    pub migration_mode: EnvMigrationMode,
    pub target_path: String,
    pub env_vars: Vec<ConfigEnvAfterSnapshot>,
    pub config_files: Vec<ConfigFileAfterSnapshot>,
    pub source_removed: bool,
    pub migrated_files: u64,
    pub migrated_bytes: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha256_root: Option<String>,
}

/// Execution report returned by [`execute_config_relocate_with`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConfigRelocateReport {
    pub record_id: String,
    pub adapter: ConfigAdapterId,
    pub adapter_id: String,
    pub target_dir: PathBuf,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_dir: Option<PathBuf>,
    pub migration_mode: EnvMigrationMode,
    pub is_cross_volume: bool,
    pub migrated_files: u64,
    pub migrated_bytes: u64,
    /// Honest immediate source-volume bytes freed (`0` for `RedirectOnly`, `CopyAndKeepSource`,
    /// same-volume moves, or partial source retention).
    pub reclaimed_source_bytes: u64,
    /// Honest cross-volume moved bytes (`0` for `RedirectOnly` or same-volume).
    pub cross_volume_moved_bytes: u64,
    pub source_removed: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha256_root: Option<String>,
    pub modified_env_vars: Vec<String>,
    pub modified_config_files: Vec<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub config_backup_dir_rel: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub broadcast: Option<EnvBroadcastResult>,
    pub advisories: Vec<String>,
    pub warnings: Vec<String>,
    pub record: RelocationRecord,
}

/// Options controlling rollback behavior for a config-aware relocation record.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConfigRollbackOptions {
    /// When `true`, allows overwriting a config file or env var that was manually modified after
    /// apply (after explicit user confirmation). Default `false` protects manual edits.
    #[serde(default)]
    pub force_overwrite_modified: bool,
}

/// Outcome report returned by [`rollback_config_relocation_with`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConfigRollbackReport {
    pub record_id: String,
    pub adapter: ConfigAdapterId,
    pub adapter_id: String,
    pub restored_config_files: Vec<PathBuf>,
    pub removed_created_config_files: Vec<PathBuf>,
    pub restored_env_vars: Vec<String>,
    pub deleted_env_vars: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub broadcast: Option<EnvBroadcastResult>,
    pub warnings: Vec<String>,
    pub record: RelocationRecord,
}

/// Internal outcome of parsing or patching a single structured config file.
#[derive(Debug, Clone, PartialEq, Eq)]
enum ConfigPatchPlan {
    /// No config file write needed (e.g. optional file does not exist or has no conflicting key).
    NoChange,
    /// Config file should be backed up (if existing) and atomically replaced with `new_bytes`.
    Write {
        config_path: PathBuf,
        format_label: &'static str,
        existed_before: bool,
        original_bytes: Option<Vec<u8>>,
        new_bytes: Vec<u8>,
        previous_value: Option<String>,
        new_value: String,
    },
    /// Automatic edit refused; must downgrade to manual guidance.
    Downgrade {
        config_path: Option<PathBuf>,
        reason: String,
    },
}

/// Probes all 18 V1.7 config-aware adapters in the normal-privilege Windows user context.
pub fn probe_all_config_relocations(
    guard: &PathGuard,
    user_ctx: &UserContext,
    data_dir_root: &Path,
) -> Result<ConfigRelocationProbeReport, ActionError> {
    let env = ConfigRelocateEnv::from_user_context(user_ctx);
    let reg = WindowsEnvRegistryStore::current_user();
    let broadcaster = WindowsEnvBroadcaster::default();
    let locks = WindowsRestartManager;
    let vol = WindowsVolumeProbe;
    let procs = WindowsProcessNameProbe;
    let deps = ConfigRelocateDeps::new(
        guard,
        &env,
        data_dir_root,
        &reg,
        &broadcaster,
        &locks,
        &vol,
        &procs,
    );
    probe_all_config_relocations_with(&deps)
}

/// Probes all 18 V1.7 config-aware adapters with injectable dependencies.
pub fn probe_all_config_relocations_with<S, B, L, V, P>(
    deps: &ConfigRelocateDeps<'_, S, B, L, V, P>,
) -> Result<ConfigRelocationProbeReport, ActionError>
where
    S: EnvRegistryStore,
    B: EnvChangeBroadcaster,
    L: LockInspector,
    V: VolumeProbe,
    P: ProcessNameProbe,
{
    let mut adapters = Vec::with_capacity(ConfigAdapterId::ALL.len());
    let mut ready_count = 0usize;
    let mut downgraded_count = 0usize;
    let mut conflict_count = 0usize;

    for adapter in ConfigAdapterId::ALL {
        let item = probe_config_adapter_with(adapter, deps)?;
        match item.availability {
            ConfigRelocateAvailability::Ready => ready_count += 1,
            ConfigRelocateAvailability::DowngradedToGuide => downgraded_count += 1,
        }
        conflict_count += item.conflicts.len();
        adapters.push(item);
    }

    Ok(ConfigRelocationProbeReport {
        adapters,
        ready_count,
        downgraded_count,
        conflict_count,
    })
}

/// Probes a single config-aware adapter, inspecting `HKCU\Environment`, structured config files,
/// precedence conflicts, running processes, and HuggingFace `hub/` symlinks (strictly read-only).
pub fn probe_config_adapter_with<S, B, L, V, P>(
    adapter: ConfigAdapterId,
    deps: &ConfigRelocateDeps<'_, S, B, L, V, P>,
) -> Result<ConfigAdapterProbeItem, ActionError>
where
    S: EnvRegistryStore,
    B: EnvChangeBroadcaster,
    L: LockInspector,
    V: VolumeProbe,
    P: ProcessNameProbe,
{
    let primary_env_var = adapter.primary_env_var().map(ToString::to_string);
    let current_env_value = match adapter.primary_env_var() {
        Some(var) => deps.reg_store.get_value(var)?.map(|v| v.value),
        None => None,
    };

    let running_processes = if adapter.process_names().is_empty() {
        Vec::new()
    } else {
        deps.process_probe
            .find_running_processes(adapter.process_names())?
    };

    let mut availability = ConfigRelocateAvailability::Ready;
    let mut downgrade_reason = None;
    let mut config_file_path: Option<PathBuf> = None;
    let mut config_file_exists = false;
    let mut current_config_value: Option<String> = None;
    let mut conflicts = Vec::new();
    let mut advisories = Vec::new();

    if let Some(adv) = adapter.restart_advisory() {
        advisories.push(adv.to_string());
    }

    // Adapter-specific config inspection & precedence conflict analysis.
    match adapter {
        ConfigAdapterId::Ollama => {}
        ConfigAdapterId::HuggingFace => {
            if let Some(hub_cache) = deps.reg_store.get_value("HUGGINGFACE_HUB_CACHE")? {
                if !hub_cache.value.trim().is_empty() {
                    conflicts.push(ConfigConflict {
                        kind: ConfigConflictKind::SecondaryEnvVarSet,
                        source_label: "HKCU\\Environment\\HUGGINGFACE_HUB_CACHE".to_string(),
                        current_value: Some(hub_cache.value),
                        auto_resolvable: true,
                        message: "检测到 HUGGINGFACE_HUB_CACHE 单独设置，优先级高于 HF_HOME/hub，建议同步更新。".to_string(),
                    });
                }
            }
        }
        ConfigAdapterId::ModelScope | ConfigAdapterId::Torch | ConfigAdapterId::Triton => {}
        ConfigAdapterId::Uv | ConfigAdapterId::UvPython => {
            let key = if adapter == ConfigAdapterId::Uv {
                "cache-dir"
            } else {
                "python-install-dir"
            };
            let uv_path = resolve_uv_toml_path(deps.env);
            config_file_path = Some(uv_path.clone());
            match read_config_file_bounded(&uv_path, deps.guard) {
                Ok(None) => {}
                Ok(Some(raw)) => {
                    config_file_exists = true;
                    match inspect_toml_top_level_string(&raw.text, key) {
                        Ok(Some(val)) => {
                            current_config_value = Some(val.clone());
                            if current_env_value
                                .as_deref()
                                .is_none_or(|env_v| !paths_equal_ci(env_v, &val))
                            {
                                conflicts.push(ConfigConflict {
                                    kind: ConfigConflictKind::ConfigOverridesEnv,
                                    source_label: format!("{} ({key})", uv_path.display()),
                                    current_value: Some(val),
                                    auto_resolvable: true,
                                    message: format!(
                                        "uv.toml 中已配置 {key}，会覆盖环境变量设置，将在迁移时同步修补。"
                                    ),
                                });
                            }
                        }
                        Ok(None) => {}
                        Err(reason) => {
                            availability = ConfigRelocateAvailability::DowngradedToGuide;
                            downgrade_reason = Some(reason);
                        }
                    }
                }
                Err(err) => {
                    availability = ConfigRelocateAvailability::DowngradedToGuide;
                    downgrade_reason = Some(err.to_string());
                }
            }
        }
        ConfigAdapterId::Pnpm => {
            let rc_path = pnpm_rc_path(deps.env);
            config_file_path = Some(rc_path.clone());
            match read_config_file_bounded(&rc_path, deps.guard) {
                Ok(None) => {}
                Ok(Some(raw)) => {
                    config_file_exists = true;
                    match inspect_rc_key(&raw.text, "store-dir") {
                        Ok(val) => current_config_value = val,
                        Err(reason) => {
                            availability = ConfigRelocateAvailability::DowngradedToGuide;
                            downgrade_reason = Some(reason);
                        }
                    }
                }
                Err(err) => {
                    availability = ConfigRelocateAvailability::DowngradedToGuide;
                    downgrade_reason = Some(err.to_string());
                }
            }
            // Check `~/.npmrc` for a conflicting `store-dir=` override.
            let npmrc = deps.env.user_profile.join(".npmrc");
            if let Ok(Some(raw)) = read_config_file_bounded(&npmrc, deps.guard) {
                if let Ok(Some(val)) = inspect_rc_key(&raw.text, "store-dir") {
                    conflicts.push(ConfigConflict {
                        kind: ConfigConflictKind::ConfigOverridesEnv,
                        source_label: format!("{} (store-dir=)", npmrc.display()),
                        current_value: Some(val),
                        auto_resolvable: false,
                        message: "检测到 ~/.npmrc 也配置了 store-dir，请注意与 pnpm rc 保持一致。"
                            .to_string(),
                    });
                }
            }
            if let Some(env_store) = deps.reg_store.get_value("NPM_CONFIG_STORE_DIR")? {
                if !env_store.value.trim().is_empty() {
                    conflicts.push(ConfigConflict {
                        kind: ConfigConflictKind::EnvOverridesConfig,
                        source_label: "HKCU\\Environment\\NPM_CONFIG_STORE_DIR".to_string(),
                        current_value: Some(env_store.value),
                        auto_resolvable: true,
                        message: "检测到环境变量 NPM_CONFIG_STORE_DIR，优先级高于 pnpm rc 配置。"
                            .to_string(),
                    });
                }
            }
        }
        ConfigAdapterId::Npm => {
            let npmrc = deps.env.user_profile.join(".npmrc");
            config_file_path = Some(npmrc.clone());
            match read_config_file_bounded(&npmrc, deps.guard) {
                Ok(None) => {}
                Ok(Some(raw)) => {
                    config_file_exists = true;
                    match inspect_rc_key(&raw.text, "cache") {
                        Ok(Some(val)) => {
                            current_config_value = Some(val.clone());
                            if current_env_value
                                .as_deref()
                                .is_none_or(|env_v| !paths_equal_ci(env_v, &val))
                            {
                                conflicts.push(ConfigConflict {
                                    kind: ConfigConflictKind::ConfigOverridesEnv,
                                    source_label: format!("{} (cache=)", npmrc.display()),
                                    current_value: Some(val),
                                    auto_resolvable: true,
                                    message: "检测到 ~/.npmrc 中已声明 cache=，将在改道时同步修补并保留其他键与注释。".to_string(),
                                });
                            }
                        }
                        Ok(None) => {}
                        Err(reason) => {
                            availability = ConfigRelocateAvailability::DowngradedToGuide;
                            downgrade_reason = Some(reason);
                        }
                    }
                }
                Err(err) => {
                    availability = ConfigRelocateAvailability::DowngradedToGuide;
                    downgrade_reason = Some(err.to_string());
                }
            }
        }
        ConfigAdapterId::Pip => {
            let pip_ini = deps.env.app_data.join("pip").join("pip.ini");
            config_file_path = Some(pip_ini.clone());
            match read_config_file_bounded(&pip_ini, deps.guard) {
                Ok(None) => {}
                Ok(Some(raw)) => {
                    config_file_exists = true;
                    match inspect_pip_ini_cache_dir(&raw.text) {
                        Ok(Some(val)) => {
                            current_config_value = Some(val.clone());
                            if current_env_value
                                .as_deref()
                                .is_none_or(|env_v| !paths_equal_ci(env_v, &val))
                            {
                                conflicts.push(ConfigConflict {
                                    kind: ConfigConflictKind::ConfigOverridesEnv,
                                    source_label: format!("{} ([global] cache-dir)", pip_ini.display()),
                                    current_value: Some(val),
                                    auto_resolvable: true,
                                    message: "检测到 pip.ini [global] 节已设置 cache-dir，将在改道时同步修补并保留其余配置。".to_string(),
                                });
                            }
                        }
                        Ok(None) => {}
                        Err(reason) => {
                            availability = ConfigRelocateAvailability::DowngradedToGuide;
                            downgrade_reason = Some(reason);
                        }
                    }
                }
                Err(err) => {
                    availability = ConfigRelocateAvailability::DowngradedToGuide;
                    downgrade_reason = Some(err.to_string());
                }
            }
        }
        ConfigAdapterId::CondaPkgs | ConfigAdapterId::CondaEnvs => {
            let key = if adapter == ConfigAdapterId::CondaPkgs {
                "pkgs_dirs"
            } else {
                "envs_dirs"
            };
            let condarc = deps.env.user_profile.join(".condarc");
            config_file_path = Some(condarc.clone());
            match read_config_file_bounded(&condarc, deps.guard) {
                Ok(None) => {}
                Ok(Some(raw)) => {
                    config_file_exists = true;
                    match inspect_condarc_dirs(&raw.text, key) {
                        Ok(Some(dirs)) => {
                            let first = dirs.first().cloned();
                            current_config_value = first.clone();
                            if first.as_deref().is_some_and(|f| {
                                current_env_value
                                    .as_deref()
                                    .is_none_or(|env_v| !paths_equal_ci(env_v, f))
                            }) {
                                conflicts.push(ConfigConflict {
                                    kind: ConfigConflictKind::ConfigOverridesEnv,
                                    source_label: format!("{} ({key})", condarc.display()),
                                    current_value: first,
                                    auto_resolvable: true,
                                    message: format!(
                                        "检测到 .condarc 已声明 {key}，将在校验 YAML 结构后把新目标追加到首位。"
                                    ),
                                });
                            }
                        }
                        Ok(None) => {}
                        Err(reason) => {
                            availability = ConfigRelocateAvailability::DowngradedToGuide;
                            downgrade_reason = Some(reason);
                        }
                    }
                }
                Err(err) => {
                    availability = ConfigRelocateAvailability::DowngradedToGuide;
                    downgrade_reason = Some(err.to_string());
                }
            }
        }
        ConfigAdapterId::Maven => {
            let settings_xml = deps.env.user_profile.join(".m2").join("settings.xml");
            config_file_path = Some(settings_xml.clone());
            match read_config_file_bounded(&settings_xml, deps.guard) {
                Ok(None) => {}
                Ok(Some(raw)) => {
                    config_file_exists = true;
                    match inspect_maven_settings_xml(&raw.text) {
                        Ok(info) => {
                            current_config_value = info.current_value;
                        }
                        Err(reason) => {
                            availability = ConfigRelocateAvailability::DowngradedToGuide;
                            downgrade_reason = Some(reason);
                        }
                    }
                }
                Err(err) => {
                    availability = ConfigRelocateAvailability::DowngradedToGuide;
                    downgrade_reason = Some(err.to_string());
                }
            }
        }
        ConfigAdapterId::Go => {
            let go_env_path = deps.env.app_data.join("go").join("env");
            config_file_path = Some(go_env_path.clone());
            match read_config_file_bounded(&go_env_path, deps.guard) {
                Ok(None) => {}
                Ok(Some(raw)) => {
                    config_file_exists = true;
                    match inspect_go_env_file(&raw.text) {
                        Ok(map) => {
                            current_config_value = map.get("GOMODCACHE").cloned();
                        }
                        Err(reason) => {
                            availability = ConfigRelocateAvailability::DowngradedToGuide;
                            downgrade_reason = Some(reason);
                        }
                    }
                }
                Err(err) => {
                    availability = ConfigRelocateAvailability::DowngradedToGuide;
                    downgrade_reason = Some(err.to_string());
                }
            }
            for var in ["GOMODCACHE", "GOCACHE"] {
                if let Some(hkcu_val) = deps.reg_store.get_value(var)? {
                    if !hkcu_val.value.trim().is_empty() {
                        conflicts.push(ConfigConflict {
                            kind: ConfigConflictKind::EnvOverridesConfig,
                            source_label: format!("HKCU\\Environment\\{var}"),
                            current_value: Some(hkcu_val.value),
                            auto_resolvable: true,
                            message: format!(
                                "检测到 HKCU 环境变量 {var}，在 Go 中优先级高于 %APPDATA%\\go\\env，迁移时将同步更新。"
                            ),
                        });
                    }
                }
            }
        }
        ConfigAdapterId::Gradle => {}
        ConfigAdapterId::Cargo => {
            let cargo_bin_in_path = deps
                .env
                .path_env
                .as_deref()
                .is_some_and(|p| p.to_ascii_lowercase().contains(".cargo\\bin"));
            conflicts.push(ConfigConflict {
                kind: ConfigConflictKind::CargoBinPathImpact,
                source_label: "PATH (%CARGO_HOME%\\bin)".to_string(),
                current_value: if cargo_bin_in_path {
                    Some("%USERPROFILE%\\.cargo\\bin".to_string())
                } else {
                    None
                },
                auto_resolvable: false,
                message: if cargo_bin_in_path {
                    "检测到当前 PATH 包含 .cargo\\bin；修改 CARGO_HOME 后请核对 PATH 条目或仅迁移 registry/git 子目录以免已安装 CLI 失效。".to_string()
                } else {
                    "修改 CARGO_HOME 会影响后续 cargo install 的 bin 路径，请核对 PATH 中的 %CARGO_HOME%\\bin 配置。".to_string()
                },
            });
        }
        ConfigAdapterId::LmStudio => {
            let candidates = [
                deps.env
                    .user_profile
                    .join(".lmstudio")
                    .join("settings.json"),
                deps.env.app_data.join("LM Studio").join("settings.json"),
            ];
            let found = candidates.iter().find(|p| fs::symlink_metadata(p).is_ok());
            match found {
                None => {
                    config_file_path = Some(candidates[0].clone());
                    availability = ConfigRelocateAvailability::DowngradedToGuide;
                    downgrade_reason = Some(
                        "未找到 LM Studio settings.json（拒绝自动凭空生成内部配置文件），已降级为只读指引。".to_string(),
                    );
                }
                Some(path) => {
                    config_file_path = Some(path.clone());
                    match read_config_file_bounded(path, deps.guard) {
                        Ok(Some(raw)) => {
                            config_file_exists = true;
                            match inspect_json_known_path_keys(
                                &raw.text,
                                &["downloadsFolder", "modelsDirectory"],
                            ) {
                                Ok(matched) => {
                                    current_config_value = matched.first().map(|(_, v)| v.clone());
                                }
                                Err(reason) => {
                                    availability = ConfigRelocateAvailability::DowngradedToGuide;
                                    downgrade_reason = Some(reason);
                                }
                            }
                        }
                        Ok(None) => {
                            availability = ConfigRelocateAvailability::DowngradedToGuide;
                            downgrade_reason = Some("LM Studio settings.json 不存在。".to_string());
                        }
                        Err(err) => {
                            availability = ConfigRelocateAvailability::DowngradedToGuide;
                            downgrade_reason = Some(err.to_string());
                        }
                    }
                }
            }
        }
        ConfigAdapterId::Jan => {
            let candidates = [
                deps.env.app_data.join("Jan").join("settings.json"),
                deps.env.user_profile.join("jan").join("settings.json"),
            ];
            let found = candidates.iter().find(|p| fs::symlink_metadata(p).is_ok());
            match found {
                None => {
                    config_file_path = Some(candidates[0].clone());
                    availability = ConfigRelocateAvailability::DowngradedToGuide;
                    downgrade_reason = Some(
                        "未找到 Jan settings.json（拒绝自动凭空生成内部配置文件），已降级为只读指引。".to_string(),
                    );
                }
                Some(path) => {
                    config_file_path = Some(path.clone());
                    match read_config_file_bounded(path, deps.guard) {
                        Ok(Some(raw)) => {
                            config_file_exists = true;
                            match inspect_json_known_path_keys(&raw.text, &["data_folder"]) {
                                Ok(matched) => {
                                    current_config_value = matched.first().map(|(_, v)| v.clone());
                                }
                                Err(reason) => {
                                    availability = ConfigRelocateAvailability::DowngradedToGuide;
                                    downgrade_reason = Some(reason);
                                }
                            }
                        }
                        Ok(None) => {
                            availability = ConfigRelocateAvailability::DowngradedToGuide;
                            downgrade_reason = Some("Jan settings.json 不存在。".to_string());
                        }
                        Err(err) => {
                            availability = ConfigRelocateAvailability::DowngradedToGuide;
                            downgrade_reason = Some(err.to_string());
                        }
                    }
                }
            }
        }
    }

    let effective_current_path = compute_effective_current_path(
        adapter,
        current_env_value.as_deref(),
        current_config_value.as_deref(),
        deps.env,
    );
    let detected_source_dir = effective_current_path
        .clone()
        .or_else(|| detect_default_source_dir(adapter, deps.env));
    let source_exists = detected_source_dir
        .as_deref()
        .is_some_and(|p| fs::symlink_metadata(p).map(|m| m.is_dir()).unwrap_or(false));

    let mut has_hub_symlinks = false;
    let mut hub_symlink_count = 0u64;
    if adapter == ConfigAdapterId::HuggingFace {
        if let Some(ref src) = detected_source_dir {
            if source_exists {
                if let Ok(audit) = inspect_hf_symlinks(src) {
                    if audit.internal_file_symlinks > 0 || audit.escaping_or_dir_symlinks > 0 {
                        has_hub_symlinks = true;
                        hub_symlink_count =
                            audit.internal_file_symlinks + audit.escaping_or_dir_symlinks;
                        conflicts.push(ConfigConflict {
                            kind: ConfigConflictKind::SymlinkSnapshotTree,
                            source_label: format!("{}\\hub", src.display()),
                            current_value: Some(format!("{hub_symlink_count} symlink(s)")),
                            auto_resolvable: audit.escaping_or_dir_symlinks == 0,
                            message: if audit.escaping_or_dir_symlinks > 0 {
                                "检测到 HF_HOME 内存在指向目录外或目录型符号链接，迁移将自动拒绝以防越界复制；建议使用仅改道模式。".to_string()
                            } else {
                                format!(
                                    "检测到 HF_HOME/hub 内包含 {hub_symlink_count} 个相对符号链接快照，迁移时将按原结构保符号链接安全处理（不会重复膨胀权重文件）。"
                                )
                            },
                        });
                    }
                }
            }
        }
    }

    Ok(ConfigAdapterProbeItem {
        adapter,
        adapter_id: adapter.adapter_id().to_string(),
        display_name: adapter.display_name().to_string(),
        rule_id: adapter.rule_id().to_string(),
        default_subdir: adapter.default_subdir().to_string(),
        mechanism: adapter.mechanism(),
        availability,
        downgrade_reason,
        manual_guide: adapter.manual_guide().to_string(),
        primary_env_var,
        current_env_value,
        config_file_path,
        config_file_exists,
        current_config_value,
        detected_source_dir,
        source_exists,
        effective_current_path,
        default_migration_mode: adapter.default_migration_mode(),
        required_confirmation_key: adapter.required_confirmation_key().map(ToString::to_string),
        running_processes,
        conflicts,
        advisories,
        has_hub_symlinks,
        hub_symlink_count,
    })
}

/// Validates all guardrails, schema constraints, confirmations, running processes, and free space,
/// returning a non-mutating Dry-run [`ConfigRelocatePreflightReport`].
pub fn preflight_config_relocate_with<S, B, L, V, P>(
    req: &ConfigRelocateRequest,
    deps: &ConfigRelocateDeps<'_, S, B, L, V, P>,
) -> Result<ConfigRelocatePreflightReport, ActionError>
where
    S: EnvRegistryStore,
    B: EnvChangeBroadcaster,
    L: LockInspector,
    V: VolumeProbe,
    P: ProcessNameProbe,
{
    let (report, _) = build_execution_plan(req, deps)?;
    Ok(report)
}

/// Executes a config-aware relocation end-to-end:
/// 1. Preflight & strict schema check (downgrades to guide on unknown/corrupted schema).
/// 2. Persists `relocation_records(status = 'running')` + immutable start `audit_logs`.
/// 3. Optional cancellable SHA-256 verified copy (`CopyAndKeepSource` / `MoveToTarget`).
/// 4. Mandatory `<data_dir>/config_backups/<record_id>/<filename>.bak` SHA-256 backup + atomic replacement.
/// 5. Validated `HKCU\Environment` write + `WM_SETTINGCHANGE` broadcast.
/// 6. For `MoveToTarget`, atomic sibling rename + post-rename SHA-256 re-verification before deletion.
/// 7. Settles `relocation_records` (`active` or `partial`) + immutable finish `audit_logs`.
pub fn execute_config_relocate_with<S, B, L, V, P>(
    req: &ConfigRelocateRequest,
    deps: &ConfigRelocateDeps<'_, S, B, L, V, P>,
    ledger: &mut RelocationLedgerStore,
    cancel: &CancelToken,
    mut on_progress: Option<&mut dyn FnMut(ActionProgress)>,
) -> Result<ConfigRelocateReport, ActionError>
where
    S: EnvRegistryStore,
    B: EnvChangeBroadcaster,
    L: LockInspector,
    V: VolumeProbe,
    P: ProcessNameProbe,
{
    let (plan, internal) = build_execution_plan(req, deps)?;

    if cancel.is_cancelled() {
        return Err(ActionError::Cancelled {
            phase: "preflight".to_string(),
            message: "config relocation cancelled before start".to_string(),
        });
    }

    let record_id = generate_relocation_record_id();
    let backup_dir_rel = format!("{CONFIG_BACKUPS_SUBDIR}/{record_id}");
    let backup_dir_abs = deps
        .data_dir_root
        .join(CONFIG_BACKUPS_SUBDIR)
        .join(&record_id);

    // Prepare before-state snapshots (including original config SHA-256 hashes).
    let mut env_before = Vec::with_capacity(plan.env_mutations.len());
    for m in &plan.env_mutations {
        env_before.push(ConfigEnvBeforeSnapshot {
            var_name: m.var_name.clone(),
            previous_value: m.previous_value.clone(),
        });
    }

    let mut cfg_before = Vec::with_capacity(internal.config_plans.len());
    let mut used_bak_names = BTreeSet::new();
    let mut backup_jobs: Vec<(PathBuf, Vec<u8>, String, String)> = Vec::new();
    for cp in &internal.config_plans {
        if let ConfigPatchPlan::Write {
            config_path,
            existed_before,
            original_bytes,
            ..
        } = cp
        {
            if *existed_before {
                let bytes = original_bytes.as_deref().unwrap_or_default();
                let orig_sha = sha256_hex(bytes);
                let bak_name = unique_backup_filename(config_path, &mut used_bak_names);
                let rel = format!("{backup_dir_rel}/{bak_name}");
                cfg_before.push(ConfigFileBeforeSnapshot {
                    config_path: normalize_display_path(config_path),
                    existed_before: true,
                    original_sha256: Some(orig_sha.clone()),
                    backup_file_rel: Some(rel.clone()),
                });
                backup_jobs.push((
                    backup_dir_abs.join(&bak_name),
                    bytes.to_vec(),
                    orig_sha,
                    rel,
                ));
            } else {
                cfg_before.push(ConfigFileBeforeSnapshot {
                    config_path: normalize_display_path(config_path),
                    existed_before: false,
                    original_sha256: None,
                    backup_file_rel: None,
                });
            }
        }
    }

    let before_state = ConfigRelocateBeforeState {
        adapter: plan.adapter,
        adapter_id: plan.adapter_id.clone(),
        migration_mode: plan.migration_mode,
        source_path: plan
            .source_dir
            .as_deref()
            .map(normalize_display_path)
            .unwrap_or_else(|| normalize_display_path(&plan.target_dir)),
        target_path: normalize_display_path(&plan.target_dir),
        env_vars: env_before,
        config_files: cfg_before,
    };
    let before_state_json =
        serde_json::to_string(&before_state).map_err(|e| ActionError::CorruptedData {
            message: format!("failed to serialize ConfigRelocateBeforeState: {e}"),
        })?;

    let has_backup_files = !backup_jobs.is_empty();
    let new_rec = NewRelocationRecord {
        record_id: record_id.clone(),
        relocation_kind: RelocationKind::ConfigRelocate,
        adapter_id: plan.adapter_id.clone(),
        display_name: plan.display_name.clone(),
        source_path: before_state.source_path.clone(),
        target_path: before_state.target_path.clone(),
        reversible: true,
        before_state_json,
        config_backup_path: None,
        note: Some(format!("mode={:?}", plan.migration_mode)),
        created_at_ms: None,
    };
    ledger.begin_record(&new_rec)?;

    // Track whether target_dir existed before so failure/cancel rolls back cleanly.
    let target_existed_before = match fs::symlink_metadata(&plan.target_dir) {
        Ok(_) => true,
        Err(err) if err.kind() == io::ErrorKind::NotFound => false,
        Err(err) => {
            let _ = settle_failed(ledger, &record_id, &err.to_string());
            return Err(ActionError::Io(err));
        }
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

    // Ensure go_cache_target exists if requested.
    if let Some(ref go_cache) = internal.go_cache_target {
        if req.create_target_dir {
            if let Err(err) = fs::create_dir_all(go_cache) {
                let _ = settle_failed(ledger, &record_id, &err.to_string());
                return Err(ActionError::Io(err));
            }
        }
    }

    // Step 3: Optional verified data migration (CopyAndKeepSource / MoveToTarget).
    let mut migrated_files = 0u64;
    let mut migrated_bytes = 0u64;
    let mut sha256_root: Option<String> = None;
    let mut copied_sub_roots: Vec<(PathBuf, PathBuf, String)> = Vec::new();
    let allow_internal_hf_symlinks = plan.adapter == ConfigAdapterId::HuggingFace;

    match plan.migration_mode {
        EnvMigrationMode::RedirectOnly => {
            if req.create_target_dir {
                if let Err(err) = fs::create_dir_all(&plan.target_dir) {
                    let _ = settle_failed(ledger, &record_id, &err.to_string());
                    return Err(ActionError::Io(err));
                }
            }
        }
        EnvMigrationMode::CopyAndKeepSource | EnvMigrationMode::MoveToTarget => {
            let src_pairs = &internal.copy_root_pairs;
            if src_pairs.is_empty() {
                if req.create_target_dir {
                    if let Err(err) = fs::create_dir_all(&plan.target_dir) {
                        let _ = settle_failed(ledger, &record_id, &err.to_string());
                        return Err(ActionError::Io(err));
                    }
                }
            } else {
                let mut total_bytes_done = 0u64;
                let mut total_files_done = 0u64;
                let mut combined_hasher = Sha256::new();

                for (src_sub, dst_sub) in src_pairs {
                    if plan.migration_mode == EnvMigrationMode::MoveToTarget {
                        let lock_report = deps
                            .lock_inspector
                            .inspect_path(src_sub, &deps.lock_options)
                            .inspect_err(|e| {
                                cleanup_target_on_failure(&plan.target_dir);
                                let _ = settle_failed(ledger, &record_id, &e.to_string());
                            })?;
                        if let Err(err) = lock_report.ensure_unlocked() {
                            cleanup_target_on_failure(&plan.target_dir);
                            let _ = settle_failed(ledger, &record_id, &err.to_string());
                            return Err(err);
                        }
                    }

                    let copy_res = copy_and_verify_tree(
                        src_sub,
                        dst_sub,
                        allow_internal_hf_symlinks,
                        plan.adapter,
                        cancel,
                        plan.source_file_count,
                        plan.source_logical_bytes,
                        &mut total_files_done,
                        &mut total_bytes_done,
                        &mut on_progress,
                    );
                    match copy_res {
                        Ok(manifest) => {
                            migrated_files = migrated_files.saturating_add(manifest.file_count);
                            migrated_bytes = migrated_bytes.saturating_add(manifest.physical_bytes);
                            combined_hasher.update(manifest.root_hash.as_bytes());
                            combined_hasher.update(b"\n");
                            copied_sub_roots.push((
                                src_sub.clone(),
                                dst_sub.clone(),
                                manifest.root_hash,
                            ));
                        }
                        Err(err) => {
                            cleanup_target_on_failure(&plan.target_dir);
                            // P1-3: No config file or HKCU\Environment value has been modified yet
                            // and staged target data has been cleaned; settle as non-rollbackable
                            // `Failed` rather than rollbackable `Interrupted`.
                            let reason = if matches!(err, ActionError::Cancelled { .. }) {
                                "cancelled during data copy before modifying config or environment"
                                    .to_string()
                            } else {
                                err.to_string()
                            };
                            let _ = settle_failed(ledger, &record_id, &reason);
                            return Err(err);
                        }
                    }
                }
                sha256_root = Some(hex_encode(&combined_hasher.finalize()));
                let _ = ledger.update_running_progress(
                    &record_id,
                    migrated_bytes,
                    migrated_files,
                    None,
                    None,
                    None,
                );
            }
        }
    }

    if cancel.is_cancelled() {
        if plan.migration_mode != EnvMigrationMode::RedirectOnly {
            cleanup_target_on_failure(&plan.target_dir);
        }
        // P1-3: Cancelled before touching any config file, backup, or HKCU\Environment.
        // Mark as non-rollbackable `Failed` so a later rollback can never delete newly created
        // user configs or fail on missing `.bak` files.
        let _ = settle_failed(
            ledger,
            &record_id,
            "cancelled before modifying config or environment",
        );
        return Err(ActionError::Cancelled {
            phase: "config_patch".to_string(),
            message: "config relocation cancelled before modifying config or environment"
                .to_string(),
        });
    }

    // P1-2: Re-verify every target config file still matches its pre-copy snapshot before writing
    // `.bak` or atomically overwriting the file (guards against concurrent user/IDE edits during
    // long-running cross-volume data migration).
    for cp in &internal.config_plans {
        if let ConfigPatchPlan::Write {
            config_path,
            existed_before,
            original_bytes,
            ..
        } = cp
        {
            let current = match read_raw_bytes_bounded(config_path, deps.guard) {
                Ok(b) => b,
                Err(err) => {
                    if plan.migration_mode != EnvMigrationMode::RedirectOnly {
                        cleanup_target_on_failure(&plan.target_dir);
                    }
                    let _ = settle_failed(ledger, &record_id, &err.to_string());
                    return Err(err);
                }
            };
            let conflict_reason = match (*existed_before, current) {
                (true, None) => Some(
                    "config file was removed concurrently during data migration; aborted without overwriting"
                        .to_string(),
                ),
                (true, Some(cur_bytes)) => {
                    let expected = original_bytes.as_deref().unwrap_or_default();
                    if cur_bytes.len() != expected.len()
                        || sha256_hex(&cur_bytes) != sha256_hex(expected)
                    {
                        Some(
                            "config file was modified concurrently during data migration; aborted to preserve user changes"
                                .to_string(),
                        )
                    } else {
                        None
                    }
                }
                (false, Some(_)) => Some(
                    "config file was created concurrently during data migration; aborted to preserve new user file"
                        .to_string(),
                ),
                (false, None) => None,
            };
            if let Some(reason) = conflict_reason {
                if plan.migration_mode != EnvMigrationMode::RedirectOnly {
                    cleanup_target_on_failure(&plan.target_dir);
                }
                let err = ActionError::ConfigRelocateModifiedSinceApply {
                    record_id: record_id.clone(),
                    path: Some(config_path.clone()),
                    reason,
                };
                let _ = settle_failed(ledger, &record_id, &err.to_string());
                return Err(err);
            }
        }
    }

    // Step 4: Mandatory SHA-256 backup under `<data_dir>/config_backups/<record_id>/`
    // BEFORE modifying any config file on disk.
    let mut active_backup_dir_rel = None;
    if has_backup_files {
        if let Err(err) = write_verified_config_backups(&backup_dir_abs, &backup_jobs) {
            if plan.migration_mode != EnvMigrationMode::RedirectOnly {
                cleanup_target_on_failure(&plan.target_dir);
            }
            let _ = settle_failed(ledger, &record_id, &err.to_string());
            return Err(err);
        }
        active_backup_dir_rel = Some(backup_dir_rel.clone());
        let _ = ledger.update_running_progress(
            &record_id,
            migrated_bytes,
            migrated_files,
            active_backup_dir_rel.as_deref(),
            None,
            None,
        );
    }

    // Step 4b: Atomic config file replacement (with in-flight rollback if any write fails).
    let mut applied_config_files: Vec<(PathBuf, bool, Option<Vec<u8>>, String)> = Vec::new();
    let mut cfg_after: Vec<ConfigFileAfterSnapshot> = Vec::new();
    for cp in &internal.config_plans {
        if let ConfigPatchPlan::Write {
            config_path,
            existed_before,
            original_bytes,
            new_bytes,
            ..
        } = cp
        {
            if let Err(err) = atomic_write_config_file(config_path, new_bytes, deps.guard) {
                rollback_in_flight_configs(&applied_config_files, deps.guard);
                if plan.migration_mode != EnvMigrationMode::RedirectOnly {
                    cleanup_target_on_failure(&plan.target_dir);
                }
                let _ = settle_failed(ledger, &record_id, &err.to_string());
                return Err(err);
            }
            let after_sha = sha256_hex(new_bytes);
            applied_config_files.push((
                config_path.clone(),
                *existed_before,
                original_bytes.clone(),
                after_sha.clone(),
            ));
            cfg_after.push(ConfigFileAfterSnapshot {
                config_path: normalize_display_path(config_path),
                after_sha256: after_sha,
            });
        }
    }

    // Step 5: Write `HKCU\Environment` variables (rolling back configs & env on failure).
    let mut applied_env_vars: Vec<(String, Option<EnvRegistryValue>)> = Vec::new();
    let mut env_after: Vec<ConfigEnvAfterSnapshot> = Vec::new();
    for m in &plan.env_mutations {
        let new_val = EnvRegistryValue::sz(&m.new_value);
        if let Err(err) = deps.reg_store.set_value(&m.var_name, &new_val) {
            rollback_in_flight_envs(&applied_env_vars, deps.reg_store);
            rollback_in_flight_configs(&applied_config_files, deps.guard);
            if plan.migration_mode != EnvMigrationMode::RedirectOnly {
                cleanup_target_on_failure(&plan.target_dir);
            }
            let _ = settle_failed(ledger, &record_id, &err.to_string());
            return Err(err);
        }
        applied_env_vars.push((m.var_name.clone(), m.previous_value.clone()));
        env_after.push(ConfigEnvAfterSnapshot {
            var_name: m.var_name.clone(),
            new_value: m.new_value.clone(),
        });
    }

    let mut warnings = plan.warnings.clone();
    let broadcast = if !applied_env_vars.is_empty() {
        let res = deps.broadcaster.broadcast_environment_change()?;
        if let Some(ref w) = res.warning {
            warnings.push(w.clone());
        }
        Some(res)
    } else {
        None
    };

    // Step 6: For `MoveToTarget`, atomically rename source off-path and re-verify SHA-256 before deleting.
    let mut source_removed = false;
    let mut partial_source_retained = false;
    if plan.migration_mode == EnvMigrationMode::MoveToTarget && !copied_sub_roots.is_empty() {
        let mut all_removed = true;
        for (src_sub, _dst_sub, expected_hash) in &copied_sub_roots {
            match safely_remove_verified_source_tree(
                src_sub,
                expected_hash,
                allow_internal_hf_symlinks,
            ) {
                SourceRemovalOutcome::Removed => {}
                SourceRemovalOutcome::RetainedWithWarning(w) => {
                    all_removed = false;
                    partial_source_retained = true;
                    warnings.push(w);
                }
            }
        }
        source_removed = all_removed;
    }

    let cross_volume_moved_bytes =
        if plan.migration_mode != EnvMigrationMode::RedirectOnly && plan.is_cross_volume {
            migrated_bytes
        } else {
            0
        };
    let reclaimed_source_bytes = if plan.migration_mode == EnvMigrationMode::MoveToTarget
        && source_removed
        && plan.is_cross_volume
    {
        migrated_bytes
    } else {
        0
    };

    let final_status = if partial_source_retained {
        RelocationStatus::Partial
    } else {
        RelocationStatus::Active
    };

    let after_state = ConfigRelocateAfterState {
        adapter: plan.adapter,
        adapter_id: plan.adapter_id.clone(),
        migration_mode: plan.migration_mode,
        target_path: normalize_display_path(&plan.target_dir),
        env_vars: env_after,
        config_files: cfg_after,
        source_removed,
        migrated_files,
        migrated_bytes,
        sha256_root: sha256_root.clone(),
    };
    let after_state_json =
        serde_json::to_string(&after_state).map_err(|e| ActionError::CorruptedData {
            message: format!("failed to serialize ConfigRelocateAfterState: {e}"),
        })?;

    let note = if warnings.is_empty() {
        Some(format!("mode={:?}", plan.migration_mode))
    } else {
        Some(warnings.join("; "))
    };
    let (record, _audit) = ledger.finish_record(
        &record_id,
        &RelocationCompletion {
            status: final_status,
            moved_bytes: cross_volume_moved_bytes,
            file_count: migrated_files,
            after_state_json: Some(after_state_json),
            config_backup_path: active_backup_dir_rel.clone(),
            note,
            reclaimed_audit_bytes: reclaimed_source_bytes,
            updated_at_ms: None,
        },
    )?;

    if let Some(cb) = on_progress {
        cb(ActionProgress {
            phase: "completed".to_string(),
            phase_label: "配置改道完成".to_string(),
            files_done: migrated_files,
            files_total: Some(migrated_files),
            bytes_done: migrated_bytes,
            bytes_total: Some(migrated_bytes),
            percent: Some(100),
            cancellable: false,
            current_item: Some(normalize_display_path(&plan.target_dir)),
        });
    }

    Ok(ConfigRelocateReport {
        record_id,
        adapter: plan.adapter,
        adapter_id: plan.adapter_id,
        target_dir: plan.target_dir,
        source_dir: plan.source_dir,
        migration_mode: plan.migration_mode,
        is_cross_volume: plan.is_cross_volume,
        migrated_files,
        migrated_bytes,
        reclaimed_source_bytes,
        cross_volume_moved_bytes,
        source_removed,
        sha256_root,
        modified_env_vars: applied_env_vars.into_iter().map(|(k, _)| k).collect(),
        modified_config_files: applied_config_files
            .into_iter()
            .map(|(p, _, _, _)| p)
            .collect(),
        config_backup_dir_rel: active_backup_dir_rel,
        broadcast,
        advisories: plan.advisories,
        warnings,
        record,
    })
}

/// Rolls back a persisted `RelocationKind::ConfigRelocate` record (`Spec 09 §6.3 item 5`):
/// 1. Verifies whether config files or env vars were manually modified after apply (unless
///    `options.force_overwrite_modified == true`).
/// 2. Verifies SHA-256 integrity of every `.bak` file in `<data_dir>/config_backups/<record_id>/`.
/// 3. Atomically restores `.bak` config files (or deletes files freshly created by DiskPulse).
/// 4. Restores prior `HKCU\Environment` values and broadcasts `WM_SETTINGCHANGE`.
/// 5. Settles `relocation_records` as `rolled_back` + `AuditActionType::RelocationRollback`.
pub fn rollback_config_relocation_with<S, B, L, V, P>(
    record_id: &str,
    options: &ConfigRollbackOptions,
    deps: &ConfigRelocateDeps<'_, S, B, L, V, P>,
    ledger: &mut RelocationLedgerStore,
) -> Result<ConfigRollbackReport, ActionError>
where
    S: EnvRegistryStore,
    B: EnvChangeBroadcaster,
    L: LockInspector,
    V: VolumeProbe,
    P: ProcessNameProbe,
{
    let existing =
        ledger
            .get_record(record_id)?
            .ok_or_else(|| ActionError::RelocationRecordNotFound {
                record_id: record_id.to_string(),
            })?;
    if existing.relocation_kind != RelocationKind::ConfigRelocate {
        return Err(ActionError::InvalidRelocationState {
            record_id: record_id.to_string(),
            current_status: existing.relocation_kind.as_str().to_string(),
            expected: "config_relocate",
        });
    }
    if !existing.can_rollback() {
        return Err(ActionError::InvalidRelocationState {
            record_id: record_id.to_string(),
            current_status: existing.status.as_str().to_string(),
            expected: "reversible active | partial | interrupted",
        });
    }

    let before: ConfigRelocateBeforeState = serde_json::from_str(&existing.before_state_json)
        .map_err(|e| ActionError::CorruptedData {
            message: format!("invalid ConfigRelocateBeforeState JSON: {e}"),
        })?;
    let after: Option<ConfigRelocateAfterState> = existing
        .after_state_json
        .as_deref()
        .map(serde_json::from_str)
        .transpose()
        .map_err(|e| ActionError::CorruptedData {
            message: format!("invalid ConfigRelocateAfterState JSON: {e}"),
        })?;

    // Check running processes for strict Electron apps before rewriting their settings.json.
    if before.adapter.requires_process_stopped_for_config_patch() {
        let running = deps
            .process_probe
            .find_running_processes(before.adapter.process_names())?;
        if !running.is_empty() {
            return Err(running_processes_to_lock_error(
                Path::new(&before.target_path),
                running,
            ));
        }
    }

    // 1. Drift detection against `after_state_json` (protects manual user edits unless forced).
    if !options.force_overwrite_modified {
        if let Some(ref after_state) = after {
            for file_after in &after_state.config_files {
                let path = PathBuf::from(&file_after.config_path);
                let current_bytes = read_raw_bytes_bounded(&path, deps.guard)?;
                match current_bytes {
                    None => {
                        return Err(ActionError::ConfigRelocateModifiedSinceApply {
                            record_id: record_id.to_string(),
                            path: Some(path),
                            reason: "config file was removed after relocation was applied"
                                .to_string(),
                        });
                    }
                    Some(bytes) => {
                        let current_sha = sha256_hex(&bytes);
                        if current_sha != file_after.after_sha256 {
                            return Err(ActionError::ConfigRelocateModifiedSinceApply {
                                record_id: record_id.to_string(),
                                path: Some(path),
                                reason: "config file content hash differs from post-apply snapshot (manual edit detected)".to_string(),
                            });
                        }
                    }
                }
            }
            for env_after in &after_state.env_vars {
                let current_val = deps.reg_store.get_value(&env_after.var_name)?;
                let matches = current_val
                    .as_ref()
                    .is_some_and(|v| v.value == env_after.new_value);
                if !matches {
                    return Err(ActionError::ConfigRelocateModifiedSinceApply {
                        record_id: record_id.to_string(),
                        path: None,
                        reason: format!(
                            "HKCU\\Environment\\{} was modified externally after relocation was applied",
                            env_after.var_name
                        ),
                    });
                }
            }
        }
    }

    // 2. Pre-verify ALL `.bak` backup files and their SHA-256 hashes BEFORE mutating anything.
    let mut verified_restores: Vec<(PathBuf, Vec<u8>)> = Vec::new();
    let mut created_files_to_remove: Vec<PathBuf> = Vec::new();

    for cfg_before in &before.config_files {
        let target_cfg_path = PathBuf::from(&cfg_before.config_path);
        if cfg_before.existed_before {
            let rel = cfg_before.backup_file_rel.as_deref().ok_or_else(|| {
                ActionError::ConfigRelocateBackupCorrupted {
                    record_id: record_id.to_string(),
                    backup_path: deps.data_dir_root.join(CONFIG_BACKUPS_SUBDIR),
                    reason: "missing backup_file_rel in before_state_json".to_string(),
                }
            })?;
            let expected_sha = cfg_before.original_sha256.as_deref().ok_or_else(|| {
                ActionError::ConfigRelocateBackupCorrupted {
                    record_id: record_id.to_string(),
                    backup_path: deps.data_dir_root.join(rel),
                    reason: "missing original_sha256 in before_state_json".to_string(),
                }
            })?;
            let bak_abs = resolve_safe_backup_file_path(deps.data_dir_root, rel, record_id)?;
            let bak_bytes = read_raw_bytes_bounded(&bak_abs, deps.guard)?.ok_or_else(|| {
                ActionError::ConfigRelocateBackupCorrupted {
                    record_id: record_id.to_string(),
                    backup_path: bak_abs.clone(),
                    reason: "backup file no longer exists on disk".to_string(),
                }
            })?;
            let actual_sha = sha256_hex(&bak_bytes);
            if actual_sha != expected_sha {
                return Err(ActionError::ConfigRelocateBackupCorrupted {
                    record_id: record_id.to_string(),
                    backup_path: bak_abs,
                    reason: format!("SHA-256 mismatch (expected {expected_sha}, got {actual_sha})"),
                });
            }
            verified_restores.push((target_cfg_path, bak_bytes));
        } else {
            created_files_to_remove.push(target_cfg_path);
        }
    }

    // 3. Apply verified config restorations atomically.
    let mut restored_config_files = Vec::new();
    for (cfg_path, bak_bytes) in verified_restores {
        atomic_write_config_file(&cfg_path, &bak_bytes, deps.guard)?;
        restored_config_files.push(cfg_path);
    }

    let mut removed_created_config_files = Vec::new();
    for cfg_path in created_files_to_remove {
        match fs::symlink_metadata(&cfg_path) {
            Ok(meta) => {
                if is_metadata_reparse_point(&meta) {
                    return Err(ActionError::ConfigFileSymlinkBlocked {
                        path: cfg_path,
                        reason: "refusing to delete symlink/reparse point during rollback"
                            .to_string(),
                    });
                }
                fs::remove_file(&cfg_path)?;
                removed_created_config_files.push(cfg_path);
            }
            Err(err) if err.kind() == io::ErrorKind::NotFound => {}
            Err(err) => return Err(ActionError::Io(err)),
        }
    }

    // 4. Restore `HKCU\Environment` values and broadcast `WM_SETTINGCHANGE`.
    let mut restored_env_vars = Vec::new();
    let mut deleted_env_vars = Vec::new();
    for env_before in &before.env_vars {
        let clean_var = validate_env_var_name(&env_before.var_name)?;
        match &env_before.previous_value {
            Some(prev) => {
                deps.reg_store.set_value(&clean_var, prev)?;
                restored_env_vars.push(clean_var);
            }
            None => {
                let _ = deps.reg_store.delete_value(&clean_var)?;
                deleted_env_vars.push(clean_var);
            }
        }
    }

    let mut warnings = Vec::new();
    let broadcast = if !restored_env_vars.is_empty() || !deleted_env_vars.is_empty() {
        let res = deps.broadcaster.broadcast_environment_change()?;
        if let Some(ref w) = res.warning {
            warnings.push(w.clone());
        }
        Some(res)
    } else {
        None
    };

    if before.migration_mode != EnvMigrationMode::RedirectOnly {
        warnings.push(format!(
            "已回滚配置与环境变量；此前迁移至 '{}' 的数据目录仍完整保留在目标盘，可按需手动迁回或清理。",
            before.target_path
        ));
    }

    let note = if warnings.is_empty() {
        Some("rolled back config and environment".to_string())
    } else {
        Some(warnings.join("; "))
    };
    let (record, _audit) = ledger.mark_rolled_back(record_id, note.as_deref(), None)?;

    Ok(ConfigRollbackReport {
        record_id: record_id.to_string(),
        adapter: before.adapter,
        adapter_id: before.adapter_id,
        restored_config_files,
        removed_created_config_files,
        restored_env_vars,
        deleted_env_vars,
        broadcast,
        warnings,
        record,
    })
}

// ================================================================================================
// Internal Planning & Execution Engine
// ================================================================================================

struct InternalExecutionPlan {
    config_plans: Vec<ConfigPatchPlan>,
    copy_root_pairs: Vec<(PathBuf, PathBuf)>,
    go_cache_target: Option<PathBuf>,
}

fn build_execution_plan<S, B, L, V, P>(
    req: &ConfigRelocateRequest,
    deps: &ConfigRelocateDeps<'_, S, B, L, V, P>,
) -> Result<(ConfigRelocatePreflightReport, InternalExecutionPlan), ActionError>
where
    S: EnvRegistryStore,
    B: EnvChangeBroadcaster,
    L: LockInspector,
    V: VolumeProbe,
    P: ProcessNameProbe,
{
    let probe = probe_config_adapter_with(req.adapter, deps)?;

    if probe.availability == ConfigRelocateAvailability::DowngradedToGuide {
        return Err(ActionError::ConfigRelocateDowngradedToGuide {
            adapter_id: probe.adapter_id,
            config_path: probe.config_file_path.map(Box::new),
            reason: probe
                .downgrade_reason
                .unwrap_or_else(|| "configuration schema could not be verified safely".to_string()),
            manual_guide: probe.manual_guide,
        });
    }

    // Validate mandatory confirmations (e.g. `confirm_cargo_home_path_impact`).
    if let Some(confirm_key) = req.adapter.required_confirmation_key() {
        let confirmed = req.confirmations.iter().any(|c| c == confirm_key);
        if !confirmed {
            return Err(ActionError::ConfigRelocateConfirmationRequired {
                adapter_id: req.adapter.adapter_id().to_string(),
                confirmation_key: confirm_key,
                reason: "修改 CARGO_HOME 可能影响 PATH 中的 %CARGO_HOME%\\bin，需要显式二次确认。"
                    .to_string(),
            });
        }
    }

    // Validate destination path via PathGuard (local drive, non-UNC, non-blacklisted, no symlink escape).
    let (canon_target, clean_target) = validate_env_redirect_target(&req.target_dir, deps.guard)?;
    let display_target = normalize_display_path(&clean_target);

    let mut clean_go_cache_target = None;
    if req.adapter == ConfigAdapterId::Go {
        if let Some(ref raw_go_cache) = req.go_cache_target {
            let (_, clean_gc) = validate_env_redirect_target(raw_go_cache, deps.guard)?;
            clean_go_cache_target = Some(clean_gc);
        }
    }

    // Check running processes: strict for Electron apps (even RedirectOnly) and MoveToTarget for named services.
    if !probe.running_processes.is_empty()
        && (req.adapter.requires_process_stopped_for_config_patch()
            || req.migration_mode == EnvMigrationMode::MoveToTarget)
    {
        let lock_target = probe
            .config_file_path
            .as_deref()
            .or(probe.detected_source_dir.as_deref())
            .unwrap_or(clean_target.as_path());
        return Err(running_processes_to_lock_error(
            lock_target,
            probe.running_processes,
        ));
    }

    // Build planned env var mutations and config file patch plans.
    let mut env_mutations: Vec<PlannedEnvMutation> = Vec::new();
    let mut config_plans: Vec<ConfigPatchPlan> = Vec::new();
    let mut warnings: Vec<String> = Vec::new();
    let mut conflicts = probe.conflicts.clone();
    let advisories = probe.advisories.clone();

    if let Some(primary_var) = req.adapter.primary_env_var() {
        let clean_var = validate_env_var_name(primary_var)?;
        let prev = deps.reg_store.get_value(&clean_var)?;
        env_mutations.push(PlannedEnvMutation {
            var_name: clean_var,
            new_value: display_target.clone(),
            previous_value: prev,
        });
    }

    match req.adapter {
        ConfigAdapterId::HuggingFace => {
            if req.resolve_conflicts {
                if let Some(prev_hub) = deps.reg_store.get_value("HUGGINGFACE_HUB_CACHE")? {
                    if !prev_hub.value.trim().is_empty() {
                        let clean_var = validate_env_var_name("HUGGINGFACE_HUB_CACHE")?;
                        let hub_target = normalize_display_path(&clean_target.join("hub"));
                        env_mutations.push(PlannedEnvMutation {
                            var_name: clean_var,
                            new_value: hub_target,
                            previous_value: Some(prev_hub),
                        });
                    }
                }
            }
        }
        ConfigAdapterId::Uv | ConfigAdapterId::UvPython => {
            let key = if req.adapter == ConfigAdapterId::Uv {
                "cache-dir"
            } else {
                "python-install-dir"
            };
            let uv_path = resolve_uv_toml_path(deps.env);
            let patch = plan_uv_toml_patch(&uv_path, key, &display_target, deps.guard)?;
            config_plans.push(patch);
        }
        ConfigAdapterId::Pnpm => {
            let rc_path = pnpm_rc_path(deps.env);
            let patch =
                plan_rc_file_patch(&rc_path, "store-dir", &display_target, true, deps.guard)?;
            config_plans.push(patch);
            if req.resolve_conflicts {
                if let Some(prev_store) = deps.reg_store.get_value("NPM_CONFIG_STORE_DIR")? {
                    if !prev_store.value.trim().is_empty() {
                        let clean_var = validate_env_var_name("NPM_CONFIG_STORE_DIR")?;
                        env_mutations.push(PlannedEnvMutation {
                            var_name: clean_var,
                            new_value: display_target.clone(),
                            previous_value: Some(prev_store),
                        });
                    }
                }
            }
        }
        ConfigAdapterId::Npm => {
            let npmrc = deps.env.user_profile.join(".npmrc");
            let patch = plan_rc_file_patch(&npmrc, "cache", &display_target, false, deps.guard)?;
            config_plans.push(patch);
        }
        ConfigAdapterId::Pip => {
            let pip_ini = deps.env.app_data.join("pip").join("pip.ini");
            let patch = plan_pip_ini_patch(&pip_ini, &display_target, deps.guard)?;
            config_plans.push(patch);
        }
        ConfigAdapterId::CondaPkgs | ConfigAdapterId::CondaEnvs => {
            let key = if req.adapter == ConfigAdapterId::CondaPkgs {
                "pkgs_dirs"
            } else {
                "envs_dirs"
            };
            let condarc = deps.env.user_profile.join(".condarc");
            let patch = plan_condarc_patch(&condarc, key, &display_target, deps.guard)?;
            config_plans.push(patch);
        }
        ConfigAdapterId::Maven => {
            let settings_xml = deps.env.user_profile.join(".m2").join("settings.xml");
            let patch = plan_maven_settings_patch(&settings_xml, &display_target, deps.guard)?;
            config_plans.push(patch);
        }
        ConfigAdapterId::Go => {
            let go_env_path = deps.env.app_data.join("go").join("env");
            let go_cache_str = clean_go_cache_target.as_deref().map(normalize_display_path);
            let patch = plan_go_env_patch(
                &go_env_path,
                &display_target,
                go_cache_str.as_deref(),
                deps.guard,
            )?;
            config_plans.push(patch);
            if req.resolve_conflicts {
                if let Some(prev_mod) = deps.reg_store.get_value("GOMODCACHE")? {
                    if !prev_mod.value.trim().is_empty() {
                        let clean_var = validate_env_var_name("GOMODCACHE")?;
                        env_mutations.push(PlannedEnvMutation {
                            var_name: clean_var,
                            new_value: display_target.clone(),
                            previous_value: Some(prev_mod),
                        });
                    }
                }
                if let Some(ref gc_val) = go_cache_str {
                    if let Some(prev_gc) = deps.reg_store.get_value("GOCACHE")? {
                        if !prev_gc.value.trim().is_empty() {
                            let clean_var = validate_env_var_name("GOCACHE")?;
                            env_mutations.push(PlannedEnvMutation {
                                var_name: clean_var,
                                new_value: gc_val.clone(),
                                previous_value: Some(prev_gc),
                            });
                        }
                    }
                }
            }
        }
        ConfigAdapterId::LmStudio => {
            let cfg_path = probe.config_file_path.clone().ok_or_else(|| {
                ActionError::ConfigRelocateDowngradedToGuide {
                    adapter_id: req.adapter.adapter_id().to_string(),
                    config_path: None,
                    reason: "LM Studio settings.json path not found".to_string(),
                    manual_guide: req.adapter.manual_guide().to_string(),
                }
            })?;
            let patch = plan_json_known_key_patch(
                &cfg_path,
                &["downloadsFolder", "modelsDirectory"],
                &display_target,
                deps.guard,
            )?;
            config_plans.push(patch);
        }
        ConfigAdapterId::Jan => {
            let cfg_path = probe.config_file_path.clone().ok_or_else(|| {
                ActionError::ConfigRelocateDowngradedToGuide {
                    adapter_id: req.adapter.adapter_id().to_string(),
                    config_path: None,
                    reason: "Jan settings.json path not found".to_string(),
                    manual_guide: req.adapter.manual_guide().to_string(),
                }
            })?;
            let patch = plan_json_known_key_patch(
                &cfg_path,
                &["data_folder"],
                &display_target,
                deps.guard,
            )?;
            config_plans.push(patch);
        }
        ConfigAdapterId::Ollama
        | ConfigAdapterId::ModelScope
        | ConfigAdapterId::Torch
        | ConfigAdapterId::Triton
        | ConfigAdapterId::Gradle
        | ConfigAdapterId::Cargo => {}
    }

    // Any config patch downgrading aborts preflight cleanly with manual guidance.
    let mut config_mutations = Vec::new();
    for cp in &config_plans {
        match cp {
            ConfigPatchPlan::NoChange => {}
            ConfigPatchPlan::Downgrade {
                config_path,
                reason,
            } => {
                return Err(ActionError::ConfigRelocateDowngradedToGuide {
                    adapter_id: req.adapter.adapter_id().to_string(),
                    config_path: config_path.clone().map(Box::new),
                    reason: reason.clone(),
                    manual_guide: req.adapter.manual_guide().to_string(),
                });
            }
            ConfigPatchPlan::Write {
                config_path,
                format_label,
                existed_before,
                previous_value,
                new_value,
                ..
            } => {
                config_mutations.push(PlannedConfigFileMutation {
                    config_path: config_path.clone(),
                    format_label: (*format_label).to_string(),
                    existed_before: *existed_before,
                    previous_value: previous_value.clone(),
                    new_value: new_value.clone(),
                });
            }
        }
    }

    // Determine effective Cargo scope.
    let effective_cargo_scope = if req.adapter == ConfigAdapterId::Cargo {
        if req.migration_mode == EnvMigrationMode::RedirectOnly {
            CargoMigrationScope::RedirectOnly
        } else if req.cargo_scope == CargoMigrationScope::RedirectOnly {
            CargoMigrationScope::RegistryAndGitOnly
        } else {
            req.cargo_scope
        }
    } else {
        CargoMigrationScope::RedirectOnly
    };

    // Validate optional data migration source/target & free space.
    let mut resolved_source_dir: Option<PathBuf> = None;
    let mut copy_root_pairs: Vec<(PathBuf, PathBuf)> = Vec::new();
    let mut source_physical_bytes = 0u64;
    let mut source_logical_bytes = 0u64;
    let mut source_file_count = 0u64;
    let mut is_cross_volume = false;
    let mut lock_truncated = false;
    let mut has_hub_symlinks = probe.has_hub_symlinks;
    let mut hub_symlink_count = probe.hub_symlink_count;

    if req.migration_mode != EnvMigrationMode::RedirectOnly {
        let raw_src = req
            .source_dir
            .as_deref()
            .or(probe.detected_source_dir.as_deref())
            .ok_or_else(|| ActionError::InvalidPath {
                path: String::new(),
                reason: format!(
                    "migration_mode {:?} requires an existing source_dir",
                    req.migration_mode
                ),
            })?;
        let clean_src = validate_migration_source(raw_src, &canon_target, deps.guard)?;
        ensure_target_dir_empty_or_absent(&clean_target)?;
        is_cross_volume = !paths_on_same_drive(&clean_src, &clean_target);

        if req.adapter == ConfigAdapterId::Pnpm && is_cross_volume {
            conflicts.push(ConfigConflict {
                kind: ConfigConflictKind::CrossVolumeHardlinkDegradation,
                source_label: format!("{} -> {}", clean_src.display(), clean_target.display()),
                current_value: None,
                auto_resolvable: false,
                message:
                    "pnpm store 跨盘后，不同盘上的项目无法再硬链接复用，将自动退化为文件复制。"
                        .to_string(),
            });
        }

        if req.adapter == ConfigAdapterId::Cargo
            && effective_cargo_scope == CargoMigrationScope::RegistryAndGitOnly
        {
            for sub in ["registry", "git"] {
                let candidate = clean_src.join(sub);
                if fs::symlink_metadata(&candidate)
                    .map(|m| m.is_dir() && !is_metadata_reparse_point(&m))
                    .unwrap_or(false)
                {
                    copy_root_pairs.push((candidate, clean_target.join(sub)));
                }
            }
            if copy_root_pairs.is_empty() {
                warnings.push(
                    "源 CARGO_HOME 中未找到 registry/ 或 git/ 子目录，将仅切换 CARGO_HOME 环境变量。".to_string(),
                );
            }
        } else {
            copy_root_pairs.push((clean_src.clone(), clean_target.clone()));
        }

        let allow_hf_symlinks = req.adapter == ConfigAdapterId::HuggingFace;
        for (src_sub, _) in &copy_root_pairs {
            let stats = measure_tree_for_relocate(src_sub, allow_hf_symlinks)?;
            source_physical_bytes = source_physical_bytes.saturating_add(stats.physical_bytes);
            source_logical_bytes = source_logical_bytes.saturating_add(stats.logical_bytes);
            source_file_count = source_file_count.saturating_add(stats.file_count);
            if stats.internal_symlinks > 0 {
                has_hub_symlinks = true;
                hub_symlink_count = hub_symlink_count.max(stats.internal_symlinks);
            }

            if req.migration_mode == EnvMigrationMode::MoveToTarget {
                let lock_report = deps
                    .lock_inspector
                    .inspect_path(src_sub, &deps.lock_options)?;
                if lock_report.truncated {
                    lock_truncated = true;
                }
                lock_report.ensure_unlocked()?;
            }
        }

        let copy_budget = source_physical_bytes.max(source_logical_bytes);
        let required = copy_budget
            .saturating_mul(100u64.saturating_add(deps.free_space_margin_percent))
            .div_ceil(100);
        if required > 0 {
            let available = deps.volume_probe.available_space(&clean_target)?;
            if available <= required {
                return Err(ActionError::InsufficientSpace {
                    path: clean_target,
                    required_bytes: required.saturating_add(1),
                    available_bytes: available,
                });
            }
        }

        resolved_source_dir = Some(clean_src);
    } else if req.adapter == ConfigAdapterId::Pnpm {
        if let Some(ref detected) = probe.detected_source_dir {
            if !paths_on_same_drive(detected, &clean_target) {
                conflicts.push(ConfigConflict {
                    kind: ConfigConflictKind::CrossVolumeHardlinkDegradation,
                    source_label: format!("{} -> {}", detected.display(), clean_target.display()),
                    current_value: None,
                    auto_resolvable: false,
                    message:
                        "目标 pnpm store 与现有目录不在同一卷：后续跨卷项目硬链接将退化为复制。"
                            .to_string(),
                });
            }
        }
    }

    let expected_reclaimed_bytes =
        if req.migration_mode == EnvMigrationMode::MoveToTarget && is_cross_volume {
            source_physical_bytes
        } else {
            0
        };

    let report = ConfigRelocatePreflightReport {
        adapter: req.adapter,
        adapter_id: req.adapter.adapter_id().to_string(),
        display_name: req.adapter.display_name().to_string(),
        target_dir: clean_target,
        source_dir: resolved_source_dir,
        migration_mode: req.migration_mode,
        cargo_scope: effective_cargo_scope,
        env_mutations,
        config_mutations,
        source_physical_bytes,
        source_logical_bytes,
        source_file_count,
        is_cross_volume,
        expected_reclaimed_bytes,
        lock_truncated,
        conflicts,
        advisories,
        warnings,
        has_hub_symlinks,
        hub_symlink_count,
    };

    Ok((
        report,
        InternalExecutionPlan {
            config_plans,
            copy_root_pairs,
            go_cache_target: clean_go_cache_target,
        },
    ))
}

fn running_processes_to_lock_error(path: &Path, running: Vec<RunningProcessInfo>) -> ActionError {
    let processes = running
        .into_iter()
        .map(|p| LockingProcess {
            pid: p.pid,
            process_start_time_100ns: 0,
            app_name: p.exe_name.clone(),
            service_short_name: None,
            app_type: LockingAppType::OtherWindow,
            session_id: 0,
            restartable: true,
            executable_path: Some(p.exe_name),
        })
        .collect();
    ActionError::LockedByProcesses {
        path: path.to_path_buf(),
        processes,
    }
}

fn settle_failed(
    ledger: &mut RelocationLedgerStore,
    record_id: &str,
    reason: &str,
) -> Result<(), ActionError> {
    let _ = ledger.finish_record(
        record_id,
        &RelocationCompletion {
            status: RelocationStatus::Failed,
            moved_bytes: 0,
            file_count: 0,
            after_state_json: None,
            config_backup_path: None,
            note: Some(reason.to_string()),
            reclaimed_audit_bytes: 0,
            updated_at_ms: None,
        },
    )?;
    Ok(())
}

// ================================================================================================
// Config Path Resolution Helpers
// ================================================================================================

fn pnpm_rc_path(env: &ConfigRelocateEnv) -> PathBuf {
    env.local_app_data.join("pnpm").join("config").join("rc")
}

fn resolve_uv_toml_path(env: &ConfigRelocateEnv) -> PathBuf {
    let appdata_path = env.app_data.join("uv").join("uv.toml");
    if fs::symlink_metadata(&appdata_path).is_ok() {
        return appdata_path;
    }
    let dot_config_path = env.user_profile.join(".config").join("uv").join("uv.toml");
    if fs::symlink_metadata(&dot_config_path).is_ok() {
        return dot_config_path;
    }
    appdata_path
}

fn compute_effective_current_path(
    adapter: ConfigAdapterId,
    env_val: Option<&str>,
    cfg_val: Option<&str>,
    env: &ConfigRelocateEnv,
) -> Option<PathBuf> {
    let non_empty = |opt: Option<&str>| -> Option<PathBuf> {
        opt.map(str::trim)
            .filter(|s| !s.is_empty())
            .map(PathBuf::from)
    };
    match adapter {
        ConfigAdapterId::Pnpm
        | ConfigAdapterId::Maven
        | ConfigAdapterId::LmStudio
        | ConfigAdapterId::Jan => {
            non_empty(cfg_val).or_else(|| detect_default_source_dir(adapter, env))
        }
        ConfigAdapterId::Go => non_empty(env_val)
            .or_else(|| non_empty(cfg_val))
            .or_else(|| detect_default_source_dir(adapter, env)),
        ConfigAdapterId::Uv
        | ConfigAdapterId::UvPython
        | ConfigAdapterId::Npm
        | ConfigAdapterId::Pip
        | ConfigAdapterId::CondaPkgs
        | ConfigAdapterId::CondaEnvs => non_empty(cfg_val)
            .or_else(|| non_empty(env_val))
            .or_else(|| detect_default_source_dir(adapter, env)),
        _ => non_empty(env_val).or_else(|| detect_default_source_dir(adapter, env)),
    }
}

fn detect_default_source_dir(adapter: ConfigAdapterId, env: &ConfigRelocateEnv) -> Option<PathBuf> {
    let candidates: Vec<PathBuf> = match adapter {
        ConfigAdapterId::Ollama => vec![env.user_profile.join(".ollama").join("models")],
        ConfigAdapterId::HuggingFace => {
            vec![env.user_profile.join(".cache").join("huggingface")]
        }
        ConfigAdapterId::ModelScope => vec![env.user_profile.join(".cache").join("modelscope")],
        ConfigAdapterId::Torch => vec![env.user_profile.join(".cache").join("torch")],
        ConfigAdapterId::Triton => vec![env.user_profile.join(".triton").join("cache")],
        ConfigAdapterId::Uv => vec![
            env.local_app_data.join("uv").join("cache"),
            env.user_profile.join(".cache").join("uv"),
        ],
        ConfigAdapterId::UvPython => vec![env.app_data.join("uv").join("python")],
        ConfigAdapterId::Pnpm => vec![
            env.local_app_data.join("pnpm").join("store"),
            env.local_app_data.join("pnpm-store"),
        ],
        ConfigAdapterId::Npm => vec![
            env.local_app_data.join("npm-cache"),
            env.app_data.join("npm-cache"),
        ],
        ConfigAdapterId::Pip => vec![env.local_app_data.join("pip").join("Cache")],
        ConfigAdapterId::CondaPkgs => vec![
            env.user_profile.join(".conda").join("pkgs"),
            env.user_profile.join("miniconda3").join("pkgs"),
            env.user_profile.join("anaconda3").join("pkgs"),
        ],
        ConfigAdapterId::CondaEnvs => vec![
            env.user_profile.join(".conda").join("envs"),
            env.user_profile.join("miniconda3").join("envs"),
            env.user_profile.join("anaconda3").join("envs"),
        ],
        ConfigAdapterId::Maven => vec![env.user_profile.join(".m2").join("repository")],
        ConfigAdapterId::Go => vec![env.user_profile.join("go").join("pkg").join("mod")],
        ConfigAdapterId::Gradle => vec![env.user_profile.join(".gradle")],
        ConfigAdapterId::Cargo => vec![env.user_profile.join(".cargo")],
        ConfigAdapterId::LmStudio => vec![
            env.user_profile.join(".lmstudio").join("models"),
            env.user_profile
                .join(".cache")
                .join("lm-studio")
                .join("models"),
        ],
        ConfigAdapterId::Jan => vec![
            env.user_profile.join("jan").join("models"),
            env.app_data.join("Jan").join("data").join("models"),
        ],
    };

    candidates
        .iter()
        .find(|p| fs::symlink_metadata(p).map(|m| m.is_dir()).unwrap_or(false))
        .cloned()
        .or_else(|| candidates.into_iter().next())
}

// ================================================================================================
// Bounded Safe File IO, Backup & Atomic Replacement (`Spec 09 §6.3`)
// ================================================================================================

struct BoundedConfigText {
    raw_bytes: Vec<u8>,
    text: String,
    has_bom: bool,
    eol: &'static str,
}

fn read_raw_bytes_bounded(path: &Path, guard: &PathGuard) -> Result<Option<Vec<u8>>, ActionError> {
    let meta = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(err) => return Err(ActionError::Io(err)),
    };
    if is_metadata_reparse_point(&meta) {
        return Err(ActionError::ConfigFileSymlinkBlocked {
            path: path.to_path_buf(),
            reason: "config file is a symlink or reparse point".to_string(),
        });
    }
    if !meta.is_file() {
        return Err(ActionError::ConfigFileSymlinkBlocked {
            path: path.to_path_buf(),
            reason: "config target path is not a regular file".to_string(),
        });
    }
    if meta.len() > MAX_CONFIG_FILE_BYTES {
        return Err(ActionError::ConfigFileTooLarge {
            path: path.to_path_buf(),
            size_bytes: meta.len(),
            max_bytes: MAX_CONFIG_FILE_BYTES,
        });
    }

    // Verify resolved real path does not escape into protected system roots or UNC shares.
    if let Some(resolved) = resolve_real_path_if_exists(path)? {
        if let Some(s) = resolved.to_str() {
            let canon = guard.ensure_delete_allowed(s)?;
            if canon.starts_with(r"\\") {
                return Err(ActionError::ConfigFileSymlinkBlocked {
                    path: path.to_path_buf(),
                    reason: "config path resolves to a UNC network share".to_string(),
                });
            }
        }
    }

    let file = File::open(path)?;
    let mut buf = Vec::with_capacity((meta.len() as usize).min(64 * 1024));
    file.take(MAX_CONFIG_FILE_BYTES + 1).read_to_end(&mut buf)?;
    if (buf.len() as u64) > MAX_CONFIG_FILE_BYTES {
        return Err(ActionError::ConfigFileTooLarge {
            path: path.to_path_buf(),
            size_bytes: buf.len() as u64,
            max_bytes: MAX_CONFIG_FILE_BYTES,
        });
    }
    Ok(Some(buf))
}

fn read_config_file_bounded(
    path: &Path,
    guard: &PathGuard,
) -> Result<Option<BoundedConfigText>, ActionError> {
    let Some(raw_bytes) = read_raw_bytes_bounded(path, guard)? else {
        return Ok(None);
    };
    if raw_bytes.contains(&0) {
        return Err(ActionError::ConfigRelocateDowngradedToGuide {
            adapter_id: "config_file".to_string(),
            config_path: Some(Box::new(path.to_path_buf())),
            reason: "config file contains NUL bytes (binary or corrupted file)".to_string(),
            manual_guide: "请人工检查配置文件编码与完整性。".to_string(),
        });
    }
    let full = String::from_utf8(raw_bytes.clone()).map_err(|_| {
        ActionError::ConfigRelocateDowngradedToGuide {
            adapter_id: "config_file".to_string(),
            config_path: Some(Box::new(path.to_path_buf())),
            reason: "config file is not valid UTF-8".to_string(),
            manual_guide: "请人工将配置文件转为 UTF-8 编码后再编辑。".to_string(),
        }
    })?;
    let (has_bom, stripped) = match full.strip_prefix('\u{FEFF}') {
        Some(rest) => (true, rest.to_string()),
        None => (false, full),
    };
    let eol = if stripped.contains("\r\n") {
        "\r\n"
    } else {
        "\n"
    };
    Ok(Some(BoundedConfigText {
        raw_bytes,
        text: stripped,
        has_bom,
        eol,
    }))
}

fn encode_config_bytes(text: &str, has_bom: bool) -> Vec<u8> {
    if has_bom {
        let mut out = Vec::with_capacity(3 + text.len());
        out.extend_from_slice(&[0xEF, 0xBB, 0xBF]);
        out.extend_from_slice(text.as_bytes());
        out
    } else {
        text.as_bytes().to_vec()
    }
}

fn sha256_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hex_encode(&hasher.finalize())
}

fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0F) as usize] as char);
    }
    out
}

fn unique_backup_filename(config_path: &Path, used: &mut BTreeSet<String>) -> String {
    let raw_leaf = config_path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("config");
    let sanitized: String = raw_leaf
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_') {
                c
            } else {
                '_'
            }
        })
        .collect();
    let base = if sanitized.is_empty() {
        "config".to_string()
    } else {
        sanitized
    };
    let first = format!("{base}.bak");
    if used.insert(first.clone()) {
        return first;
    }
    for idx in 2..=999 {
        let candidate = format!("{base}.{idx}.bak");
        if used.insert(candidate.clone()) {
            return candidate;
        }
    }
    format!("{base}.{}.bak", current_epoch_ms())
}

fn write_verified_config_backups(
    backup_dir_abs: &Path,
    jobs: &[(PathBuf, Vec<u8>, String, String)],
) -> Result<(), ActionError> {
    fs::create_dir_all(backup_dir_abs)?;
    for (bak_path, bytes, expected_sha, _) in jobs {
        let mut f = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .open(bak_path)?;
        f.write_all(bytes)?;
        f.sync_all()?;
        drop(f);

        // Re-read backup from disk and confirm SHA-256 matches original bytes verbatim.
        let verify_bytes = fs::read(bak_path)?;
        let actual_sha = sha256_hex(&verify_bytes);
        if actual_sha != *expected_sha {
            return Err(ActionError::CorruptedData {
                message: format!(
                    "config backup SHA-256 verification failed for '{}' (expected {expected_sha}, got {actual_sha})",
                    bak_path.display()
                ),
            });
        }
    }
    Ok(())
}

fn resolve_safe_backup_file_path(
    data_dir_root: &Path,
    rel: &str,
    record_id: &str,
) -> Result<PathBuf, ActionError> {
    let normalized = rel.replace('\\', "/");
    if !normalized.starts_with(&format!("{CONFIG_BACKUPS_SUBDIR}/")) {
        return Err(ActionError::ConfigRelocateBackupCorrupted {
            record_id: record_id.to_string(),
            backup_path: PathBuf::from(rel),
            reason: "backup path escapes config_backups directory".to_string(),
        });
    }
    let rel_path = Path::new(rel);
    for comp in rel_path.components() {
        match comp {
            Component::Normal(_) => {}
            _ => {
                return Err(ActionError::ConfigRelocateBackupCorrupted {
                    record_id: record_id.to_string(),
                    backup_path: PathBuf::from(rel),
                    reason: "backup path contains forbidden traversal or root component"
                        .to_string(),
                });
            }
        }
    }
    Ok(data_dir_root.join(rel_path))
}

/// Atomically writes `bytes` to `target_path` by writing `<leaf>.diskpulse_tmp.<pid>.<seq>` in
/// the same directory, flushing via `sync_all()`, and performing an atomic OS replace.
pub fn atomic_write_config_file(
    target_path: &Path,
    bytes: &[u8],
    guard: &PathGuard,
) -> Result<(), ActionError> {
    if (bytes.len() as u64) > MAX_CONFIG_FILE_BYTES {
        return Err(ActionError::ConfigFileTooLarge {
            path: target_path.to_path_buf(),
            size_bytes: bytes.len() as u64,
            max_bytes: MAX_CONFIG_FILE_BYTES,
        });
    }

    // Refuse symlinks on target_path itself.
    match fs::symlink_metadata(target_path) {
        Ok(meta) => {
            if is_metadata_reparse_point(&meta) || !meta.is_file() {
                return Err(ActionError::ConfigFileSymlinkBlocked {
                    path: target_path.to_path_buf(),
                    reason: "target config path is a symlink or non-file".to_string(),
                });
            }
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => {}
        Err(err) => return Err(ActionError::Io(err)),
    }

    let parent = target_path
        .parent()
        .ok_or_else(|| ActionError::InvalidPath {
            path: target_path.display().to_string(),
            reason: "config file path has no parent directory".to_string(),
        })?;
    fs::create_dir_all(parent)?;

    let leaf = target_path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("config");

    if let Some(resolved_parent) = resolve_real_path_if_exists(parent)? {
        let resolved_target = resolved_parent.join(leaf);
        if let Some(s) = resolved_target.to_str() {
            let canon = guard.ensure_delete_allowed(s)?;
            if canon.starts_with(r"\\") {
                return Err(ActionError::ConfigFileSymlinkBlocked {
                    path: target_path.to_path_buf(),
                    reason: "config parent directory resolves to a UNC share".to_string(),
                });
            }
        }
    }

    let seq = ATOMIC_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp_path = parent.join(format!("{leaf}.diskpulse_tmp.{}.{seq}", std::process::id()));

    let write_res = (|| -> io::Result<()> {
        let mut f = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp_path)?;
        f.write_all(bytes)?;
        f.sync_all()?;
        Ok(())
    })();
    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(ActionError::Io(err));
    }

    if let Err(err) = atomic_replace_path(&tmp_path, target_path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(ActionError::Io(err));
    }
    Ok(())
}

fn atomic_replace_path(tmp_path: &Path, target_path: &Path) -> io::Result<()> {
    #[cfg(windows)]
    {
        use std::os::windows::ffi::OsStrExt;
        use windows::core::PCWSTR;
        use windows::Win32::Storage::FileSystem::{
            MoveFileExW, MOVEFILE_REPLACE_EXISTING, MOVEFILE_WRITE_THROUGH,
        };

        let src_wide: Vec<u16> = tmp_path
            .as_os_str()
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();
        let dst_wide: Vec<u16> = target_path
            .as_os_str()
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();
        // SAFETY: Both pointers are valid null-terminated UTF-16 buffers alive for the duration of MoveFileExW.
        let res = unsafe {
            MoveFileExW(
                PCWSTR(src_wide.as_ptr()),
                PCWSTR(dst_wide.as_ptr()),
                MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH,
            )
        };
        res.map_err(|_| io::Error::last_os_error())
    }
    #[cfg(not(windows))]
    {
        fs::rename(tmp_path, target_path)
    }
}

fn rollback_in_flight_configs(
    applied: &[(PathBuf, bool, Option<Vec<u8>>, String)],
    guard: &PathGuard,
) {
    for (path, existed_before, orig_bytes, _) in applied.iter().rev() {
        if *existed_before {
            if let Some(bytes) = orig_bytes {
                let _ = atomic_write_config_file(path, bytes, guard);
            }
        } else {
            let _ = fs::remove_file(path);
        }
    }
}

fn rollback_in_flight_envs<S: EnvRegistryStore>(
    applied: &[(String, Option<EnvRegistryValue>)],
    store: &S,
) {
    for (var, prev) in applied.iter().rev() {
        match prev {
            Some(v) => {
                let _ = store.set_value(var, v);
            }
            None => {
                let _ = store.delete_value(var);
            }
        }
    }
}

// ================================================================================================
// Structured Format Parsers & Comment-Preserving Patchers (Zero Extra Parser Crates)
// ================================================================================================

fn paths_equal_ci(a: &str, b: &str) -> bool {
    let norm = |s: &str| -> String {
        s.trim()
            .trim_matches('"')
            .trim_matches('\'')
            .replace('/', "\\")
            .trim_end_matches('\\')
            .to_ascii_lowercase()
    };
    norm(a) == norm(b)
}

fn has_forbidden_value_chars(val: &str) -> bool {
    val.chars().any(|c| matches!(c, '\0' | '\r' | '\n'))
}

// ---- 1. `.npmrc` & `pnpm/config/rc` ------------------------------------------------------------

fn inspect_rc_key(content: &str, target_key: &str) -> Result<Option<String>, String> {
    let mut found: Option<String> = None;
    let mut match_count = 0usize;

    for (idx, raw_line) in content.lines().enumerate() {
        let trimmed = raw_line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with(';') {
            continue;
        }
        if trimmed.starts_with('[') && trimmed.ends_with(']') {
            return Err(format!(
                "line {} uses unsupported INI section header '{}' in rc file",
                idx + 1,
                trimmed
            ));
        }
        let Some((lhs, rhs)) = trimmed.split_once('=') else {
            return Err(format!(
                "line {} has unparseable rc syntax (missing '=')",
                idx + 1
            ));
        };
        let key = lhs.trim();
        if key.is_empty() || key.contains(char::is_whitespace) {
            return Err(format!("line {} has invalid rc key '{}'", idx + 1, key));
        }
        let val = parse_rc_value(rhs.trim())
            .map_err(|e| format!("line {} has invalid rc value: {e}", idx + 1))?;
        if key.eq_ignore_ascii_case(target_key) {
            match_count += 1;
            if match_count > 1 {
                return Err(format!(
                    "rc file declares duplicate '{target_key}' entries; refusing ambiguous edit"
                ));
            }
            found = Some(val);
        }
    }
    Ok(found)
}

fn parse_rc_value(raw: &str) -> Result<String, &'static str> {
    if raw.is_empty() {
        return Ok(String::new());
    }
    if let Some(rest) = raw.strip_prefix('"') {
        if let Some(inner) = rest.strip_suffix('"') {
            return Ok(inner.to_string());
        }
        return Err("unclosed double quote");
    }
    if let Some(rest) = raw.strip_prefix('\'') {
        if let Some(inner) = rest.strip_suffix('\'') {
            return Ok(inner.to_string());
        }
        return Err("unclosed single quote");
    }
    if raw.starts_with('{') || raw.starts_with('[') {
        return Err("unsupported structured literal in rc value");
    }
    Ok(raw.to_string())
}

fn format_rc_value(val: &str) -> String {
    if val.contains(' ') || val.contains('#') || val.contains(';') {
        format!("\"{val}\"")
    } else {
        val.to_string()
    }
}

fn plan_rc_file_patch(
    path: &Path,
    target_key: &str,
    new_target: &str,
    create_if_missing: bool,
    guard: &PathGuard,
) -> Result<ConfigPatchPlan, ActionError> {
    if has_forbidden_value_chars(new_target) {
        return Ok(ConfigPatchPlan::Downgrade {
            config_path: Some(path.to_path_buf()),
            reason: "target path contains newline or NUL control characters".to_string(),
        });
    }
    let existing = match read_config_file_bounded(path, guard) {
        Ok(v) => v,
        Err(err) => {
            return Ok(ConfigPatchPlan::Downgrade {
                config_path: Some(path.to_path_buf()),
                reason: err.to_string(),
            });
        }
    };

    let formatted_val = format_rc_value(new_target);
    match existing {
        None => {
            if !create_if_missing {
                return Ok(ConfigPatchPlan::NoChange);
            }
            let text = format!("{target_key}={formatted_val}\r\n");
            Ok(ConfigPatchPlan::Write {
                config_path: path.to_path_buf(),
                format_label: "rc_kv",
                existed_before: false,
                original_bytes: None,
                new_bytes: text.into_bytes(),
                previous_value: None,
                new_value: new_target.to_string(),
            })
        }
        Some(bounded) => {
            let previous_value = match inspect_rc_key(&bounded.text, target_key) {
                Ok(v) => v,
                Err(reason) => {
                    return Ok(ConfigPatchPlan::Downgrade {
                        config_path: Some(path.to_path_buf()),
                        reason,
                    });
                }
            };
            let mut out_lines: Vec<String> = Vec::new();
            let mut replaced = false;
            for line in bounded.text.lines() {
                let trimmed = line.trim();
                if !trimmed.is_empty() && !trimmed.starts_with('#') && !trimmed.starts_with(';') {
                    if let Some((lhs, _)) = trimmed.split_once('=') {
                        if lhs.trim().eq_ignore_ascii_case(target_key) {
                            let indent_len = line.len() - line.trim_start().len();
                            let indent = &line[..indent_len];
                            out_lines.push(format!("{indent}{target_key}={formatted_val}"));
                            replaced = true;
                            continue;
                        }
                    }
                }
                out_lines.push(line.to_string());
            }
            if !replaced {
                out_lines.push(format!("{target_key}={formatted_val}"));
            }
            let mut joined = out_lines.join(bounded.eol);
            if bounded.text.ends_with('\n') || !replaced {
                joined.push_str(bounded.eol);
            }
            Ok(ConfigPatchPlan::Write {
                config_path: path.to_path_buf(),
                format_label: "rc_kv",
                existed_before: true,
                original_bytes: Some(bounded.raw_bytes),
                new_bytes: encode_config_bytes(&joined, bounded.has_bom),
                previous_value,
                new_value: new_target.to_string(),
            })
        }
    }
}

// ---- 2. `pip.ini` (`[global] cache-dir`) -------------------------------------------------------

fn is_pip_cache_dir_key(key: &str) -> bool {
    key.eq_ignore_ascii_case("cache-dir") || key.eq_ignore_ascii_case("cache_dir")
}

fn inspect_pip_ini_cache_dir(content: &str) -> Result<Option<String>, String> {
    let mut current_section: Option<String> = None;
    let mut found: Option<String> = None;
    let mut found_count = 0usize;
    let mut last_key_in_global_was_cache_dir = false;

    for (idx, line) in content.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with(';') {
            continue;
        }
        // Indented continuation line
        if line.starts_with(' ') || line.starts_with('\t') {
            if current_section.is_none() {
                return Err(format!(
                    "line {} is indented outside any INI section",
                    idx + 1
                ));
            }
            if last_key_in_global_was_cache_dir {
                return Err(format!(
                    "line {} uses multiline continuation for [global] cache-dir",
                    idx + 1
                ));
            }
            continue;
        }
        last_key_in_global_was_cache_dir = false;

        if let Some(rest) = trimmed.strip_prefix('[') {
            let Some(sec) = rest.strip_suffix(']') else {
                return Err(format!("line {} has unclosed INI section header", idx + 1));
            };
            let sec_name = sec.trim();
            if sec_name.is_empty() {
                return Err(format!("line {} has empty INI section header", idx + 1));
            }
            current_section = Some(sec_name.to_ascii_lowercase());
            continue;
        }

        if current_section.is_none() {
            return Err(format!(
                "line {} defines a key outside any [section] in pip.ini",
                idx + 1
            ));
        }

        let sep_pos = trimmed.find(['=', ':']).ok_or_else(|| {
            format!(
                "line {} has unparseable INI line (missing '=' or ':')",
                idx + 1
            )
        })?;
        let key = trimmed[..sep_pos].trim();
        let val = trimmed[sep_pos + 1..].trim();
        if key.is_empty() {
            return Err(format!("line {} has empty INI key", idx + 1));
        }
        if current_section.as_deref() == Some("global") && is_pip_cache_dir_key(key) {
            found_count += 1;
            if found_count > 1 {
                return Err(
                    "pip.ini declares duplicate cache-dir keys under [global]; refusing ambiguous edit"
                        .to_string(),
                );
            }
            last_key_in_global_was_cache_dir = true;
            found = Some(val.to_string());
        }
    }
    Ok(found)
}

fn plan_pip_ini_patch(
    path: &Path,
    new_target: &str,
    guard: &PathGuard,
) -> Result<ConfigPatchPlan, ActionError> {
    if has_forbidden_value_chars(new_target) {
        return Ok(ConfigPatchPlan::Downgrade {
            config_path: Some(path.to_path_buf()),
            reason: "target path contains newline or NUL control characters".to_string(),
        });
    }
    let existing = match read_config_file_bounded(path, guard) {
        Ok(v) => v,
        Err(err) => {
            return Ok(ConfigPatchPlan::Downgrade {
                config_path: Some(path.to_path_buf()),
                reason: err.to_string(),
            });
        }
    };
    let Some(bounded) = existing else {
        // When pip.ini does not exist, `HKCU\Environment\PIP_CACHE_DIR` alone works cleanly.
        return Ok(ConfigPatchPlan::NoChange);
    };

    let previous_value = match inspect_pip_ini_cache_dir(&bounded.text) {
        Ok(v) => v,
        Err(reason) => {
            return Ok(ConfigPatchPlan::Downgrade {
                config_path: Some(path.to_path_buf()),
                reason,
            });
        }
    };

    let lines: Vec<String> = bounded.text.lines().map(ToString::to_string).collect();
    let mut out: Vec<String> = Vec::with_capacity(lines.len() + 2);
    let mut current_section: Option<String> = None;
    let mut global_section_seen = false;
    let mut replaced = false;
    let mut global_insert_idx: Option<usize> = None;

    for line in &lines {
        let trimmed = line.trim();
        if !trimmed.is_empty()
            && !trimmed.starts_with('#')
            && !trimmed.starts_with(';')
            && !line.starts_with(' ')
            && !line.starts_with('\t')
        {
            if let Some(sec) = trimmed.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
                if current_section.as_deref() == Some("global") && !replaced {
                    global_insert_idx = Some(out.len());
                }
                let sec_lower = sec.trim().to_ascii_lowercase();
                if sec_lower == "global" {
                    global_section_seen = true;
                }
                current_section = Some(sec_lower);
                out.push(line.clone());
                continue;
            }
            if current_section.as_deref() == Some("global") {
                if let Some(sep_pos) = trimmed.find(['=', ':']) {
                    let key = trimmed[..sep_pos].trim();
                    if is_pip_cache_dir_key(key) {
                        out.push(format!("cache-dir = {new_target}"));
                        replaced = true;
                        continue;
                    }
                }
            }
        }
        out.push(line.clone());
    }

    if !replaced {
        if let Some(idx) = global_insert_idx {
            out.insert(idx, format!("cache-dir = {new_target}"));
        } else if global_section_seen {
            out.push(format!("cache-dir = {new_target}"));
        } else {
            if !out.is_empty() && !out.last().is_some_and(|l| l.trim().is_empty()) {
                out.push(String::new());
            }
            out.push("[global]".to_string());
            out.push(format!("cache-dir = {new_target}"));
        }
    }

    let mut joined = out.join(bounded.eol);
    if bounded.text.ends_with('\n') || !replaced {
        joined.push_str(bounded.eol);
    }

    Ok(ConfigPatchPlan::Write {
        config_path: path.to_path_buf(),
        format_label: "pip_ini",
        existed_before: true,
        original_bytes: Some(bounded.raw_bytes),
        new_bytes: encode_config_bytes(&joined, bounded.has_bom),
        previous_value,
        new_value: new_target.to_string(),
    })
}

// ---- 3. `uv.toml` (top-level `cache-dir` / `python-install-dir`) -------------------------------

fn inspect_toml_top_level_string(
    content: &str,
    target_key: &str,
) -> Result<Option<String>, String> {
    let mut in_table = false;
    let mut found: Option<String> = None;
    let mut found_count = 0usize;

    for (idx, line) in content.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if trimmed.starts_with('[') {
            let no_comment = strip_toml_comment_outside_quotes(trimmed)?;
            let nt = no_comment.trim();
            let valid_table = (nt.starts_with("[[") && nt.ends_with("]]") && nt.len() > 4)
                || (nt.starts_with('[') && nt.ends_with(']') && nt.len() > 2);
            if !valid_table {
                return Err(format!("line {} has malformed TOML table header", idx + 1));
            }
            in_table = true;
            continue;
        }
        if in_table {
            // Still sanity-check for unclosed quotes in later sections? Only check basic syntax.
            continue;
        }
        let Some((lhs, rhs)) = trimmed.split_once('=') else {
            return Err(format!(
                "line {} has unparseable TOML top-level assignment",
                idx + 1
            ));
        };
        let key = lhs.trim();
        let rhs_clean = strip_toml_comment_outside_quotes(rhs)?.trim().to_string();
        if key == target_key {
            found_count += 1;
            if found_count > 1 {
                return Err(format!(
                    "uv.toml declares duplicate '{target_key}' keys; refusing ambiguous edit"
                ));
            }
            let parsed = parse_toml_single_line_string(&rhs_clean).map_err(|e| {
                format!(
                    "line {} invalid TOML string for '{target_key}': {e}",
                    idx + 1
                )
            })?;
            found = Some(parsed);
        }
    }
    Ok(found)
}

fn strip_toml_comment_outside_quotes(s: &str) -> Result<&str, String> {
    let mut in_single = false;
    let mut in_double = false;
    let mut escaped = false;
    for (i, ch) in s.char_indices() {
        if in_double {
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                in_double = false;
            }
        } else if in_single {
            if ch == '\'' {
                in_single = false;
            }
        } else {
            match ch {
                '"' => in_double = true,
                '\'' => in_single = true,
                '#' => return Ok(&s[..i]),
                _ => {}
            }
        }
    }
    if in_single || in_double {
        return Err("unclosed TOML string literal".to_string());
    }
    Ok(s)
}

fn parse_toml_single_line_string(raw: &str) -> Result<String, &'static str> {
    if raw.starts_with("\"\"\"") || raw.starts_with("'''") {
        return Err("multiline TOML string is not supported for automated patching");
    }
    if let Some(rest) = raw.strip_prefix('\'') {
        if let Some(inner) = rest.strip_suffix('\'') {
            if inner.contains('\'') {
                return Err("unexpected single quote in literal string");
            }
            return Ok(inner.to_string());
        }
        return Err("unclosed single-quoted TOML string");
    }
    if let Some(rest) = raw.strip_prefix('"') {
        if let Some(inner) = rest.strip_suffix('"') {
            let mut out = String::with_capacity(inner.len());
            let mut chars = inner.chars();
            while let Some(c) = chars.next() {
                if c == '\\' {
                    match chars.next() {
                        Some('\\') => out.push('\\'),
                        Some('"') => out.push('"'),
                        Some('t') => out.push('\t'),
                        Some('n') => out.push('\n'),
                        Some('r') => out.push('\r'),
                        _ => {
                            return Err("unsupported escape sequence in TOML double-quoted string")
                        }
                    }
                } else {
                    out.push(c);
                }
            }
            return Ok(out);
        }
        return Err("unclosed double-quoted TOML string");
    }
    Err("expected quoted TOML string value")
}

fn format_toml_path_literal(path: &str) -> String {
    if !path.contains('\'') {
        format!("'{path}'")
    } else {
        let escaped = path.replace('\\', "\\\\").replace('"', "\\\"");
        format!("\"{escaped}\"")
    }
}

fn plan_uv_toml_patch(
    path: &Path,
    key: &str,
    new_target: &str,
    guard: &PathGuard,
) -> Result<ConfigPatchPlan, ActionError> {
    if has_forbidden_value_chars(new_target) {
        return Ok(ConfigPatchPlan::Downgrade {
            config_path: Some(path.to_path_buf()),
            reason: "target path contains newline or NUL control characters".to_string(),
        });
    }
    let existing = match read_config_file_bounded(path, guard) {
        Ok(v) => v,
        Err(err) => {
            return Ok(ConfigPatchPlan::Downgrade {
                config_path: Some(path.to_path_buf()),
                reason: err.to_string(),
            });
        }
    };
    let Some(bounded) = existing else {
        return Ok(ConfigPatchPlan::NoChange);
    };
    let current = match inspect_toml_top_level_string(&bounded.text, key) {
        Ok(v) => v,
        Err(reason) => {
            return Ok(ConfigPatchPlan::Downgrade {
                config_path: Some(path.to_path_buf()),
                reason,
            });
        }
    };
    let Some(prev_val) = current else {
        // uv.toml exists but does not override this key; env var works cleanly without touching uv.toml.
        return Ok(ConfigPatchPlan::NoChange);
    };

    let mut out_lines = Vec::new();
    let mut in_table = false;
    let formatted_lit = format_toml_path_literal(new_target);
    for line in bounded.text.lines() {
        let trimmed = line.trim();
        if !trimmed.is_empty() && !trimmed.starts_with('#') {
            if trimmed.starts_with('[') {
                in_table = true;
            } else if !in_table {
                if let Some((lhs, rhs)) = line.split_once('=') {
                    if lhs.trim() == key {
                        let comment_suffix = match strip_toml_comment_outside_quotes(rhs) {
                            Ok(before_comment) if before_comment.len() < rhs.len() => {
                                format!(" {}", rhs[before_comment.len()..].trim())
                            }
                            _ => String::new(),
                        };
                        out_lines.push(format!("{key} = {formatted_lit}{comment_suffix}"));
                        continue;
                    }
                }
            }
        }
        out_lines.push(line.to_string());
    }
    let mut joined = out_lines.join(bounded.eol);
    if bounded.text.ends_with('\n') {
        joined.push_str(bounded.eol);
    }

    Ok(ConfigPatchPlan::Write {
        config_path: path.to_path_buf(),
        format_label: "uv_toml",
        existed_before: true,
        original_bytes: Some(bounded.raw_bytes),
        new_bytes: encode_config_bytes(&joined, bounded.has_bom),
        previous_value: Some(prev_val),
        new_value: new_target.to_string(),
    })
}

// ---- 4. `.condarc` (`serde_yml` structured validation + prepend first) -------------------------

fn inspect_condarc_dirs(content: &str, key: &str) -> Result<Option<Vec<String>>, String> {
    let val: serde_yml::Value =
        serde_yml::from_str(content).map_err(|e| format!("invalid .condarc YAML: {e}"))?;
    match val {
        serde_yml::Value::Null => Ok(None),
        serde_yml::Value::Mapping(map) => {
            let Some(entry) = map.get(serde_yml::Value::String(key.to_string())) else {
                return Ok(None);
            };
            let serde_yml::Value::Sequence(seq) = entry else {
                return Err(format!(
                    ".condarc '{key}' is not a YAML sequence; refusing automatic edit"
                ));
            };
            let mut dirs = Vec::with_capacity(seq.len());
            for item in seq {
                let serde_yml::Value::String(s) = item else {
                    return Err(format!(
                        ".condarc '{key}' contains a non-string entry; refusing automatic edit"
                    ));
                };
                dirs.push(s.clone());
            }
            Ok(Some(dirs))
        }
        _ => Err(".condarc root document is not a YAML mapping".to_string()),
    }
}

fn plan_condarc_patch(
    path: &Path,
    key: &str,
    new_target: &str,
    guard: &PathGuard,
) -> Result<ConfigPatchPlan, ActionError> {
    if has_forbidden_value_chars(new_target) {
        return Ok(ConfigPatchPlan::Downgrade {
            config_path: Some(path.to_path_buf()),
            reason: "target path contains newline or NUL control characters".to_string(),
        });
    }
    let existing = match read_config_file_bounded(path, guard) {
        Ok(v) => v,
        Err(err) => {
            return Ok(ConfigPatchPlan::Downgrade {
                config_path: Some(path.to_path_buf()),
                reason: err.to_string(),
            });
        }
    };
    let Some(bounded) = existing else {
        return Ok(ConfigPatchPlan::NoChange);
    };

    let dirs = match inspect_condarc_dirs(&bounded.text, key) {
        Ok(d) => d,
        Err(reason) => {
            return Ok(ConfigPatchPlan::Downgrade {
                config_path: Some(path.to_path_buf()),
                reason,
            });
        }
    };
    // Spec 09 §6.2: Only patch `.condarc` if it already declares `pkgs_dirs` / `envs_dirs`.
    let Some(existing_dirs) = dirs else {
        return Ok(ConfigPatchPlan::NoChange);
    };

    let mut root: serde_yml::Value = match serde_yml::from_str(&bounded.text) {
        Ok(v) => v,
        Err(e) => {
            return Ok(ConfigPatchPlan::Downgrade {
                config_path: Some(path.to_path_buf()),
                reason: format!("failed to parse .condarc YAML: {e}"),
            });
        }
    };
    let Some(map) = root.as_mapping_mut() else {
        return Ok(ConfigPatchPlan::Downgrade {
            config_path: Some(path.to_path_buf()),
            reason: ".condarc root is not a YAML mapping".to_string(),
        });
    };

    let mut next_seq = Vec::with_capacity(existing_dirs.len() + 1);
    next_seq.push(serde_yml::Value::String(new_target.to_string()));
    for old in &existing_dirs {
        if !paths_equal_ci(old, new_target) {
            next_seq.push(serde_yml::Value::String(old.clone()));
        }
    }
    map.insert(
        serde_yml::Value::String(key.to_string()),
        serde_yml::Value::Sequence(next_seq),
    );

    let serialized = match serde_yml::to_string(&root) {
        Ok(s) => s,
        Err(e) => {
            return Ok(ConfigPatchPlan::Downgrade {
                config_path: Some(path.to_path_buf()),
                reason: format!("failed to serialize updated .condarc YAML: {e}"),
            });
        }
    };
    // Round-trip validation before committing.
    if let Err(e) = serde_yml::from_str::<serde_yml::Value>(&serialized) {
        return Ok(ConfigPatchPlan::Downgrade {
            config_path: Some(path.to_path_buf()),
            reason: format!("round-trip YAML validation failed for .condarc: {e}"),
        });
    }

    Ok(ConfigPatchPlan::Write {
        config_path: path.to_path_buf(),
        format_label: "condarc_yaml",
        existed_before: true,
        original_bytes: Some(bounded.raw_bytes),
        new_bytes: encode_config_bytes(&serialized, bounded.has_bom),
        previous_value: existing_dirs.first().cloned(),
        new_value: new_target.to_string(),
    })
}

// ---- 5. Maven `settings.xml` (`<localRepository>`) ---------------------------------------------

struct MavenSettingsXmlInfo {
    settings_open_end: usize,
    local_repo_inner_span: Option<(usize, usize)>,
    current_value: Option<String>,
}

fn inspect_maven_settings_xml(content: &str) -> Result<MavenSettingsXmlInfo, String> {
    let bytes = content.as_bytes();
    let len = bytes.len();
    let mut i = 0usize;
    let mut stack: Vec<String> = Vec::new();
    let mut root_seen = false;
    let mut root_closed = false;
    let mut settings_open_end: Option<usize> = None;
    let mut local_repo_inner_span: Option<(usize, usize)> = None;
    let mut local_repo_open_end: Option<usize> = None;
    let mut local_repo_count = 0usize;

    while i < len {
        let Some(rel_lt) = content[i..].find('<') else {
            break;
        };
        let lt = i + rel_lt;
        let between = &content[i..lt];
        if !root_seen && !between.trim().is_empty() {
            return Err("unexpected text before <settings> root element".to_string());
        }
        if root_closed && !between.trim().is_empty() {
            return Err("unexpected text after </settings> closing element".to_string());
        }

        let rest = &content[lt..];
        if let Some(after_comment) = rest.strip_prefix("<!--") {
            let Some(end_rel) = after_comment.find("-->") else {
                return Err("unclosed XML comment in settings.xml".to_string());
            };
            i = lt + 4 + end_rel + 3;
            continue;
        }
        if let Some(after_cdata) = rest.strip_prefix("<![CDATA[") {
            if local_repo_open_end.is_some() {
                return Err("CDATA inside <localRepository> is not supported".to_string());
            }
            let Some(end_rel) = after_cdata.find("]]>") else {
                return Err("unclosed CDATA section in settings.xml".to_string());
            };
            i = lt + 9 + end_rel + 3;
            continue;
        }
        if let Some(after_pi) = rest.strip_prefix("<?") {
            let Some(end_rel) = after_pi.find("?>") else {
                return Err("unclosed XML processing instruction in settings.xml".to_string());
            };
            i = lt + 2 + end_rel + 2;
            continue;
        }
        if rest.starts_with("<!") {
            return Err(
                "DOCTYPE or XML entity declarations in settings.xml are not supported for automatic edit"
                    .to_string(),
            );
        }

        // Parse normal open/close/self-closing tag respecting quoted attributes.
        let tag_end = find_xml_tag_end(content, lt)
            .ok_or_else(|| "unclosed XML tag '<' in settings.xml".to_string())?;
        let tag_inner = content[lt + 1..tag_end].trim();
        if tag_inner.is_empty() {
            return Err("empty XML tag '<>' in settings.xml".to_string());
        }

        if let Some(closing_raw) = tag_inner.strip_prefix('/') {
            let close_name = closing_raw.trim();
            if close_name.is_empty() || close_name.contains(char::is_whitespace) {
                return Err(format!("invalid closing XML tag '</{closing_raw}>'"));
            }
            let Some(expected) = stack.pop() else {
                return Err(format!("unexpected closing XML tag '</{close_name}>'"));
            };
            if expected != close_name {
                return Err(format!(
                    "mismatched XML closing tag '</{close_name}>' (expected '</{expected}>')"
                ));
            }
            if close_name == "localRepository" {
                if let Some(start) = local_repo_open_end.take() {
                    local_repo_inner_span = Some((start, lt));
                }
            }
            if stack.is_empty() {
                root_closed = true;
            }
        } else {
            if root_closed {
                return Err("multiple root XML elements in settings.xml".to_string());
            }
            let self_closing = tag_inner.ends_with('/');
            let body = if self_closing {
                tag_inner[..tag_inner.len() - 1].trim_end()
            } else {
                tag_inner
            };
            let name_end = body.find(|c: char| c.is_whitespace()).unwrap_or(body.len());
            let tag_name = &body[..name_end];
            let attrs = body[name_end..].trim();
            if tag_name.is_empty() {
                return Err("empty XML tag name in settings.xml".to_string());
            }

            if !root_seen {
                if tag_name != "settings" {
                    return Err(format!(
                        "unexpected root element '<{tag_name}>' (expected unprefixed '<settings>')"
                    ));
                }
                if self_closing {
                    return Err(
                        "self-closing '<settings/>' root is not supported for automatic edit"
                            .to_string(),
                    );
                }
                validate_maven_settings_root_attrs(attrs)?;
                root_seen = true;
                settings_open_end = Some(tag_end + 1);
            } else if local_repo_open_end.is_some() {
                return Err(
                    "<localRepository> contains nested XML elements; refusing automatic edit"
                        .to_string(),
                );
            } else if tag_name.ends_with(":localRepository") {
                return Err(
                    "namespaced '<*:localRepository>' is not supported for automatic edit"
                        .to_string(),
                );
            } else if tag_name == "localRepository" {
                local_repo_count += 1;
                if local_repo_count > 1 {
                    return Err(
                        "duplicate <localRepository> elements in settings.xml; refusing ambiguous edit"
                            .to_string(),
                    );
                }
                if stack.len() != 1 {
                    return Err("<localRepository> is not a direct child of <settings>".to_string());
                }
                if !attrs.is_empty() || self_closing {
                    return Err(
                        "<localRepository> with attributes or self-closing form is not supported"
                            .to_string(),
                    );
                }
                local_repo_open_end = Some(tag_end + 1);
            }

            if !self_closing {
                stack.push(tag_name.to_string());
            }
        }
        i = tag_end + 1;
    }

    if !root_seen || !root_closed || !stack.is_empty() {
        return Err("incomplete or unbalanced XML structure in settings.xml".to_string());
    }

    let current_value = local_repo_inner_span.map(|(s, e)| unescape_xml_text(content[s..e].trim()));

    Ok(MavenSettingsXmlInfo {
        settings_open_end: settings_open_end.ok_or_else(|| "missing <settings>".to_string())?,
        local_repo_inner_span,
        current_value,
    })
}

fn find_xml_tag_end(content: &str, lt: usize) -> Option<usize> {
    let mut in_single = false;
    let mut in_double = false;
    for (offset, ch) in content[lt + 1..].char_indices() {
        match ch {
            '"' if !in_single => in_double = !in_double,
            '\'' if !in_double => in_single = !in_single,
            '>' if !in_single && !in_double => return Some(lt + 1 + offset),
            '<' if !in_single && !in_double => return None,
            _ => {}
        }
    }
    None
}

fn validate_maven_settings_root_attrs(attrs: &str) -> Result<(), String> {
    // Parse attribute key="val" pairs on <settings ...> to reject unknown/complex XML namespaces.
    let mut rest = attrs.trim();
    while !rest.is_empty() {
        let eq = rest
            .find('=')
            .ok_or_else(|| "malformed attribute on <settings>".to_string())?;
        let key = rest[..eq].trim();
        rest = rest[eq + 1..].trim_start();
        let quote = rest
            .chars()
            .next()
            .filter(|&c| c == '"' || c == '\'')
            .ok_or_else(|| "unquoted attribute value on <settings>".to_string())?;
        rest = &rest[1..];
        let close = rest
            .find(quote)
            .ok_or_else(|| "unclosed attribute quote on <settings>".to_string())?;
        let val = &rest[..close];
        rest = rest[close + 1..].trim_start();

        if key == "xmlns" {
            let lower = val.to_ascii_lowercase();
            if !lower.starts_with("http://maven.apache.org/settings/")
                && !lower.starts_with("https://maven.apache.org/settings/")
            {
                return Err(format!(
                    "non-standard XML namespace '{val}' on <settings>; refusing automatic edit"
                ));
            }
        } else if let Some(prefix) = key.strip_prefix("xmlns:") {
            if prefix != "xsi" {
                return Err(format!(
                    "complex XML namespace prefix 'xmlns:{prefix}' on <settings>; refusing automatic edit"
                ));
            }
        }
    }
    Ok(())
}

fn escape_xml_text(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            other => out.push(other),
        }
    }
    out
}

fn unescape_xml_text(s: &str) -> String {
    s.replace("&amp;", "&")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&apos;", "'")
}

fn plan_maven_settings_patch(
    path: &Path,
    new_target: &str,
    guard: &PathGuard,
) -> Result<ConfigPatchPlan, ActionError> {
    if has_forbidden_value_chars(new_target) {
        return Ok(ConfigPatchPlan::Downgrade {
            config_path: Some(path.to_path_buf()),
            reason: "target path contains newline or NUL control characters".to_string(),
        });
    }
    let existing = match read_config_file_bounded(path, guard) {
        Ok(v) => v,
        Err(err) => {
            return Ok(ConfigPatchPlan::Downgrade {
                config_path: Some(path.to_path_buf()),
                reason: err.to_string(),
            });
        }
    };
    let escaped = escape_xml_text(new_target);

    match existing {
        None => {
            let xml = format!(
                "<settings xmlns=\"http://maven.apache.org/SETTINGS/1.0.0\"\r\n          xmlns:xsi=\"http://www.w3.org/2001/XMLSchema-instance\"\r\n          xsi:schemaLocation=\"http://maven.apache.org/SETTINGS/1.0.0 https://maven.apache.org/xsd/settings-1.0.0.xsd\">\r\n  <localRepository>{escaped}</localRepository>\r\n</settings>\r\n"
            );
            Ok(ConfigPatchPlan::Write {
                config_path: path.to_path_buf(),
                format_label: "maven_settings_xml",
                existed_before: false,
                original_bytes: None,
                new_bytes: xml.into_bytes(),
                previous_value: None,
                new_value: new_target.to_string(),
            })
        }
        Some(bounded) => {
            let info = match inspect_maven_settings_xml(&bounded.text) {
                Ok(i) => i,
                Err(reason) => {
                    return Ok(ConfigPatchPlan::Downgrade {
                        config_path: Some(path.to_path_buf()),
                        reason,
                    });
                }
            };
            let updated = if let Some((s, e)) = info.local_repo_inner_span {
                format!("{}{escaped}{}", &bounded.text[..s], &bounded.text[e..])
            } else {
                format!(
                    "{}{}  <localRepository>{escaped}</localRepository>{}",
                    &bounded.text[..info.settings_open_end],
                    bounded.eol,
                    &bounded.text[info.settings_open_end..]
                )
            };
            // Re-validate generated XML before committing.
            if let Err(reason) = inspect_maven_settings_xml(&updated) {
                return Ok(ConfigPatchPlan::Downgrade {
                    config_path: Some(path.to_path_buf()),
                    reason: format!("post-patch XML verification failed: {reason}"),
                });
            }
            Ok(ConfigPatchPlan::Write {
                config_path: path.to_path_buf(),
                format_label: "maven_settings_xml",
                existed_before: true,
                original_bytes: Some(bounded.raw_bytes),
                new_bytes: encode_config_bytes(&updated, bounded.has_bom),
                previous_value: info.current_value,
                new_value: new_target.to_string(),
            })
        }
    }
}

// ---- 6. Go `%APPDATA%\go\env` (`go env -w` format) ---------------------------------------------

fn inspect_go_env_file(content: &str) -> Result<BTreeMap<String, String>, String> {
    let mut map = BTreeMap::new();
    for (idx, line) in content.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let Some((lhs, rhs)) = trimmed.split_once('=') else {
            return Err(format!(
                "line {} in go/env is malformed (missing '=')",
                idx + 1
            ));
        };
        let key = lhs.trim();
        if key.is_empty() || !key.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_') {
            return Err(format!(
                "line {} in go/env has invalid key '{key}'",
                idx + 1
            ));
        }
        map.insert(key.to_string(), rhs.to_string());
    }
    Ok(map)
}

fn plan_go_env_patch(
    path: &Path,
    gomodcache_target: &str,
    gocache_target: Option<&str>,
    guard: &PathGuard,
) -> Result<ConfigPatchPlan, ActionError> {
    if has_forbidden_value_chars(gomodcache_target)
        || gocache_target.is_some_and(has_forbidden_value_chars)
    {
        return Ok(ConfigPatchPlan::Downgrade {
            config_path: Some(path.to_path_buf()),
            reason: "target path contains newline or NUL control characters".to_string(),
        });
    }
    let existing = match read_config_file_bounded(path, guard) {
        Ok(v) => v,
        Err(err) => {
            return Ok(ConfigPatchPlan::Downgrade {
                config_path: Some(path.to_path_buf()),
                reason: err.to_string(),
            });
        }
    };

    match existing {
        None => {
            let mut text = format!("GOMODCACHE={gomodcache_target}\n");
            if let Some(gc) = gocache_target {
                text.push_str(&format!("GOCACHE={gc}\n"));
            }
            Ok(ConfigPatchPlan::Write {
                config_path: path.to_path_buf(),
                format_label: "go_env",
                existed_before: false,
                original_bytes: None,
                new_bytes: text.into_bytes(),
                previous_value: None,
                new_value: gomodcache_target.to_string(),
            })
        }
        Some(bounded) => {
            let map = match inspect_go_env_file(&bounded.text) {
                Ok(m) => m,
                Err(reason) => {
                    return Ok(ConfigPatchPlan::Downgrade {
                        config_path: Some(path.to_path_buf()),
                        reason,
                    });
                }
            };
            let prev = map.get("GOMODCACHE").cloned();
            let mut out_lines = Vec::new();
            let mut replaced_mod = false;
            let mut replaced_cache = false;

            for line in bounded.text.lines() {
                let trimmed = line.trim();
                if !trimmed.is_empty() && !trimmed.starts_with('#') {
                    if let Some((lhs, _)) = trimmed.split_once('=') {
                        let key = lhs.trim();
                        if key == "GOMODCACHE" {
                            if !replaced_mod {
                                out_lines.push(format!("GOMODCACHE={gomodcache_target}"));
                                replaced_mod = true;
                            }
                            continue;
                        }
                        if key == "GOCACHE" {
                            if let Some(gc) = gocache_target {
                                if !replaced_cache {
                                    out_lines.push(format!("GOCACHE={gc}"));
                                    replaced_cache = true;
                                }
                                continue;
                            }
                        }
                    }
                }
                out_lines.push(line.to_string());
            }

            if !replaced_mod {
                out_lines.push(format!("GOMODCACHE={gomodcache_target}"));
            }
            if let Some(gc) = gocache_target {
                if !replaced_cache {
                    out_lines.push(format!("GOCACHE={gc}"));
                }
            }

            let mut joined = out_lines.join(bounded.eol);
            joined.push_str(bounded.eol);
            Ok(ConfigPatchPlan::Write {
                config_path: path.to_path_buf(),
                format_label: "go_env",
                existed_before: true,
                original_bytes: Some(bounded.raw_bytes),
                new_bytes: encode_config_bytes(&joined, bounded.has_bom),
                previous_value: prev,
                new_value: gomodcache_target.to_string(),
            })
        }
    }
}

// ---- 7. Strict Schema-Gated JSON (`LM Studio` / `Jan`) -----------------------------------------

fn is_valid_json_config_path_value(val: &str) -> bool {
    let trimmed = val.trim();
    if trimmed.is_empty()
        || trimmed.len() > 1024
        || trimmed.chars().any(|c| c.is_control())
        || trimmed.contains("://")
    {
        return false;
    }
    let bytes = trimmed.as_bytes();
    let is_windows_drive = bytes.len() >= 3
        && bytes[0].is_ascii_alphabetic()
        && bytes[1] == b':'
        && (bytes[2] == b'\\' || bytes[2] == b'/');
    let is_tilde_path = trimmed.starts_with("~/") || trimmed.starts_with("~\\");
    is_windows_drive || is_tilde_path
}

fn inspect_json_known_path_keys(
    content: &str,
    known_keys: &[&str],
) -> Result<Vec<(String, String)>, String> {
    let val: serde_json::Value =
        serde_json::from_str(content).map_err(|e| format!("invalid settings.json JSON: {e}"))?;
    let Some(obj) = val.as_object() else {
        return Err("settings.json root is not a JSON object".to_string());
    };

    let mut matched = Vec::new();
    for &key in known_keys {
        if let Some(raw_val) = obj.get(key) {
            let Some(s) = raw_val.as_str() else {
                return Err(format!(
                    "settings.json key '{key}' is not a string (schema drift detected)"
                ));
            };
            if !is_valid_json_config_path_value(s) {
                return Err(format!(
                    "settings.json key '{key}' value '{s}' is not a valid path string"
                ));
            }
            matched.push((key.to_string(), s.to_string()));
        }
    }

    if matched.is_empty() {
        return Err(format!(
            "settings.json does not contain any known path key ({}); schema may have changed across versions",
            known_keys.join(" / ")
        ));
    }
    Ok(matched)
}

fn plan_json_known_key_patch(
    path: &Path,
    known_keys: &[&str],
    new_target: &str,
    guard: &PathGuard,
) -> Result<ConfigPatchPlan, ActionError> {
    if has_forbidden_value_chars(new_target) {
        return Ok(ConfigPatchPlan::Downgrade {
            config_path: Some(path.to_path_buf()),
            reason: "target path contains newline or NUL control characters".to_string(),
        });
    }
    let existing = match read_config_file_bounded(path, guard) {
        Ok(v) => v,
        Err(err) => {
            return Ok(ConfigPatchPlan::Downgrade {
                config_path: Some(path.to_path_buf()),
                reason: err.to_string(),
            });
        }
    };
    let Some(bounded) = existing else {
        return Ok(ConfigPatchPlan::Downgrade {
            config_path: Some(path.to_path_buf()),
            reason: "settings.json does not exist; refusing to synthesize internal app schema"
                .to_string(),
        });
    };

    let matched = match inspect_json_known_path_keys(&bounded.text, known_keys) {
        Ok(m) => m,
        Err(reason) => {
            return Ok(ConfigPatchPlan::Downgrade {
                config_path: Some(path.to_path_buf()),
                reason,
            });
        }
    };

    let mut root: serde_json::Value = match serde_json::from_str(&bounded.text) {
        Ok(v) => v,
        Err(e) => {
            return Ok(ConfigPatchPlan::Downgrade {
                config_path: Some(path.to_path_buf()),
                reason: format!("failed to parse settings.json: {e}"),
            });
        }
    };
    let Some(obj) = root.as_object_mut() else {
        return Ok(ConfigPatchPlan::Downgrade {
            config_path: Some(path.to_path_buf()),
            reason: "settings.json root is not a JSON object".to_string(),
        });
    };

    for (key, _) in &matched {
        obj.insert(
            key.clone(),
            serde_json::Value::String(new_target.to_string()),
        );
    }

    let mut serialized = match serde_json::to_string_pretty(&root) {
        Ok(s) => s,
        Err(e) => {
            return Ok(ConfigPatchPlan::Downgrade {
                config_path: Some(path.to_path_buf()),
                reason: format!("failed to serialize updated settings.json: {e}"),
            });
        }
    };
    if bounded.eol == "\r\n" {
        serialized = serialized.replace('\n', "\r\n");
    }
    serialized.push_str(bounded.eol);

    // Round-trip validation before committing.
    if let Err(e) = serde_json::from_str::<serde_json::Value>(&serialized) {
        return Ok(ConfigPatchPlan::Downgrade {
            config_path: Some(path.to_path_buf()),
            reason: format!("post-patch JSON verification failed: {e}"),
        });
    }

    Ok(ConfigPatchPlan::Write {
        config_path: path.to_path_buf(),
        format_label: "json_settings",
        existed_before: true,
        original_bytes: Some(bounded.raw_bytes),
        new_bytes: encode_config_bytes(&serialized, bounded.has_bom),
        previous_value: matched.first().map(|(_, v)| v.clone()),
        new_value: new_target.to_string(),
    })
}

// ================================================================================================
// Data Migration, HuggingFace Symlink Safety & Post-Copy Verification
// ================================================================================================

struct HfSymlinkAudit {
    internal_file_symlinks: u64,
    escaping_or_dir_symlinks: u64,
}

fn inspect_hf_symlinks(root: &Path) -> Result<HfSymlinkAudit, ActionError> {
    let mut audit = HfSymlinkAudit {
        internal_file_symlinks: 0,
        escaping_or_dir_symlinks: 0,
    };
    let root_canon = canonicalize_action_path(&root.display().to_string())?;
    let mut stack = vec![root.to_path_buf()];
    while let Some(cur) = stack.pop() {
        for entry_res in fs::read_dir(&cur)? {
            let entry = entry_res?;
            let path = entry.path();
            let meta = fs::symlink_metadata(&path)?;
            if is_metadata_reparse_point(&meta) {
                if is_reparse_entry_allowed(&path, &meta, ReparseOperation::MigrationCopyAndHash) {
                    continue;
                }
                if is_safe_internal_file_symlink(&path, &meta, &root_canon)? {
                    audit.internal_file_symlinks += 1;
                } else {
                    audit.escaping_or_dir_symlinks += 1;
                }
            } else if meta.is_dir() {
                stack.push(path);
            }
        }
    }
    Ok(audit)
}

fn is_safe_internal_file_symlink(
    entry_path: &Path,
    meta: &fs::Metadata,
    root_canon: &str,
) -> Result<bool, ActionError> {
    if meta.is_dir() {
        return Ok(false);
    }
    let Ok(link_target) = fs::read_link(entry_path) else {
        return Ok(false);
    };
    if link_target.is_absolute() {
        return Ok(false);
    }
    let Some(parent) = entry_path.parent() else {
        return Ok(false);
    };
    let joined = parent.join(&link_target);
    let joined_str = joined.display().to_string();
    let Ok(target_canon) = canonicalize_action_path(&joined_str) else {
        return Ok(false);
    };
    Ok(is_exact_or_under(&target_canon, root_canon))
}

struct TreeMeasureStats {
    physical_bytes: u64,
    logical_bytes: u64,
    file_count: u64,
    internal_symlinks: u64,
}

fn measure_tree_for_relocate(
    root: &Path,
    allow_internal_hf_symlinks: bool,
) -> Result<TreeMeasureStats, ActionError> {
    let root_canon = canonicalize_action_path(&root.display().to_string())?;
    let mut stats = TreeMeasureStats {
        physical_bytes: 0,
        logical_bytes: 0,
        file_count: 0,
        internal_symlinks: 0,
    };
    let mut stack = vec![root.to_path_buf()];
    while let Some(cur) = stack.pop() {
        for entry_res in fs::read_dir(&cur)? {
            let entry = entry_res?;
            let path = entry.path();
            let meta = fs::symlink_metadata(&path)?;
            if !is_reparse_entry_allowed(&path, &meta, ReparseOperation::MigrationCopyAndHash) {
                if allow_internal_hf_symlinks
                    && is_safe_internal_file_symlink(&path, &meta, &root_canon)?
                {
                    stats.internal_symlinks += 1;
                    stats.file_count += 1;
                    continue;
                }
                return Err(ActionError::InvalidPath {
                    path: path.display().to_string(),
                    reason: "encountered unsupported nested reparse point or escaping symlink during config relocation".to_string(),
                });
            }
            if meta.is_file() {
                stats.file_count += 1;
                stats.logical_bytes = stats.logical_bytes.saturating_add(meta.len());
                stats.physical_bytes = stats
                    .physical_bytes
                    .saturating_add(physical_file_size(&path, meta.len()));
            } else if meta.is_dir() {
                stack.push(path);
            }
        }
    }
    Ok(stats)
}

fn validate_migration_source(
    source: &Path,
    canon_target: &str,
    guard: &PathGuard,
) -> Result<PathBuf, ActionError> {
    let raw = source.to_str().ok_or_else(|| ActionError::InvalidPath {
        path: source.display().to_string(),
        reason: "source_dir is not valid UTF-8".to_string(),
    })?;
    let canon_src = guard.ensure_delete_allowed_on_disk(source)?;
    if canon_src.starts_with(r"\\") {
        return Err(ActionError::InvalidPath {
            path: raw.to_string(),
            reason: "UNC network paths are not permitted as config relocation sources".to_string(),
        });
    }
    if canon_src == canon_target
        || is_exact_or_under(canon_target, &canon_src)
        || is_exact_or_under(&canon_src, canon_target)
    {
        return Err(ActionError::InvalidPath {
            path: raw.to_string(),
            reason: "source_dir and target_dir must not be identical or nested inside each other"
                .to_string(),
        });
    }
    let meta = fs::symlink_metadata(source).map_err(|err| {
        if err.kind() == io::ErrorKind::NotFound {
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
            reason: "source_dir is already a reparse point / Junction".to_string(),
        });
    }
    if !meta.is_dir() {
        return Err(ActionError::InvalidPath {
            path: raw.to_string(),
            reason: "source_dir must be an existing directory".to_string(),
        });
    }
    Ok(PathBuf::from(normalize_display_path(source)))
}

fn ensure_target_dir_empty_or_absent(target_dir: &Path) -> Result<(), ActionError> {
    let meta = match fs::symlink_metadata(target_dir) {
        Ok(m) => m,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(()),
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

struct RelocateTreeManifest {
    file_count: u64,
    physical_bytes: u64,
    root_hash: String,
}

#[allow(clippy::too_many_arguments)]
fn copy_and_verify_tree(
    src_root: &Path,
    dst_root: &Path,
    allow_internal_hf_symlinks: bool,
    adapter: ConfigAdapterId,
    cancel: &CancelToken,
    total_files_expected: u64,
    total_bytes_expected: u64,
    files_done: &mut u64,
    bytes_done: &mut u64,
    on_progress: &mut Option<&mut dyn FnMut(ActionProgress)>,
) -> Result<RelocateTreeManifest, ActionError> {
    let root_canon = canonicalize_action_path(&src_root.display().to_string())?;
    let mut src_entries: BTreeMap<String, String> = BTreeMap::new();
    let mut file_count = 0u64;
    let mut physical_bytes = 0u64;

    fs::create_dir_all(dst_root)?;

    let mut stack = vec![(
        src_root.to_path_buf(),
        dst_root.to_path_buf(),
        String::new(),
    )];
    let mut buf = vec![0u8; STREAM_BUFFER_BYTES];

    while let Some((cur_src, cur_dst, rel_prefix)) = stack.pop() {
        let mut dir_entries: Vec<_> = fs::read_dir(&cur_src)?.collect::<Result<Vec<_>, _>>()?;
        dir_entries.sort_by_key(|e| e.file_name());

        for entry in dir_entries {
            if cancel.is_cancelled() {
                return Err(ActionError::Cancelled {
                    phase: "copy".to_string(),
                    message: "config relocation copy cancelled".to_string(),
                });
            }
            let src_path = entry.path();
            let meta = fs::symlink_metadata(&src_path)?;
            let name = entry.file_name().to_string_lossy().to_string();
            let rel_path = if rel_prefix.is_empty() {
                name.clone()
            } else {
                format!("{rel_prefix}/{name}")
            };
            let dst_path = cur_dst.join(entry.file_name());

            if !is_reparse_entry_allowed(&src_path, &meta, ReparseOperation::MigrationCopyAndHash) {
                if allow_internal_hf_symlinks
                    && is_safe_internal_file_symlink(&src_path, &meta, &root_canon)?
                {
                    let link_target = fs::read_link(&src_path)?;
                    if let Err(err) = create_relative_file_symlink(&link_target, &dst_path) {
                        if err.kind() == io::ErrorKind::PermissionDenied {
                            return Err(ActionError::ConfigRelocateDowngradedToGuide {
                                adapter_id: adapter.adapter_id().to_string(),
                                config_path: Some(Box::new(src_path)),
                                reason: "当前 Windows 账户未开启开发者模式或符号链接创建权限，无法原样保留 HuggingFace 符号链接快照；建议改用「仅改道」模式或开启开发者模式后重试。".to_string(),
                                manual_guide: adapter.manual_guide().to_string(),
                            });
                        }
                        return Err(ActionError::Io(err));
                    }
                    src_entries.insert(
                        rel_path.to_ascii_lowercase(),
                        format!("SYMLINK:{}", link_target.display()),
                    );
                    file_count += 1;
                    *files_done += 1;
                    continue;
                }
                return Err(ActionError::InvalidPath {
                    path: src_path.display().to_string(),
                    reason: "encountered unsupported reparse point during copy".to_string(),
                });
            }

            if meta.is_dir() {
                fs::create_dir_all(&dst_path)?;
                stack.push((src_path, dst_path, rel_path));
            } else if meta.is_file() {
                let mut reader = File::open(&src_path)?;
                let mut writer = File::create(&dst_path)?;
                let mut hasher = Sha256::new();
                loop {
                    if cancel.is_cancelled() {
                        return Err(ActionError::Cancelled {
                            phase: "copy".to_string(),
                            message: "config relocation copy cancelled".to_string(),
                        });
                    }
                    let n = reader.read(&mut buf)?;
                    if n == 0 {
                        break;
                    }
                    writer.write_all(&buf[..n])?;
                    hasher.update(&buf[..n]);
                    *bytes_done = bytes_done.saturating_add(n as u64);
                }
                writer.flush()?;
                let digest = hex_encode(&hasher.finalize());
                src_entries.insert(
                    rel_path.to_ascii_lowercase(),
                    format!("FILE:{}:{digest}", meta.len()),
                );
                file_count += 1;
                physical_bytes =
                    physical_bytes.saturating_add(physical_file_size(&src_path, meta.len()));
                *files_done += 1;

                if let Some(cb) = on_progress.as_deref_mut() {
                    let pct = (*bytes_done)
                        .saturating_mul(95)
                        .checked_div(total_bytes_expected)
                        .or_else(|| {
                            (*files_done)
                                .saturating_mul(95)
                                .checked_div(total_files_expected)
                        })
                        .map(|v| v.min(95) as u8);
                    cb(ActionProgress {
                        phase: "copying".to_string(),
                        phase_label: "正在复制并校验数据".to_string(),
                        files_done: *files_done,
                        files_total: Some(total_files_expected),
                        bytes_done: *bytes_done,
                        bytes_total: Some(total_bytes_expected),
                        percent: pct,
                        cancellable: true,
                        current_item: Some(rel_path),
                    });
                }
            }
        }
    }

    // Independent SHA-256 verification on destination tree.
    let src_root_hash = hash_manifest_entries(&src_entries);
    let dst_manifest = compute_relocate_tree_manifest(dst_root, allow_internal_hf_symlinks)?;
    if dst_manifest.root_hash != src_root_hash || dst_manifest.file_count != file_count {
        return Err(ActionError::JunctionVerificationFailed {
            source: src_root.to_path_buf(),
            target: dst_root.to_path_buf(),
            reason: format!(
                "config relocation SHA-256 verification mismatch (src_files={file_count}, dst_files={}, src_hash={src_root_hash}, dst_hash={})",
                dst_manifest.file_count, dst_manifest.root_hash
            ),
        });
    }

    Ok(RelocateTreeManifest {
        file_count,
        physical_bytes,
        root_hash: src_root_hash,
    })
}

fn compute_relocate_tree_manifest(
    root: &Path,
    allow_internal_hf_symlinks: bool,
) -> Result<RelocateTreeManifest, ActionError> {
    let root_canon = canonicalize_action_path(&root.display().to_string())?;
    let mut entries: BTreeMap<String, String> = BTreeMap::new();
    let mut file_count = 0u64;
    let mut physical_bytes = 0u64;
    let mut buf = vec![0u8; STREAM_BUFFER_BYTES];
    let mut stack = vec![(root.to_path_buf(), String::new())];

    while let Some((cur, rel_prefix)) = stack.pop() {
        for entry_res in fs::read_dir(&cur)? {
            let entry = entry_res?;
            let path = entry.path();
            let meta = fs::symlink_metadata(&path)?;
            let name = entry.file_name().to_string_lossy().to_string();
            let rel_path = if rel_prefix.is_empty() {
                name
            } else {
                format!("{rel_prefix}/{name}")
            };

            if !is_reparse_entry_allowed(&path, &meta, ReparseOperation::MigrationCopyAndHash) {
                if allow_internal_hf_symlinks
                    && is_safe_internal_file_symlink(&path, &meta, &root_canon)?
                {
                    let link_target = fs::read_link(&path)?;
                    entries.insert(
                        rel_path.to_ascii_lowercase(),
                        format!("SYMLINK:{}", link_target.display()),
                    );
                    file_count += 1;
                    continue;
                }
                return Err(ActionError::InvalidPath {
                    path: path.display().to_string(),
                    reason: "encountered unsupported reparse point during verification".to_string(),
                });
            }

            if meta.is_dir() {
                stack.push((path, rel_path));
            } else if meta.is_file() {
                let mut reader = File::open(&path)?;
                let mut hasher = Sha256::new();
                loop {
                    let n = reader.read(&mut buf)?;
                    if n == 0 {
                        break;
                    }
                    hasher.update(&buf[..n]);
                }
                let digest = hex_encode(&hasher.finalize());
                entries.insert(
                    rel_path.to_ascii_lowercase(),
                    format!("FILE:{}:{digest}", meta.len()),
                );
                file_count += 1;
                physical_bytes =
                    physical_bytes.saturating_add(physical_file_size(&path, meta.len()));
            }
        }
    }

    Ok(RelocateTreeManifest {
        file_count,
        physical_bytes,
        root_hash: hash_manifest_entries(&entries),
    })
}

fn hash_manifest_entries(entries: &BTreeMap<String, String>) -> String {
    let mut hasher = Sha256::new();
    for (k, v) in entries {
        hasher.update(k.as_bytes());
        hasher.update(b"=");
        hasher.update(v.as_bytes());
        hasher.update(b"\n");
    }
    hex_encode(&hasher.finalize())
}

fn create_relative_file_symlink(link_target: &Path, dst_path: &Path) -> io::Result<()> {
    #[cfg(windows)]
    {
        std::os::windows::fs::symlink_file(link_target, dst_path)
    }
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(link_target, dst_path)
    }
}

enum SourceRemovalOutcome {
    Removed,
    RetainedWithWarning(String),
}

fn safely_remove_verified_source_tree(
    src: &Path,
    expected_hash: &str,
    allow_internal_hf_symlinks: bool,
) -> SourceRemovalOutcome {
    let sibling = src.parent().and_then(|parent| {
        src.file_name().and_then(|n| n.to_str()).map(|leaf| {
            let seq = DELETING_SIBLING_SEQ.fetch_add(1, Ordering::Relaxed);
            parent.join(format!(
                "{leaf}.diskpulse_cfg_deleting_{}_{}_{seq}",
                std::process::id(),
                current_epoch_ms(),
            ))
        })
    });
    let Some(sib) = sibling else {
        return SourceRemovalOutcome::RetainedWithWarning(format!(
            "配置已生效且目标校验完成，但无法为 '{}' 构造同级暂存路径，已保留源目录不执行原地半删。",
            src.display()
        ));
    };

    if let Err(err) = fs::rename(src, &sib) {
        return SourceRemovalOutcome::RetainedWithWarning(format!(
            "配置已生效且目标校验完成，但旧源目录 '{}' 无法原子改名（可能被进程占用），已完整保留原目录：{err}",
            src.display()
        ));
    }

    let matches = compute_relocate_tree_manifest(&sib, allow_internal_hf_symlinks)
        .map(|m| m.root_hash == expected_hash)
        .unwrap_or(false);
    if !matches {
        return SourceRemovalOutcome::RetainedWithWarning(format!(
            "配置已生效且目标校验完成，但复制期间源目录检测到并发新增/变更，已完整保留快照 '{}'（未删除，暂不计入释放空间）。",
            sib.display()
        ));
    }

    match remove_path_cleanly(&sib) {
        Ok(()) => SourceRemovalOutcome::Removed,
        Err(err) => SourceRemovalOutcome::RetainedWithWarning(format!(
            "配置已生效且目标校验完成，但清理暂存旧目录 '{}' 未完全成功（暂不计入释放空间）：{err}",
            sib.display()
        )),
    }
}

// ================================================================================================
// Windows ToolHelp Process Name Probe
// ================================================================================================

#[cfg(windows)]
mod win_process_probe {
    use std::mem::size_of;

    use windows::Win32::Foundation::{CloseHandle, HANDLE, INVALID_HANDLE_VALUE};
    use windows::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W,
        TH32CS_SNAPPROCESS,
    };

    use super::RunningProcessInfo;
    use crate::error::ActionError;

    struct SnapshotGuard(HANDLE);

    impl Drop for SnapshotGuard {
        fn drop(&mut self) {
            if self.0 != INVALID_HANDLE_VALUE && !self.0.is_invalid() {
                // SAFETY: Valid snapshot handle owned by this guard.
                unsafe {
                    let _ = CloseHandle(self.0);
                }
            }
        }
    }

    pub fn find_running_processes(
        exe_names: &[&str],
    ) -> Result<Vec<RunningProcessInfo>, ActionError> {
        let targets: Vec<String> = exe_names.iter().map(|s| s.to_ascii_lowercase()).collect();
        // SAFETY: Standard Win32 ToolHelp process snapshot call.
        let handle = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) }
            .map_err(|err| ActionError::Io(std::io::Error::other(err.to_string())))?;
        let _guard = SnapshotGuard(handle);

        let mut entry = PROCESSENTRY32W {
            dwSize: size_of::<PROCESSENTRY32W>() as u32,
            ..Default::default()
        };
        let mut matched = Vec::new();
        // SAFETY: `entry.dwSize` is initialized to `size_of::<PROCESSENTRY32W>()`.
        if unsafe { Process32FirstW(handle, &mut entry) }.is_ok() {
            loop {
                let nul_pos = entry
                    .szExeFile
                    .iter()
                    .position(|&c| c == 0)
                    .unwrap_or(entry.szExeFile.len());
                let exe = String::from_utf16_lossy(&entry.szExeFile[..nul_pos]);
                let lower = exe.to_ascii_lowercase();
                if targets.iter().any(|t| t == &lower) {
                    matched.push(RunningProcessInfo {
                        pid: entry.th32ProcessID,
                        exe_name: exe,
                    });
                }
                // SAFETY: Iterating over the same valid snapshot handle.
                if unsafe { Process32NextW(handle, &mut entry) }.is_err() {
                    break;
                }
            }
        }
        Ok(matched)
    }
}
