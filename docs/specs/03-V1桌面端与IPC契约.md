# 03 · V1.0 桌面端、Helper 与 IPC 契约

> **适用范围**：`P2.5–P2.8`（并预留 `P3` 事务处置、`P4` 脱敏 AI 与 `V1.5` `WindowsServiceBackend` 扩展锚点）  
> **上游契约**：[architecture.md](../architecture.md) ｜ [02-V1核心规格与规则契约.md](./02-V1核心规格与规则契约.md) ｜ [DESIGN.md](../../DESIGN.md)  
> **进度索引**：[Roadmap.md](../Roadmap.md) ｜ **交互标杆**：[prototype.html](../prototype.html)

---

## 一、P1–P2.3 真实代码基座锚点（防漂移真源）

`P2.5–P2.8` 所有实现必须直接复用以下已验收通过的 Workspace Crate 与公共符号，严禁重复造轮子或改写口径：

| Crate | 已落地核心模块与公共契约 | `P2.5–P2.8` 复用边界 |
| :--- | :--- | :--- |
| `crates/core-protocol` | `VolumeSummary`、`GhostBreakdown`、`SystemHighlight`、`SystemHighlightKind`、`ScanMode`、`SnapshotMeta`、`SnapshotNode`、`DiffNode`、`DiffSummary`、`DiffKind`、`compute_path_hash`、`normalize_volume`、`ROOT_PARENT_HASH`、`resolve_data_dir`、`DataDirResolution` | P2.5 在本 Crate 新增 `ipc` 模块（`PrivilegedBackend` Trait、IPC 信封/命令/错误码与 `UserContext`），保持**零 `tokio` 依赖** |
| `crates/core-mft` | `scan_and_reconcile_volume`、`scan_volume`、`ReconciledVolumeScan`、`ScanOptions`、`ReconcileOptions`、`DirectoryTree`、`TreeNode`、`NodeId`、`TreeStats`、`MftParseStats`、`query_volume_space`、`query_volume_filesystem` | P2.5 在 `apps/helper` 调用 `scan_and_reconcile_volume`；为跨 Named Pipe 高速回传百万节点树，在 `core-mft` 增量提供 `DirectoryTree` 紧凑二进制编解码（`BinaryTreeV1`） |
| `crates/core-snapshot` | `SnapshotStore`（`open_in_data_dir`、`save_reconciled_scan`、`list_snapshots`、`rename_label`、`set_pinned`、`delete_snapshot`、`diff_snapshots`、`diff_snapshot_with_live`、`load_children`）、`CreateSnapshotOptions`、`DiffOptions`（含 `preserve_ancestor_dirs`） | P2.6–P2.8 在 `apps/desktop` 普通权限宿主进程中直接持有 `SnapshotStore`，严禁由提权 Helper 写用户 SQLite |
| `crates/core-rules` | `load_rules_with_user_overrides`、`EnvContext`（`from_current_process` / `from_user_context` / `from_process_with_profile`）、`CompiledRuleEngine`（`classify_tree_with_inventory`、`profile_node`）、`InstalledSoftwareInventory`（`collect_local` / `collect_for_user_sid`）、`DirectoryProfile`、`ProtectedBlacklist` | P2.6 启动时加载内置 `rules/*.yaml`（76 条）叠加 `data_dir.user_rules_dir()`；P2.7–P2.8 在普通权限 UI 进程本地运行 Layer 1 分类与 Layer 2 画像 |
| `rules/` | `ai.yaml`（21）、`dev.yaml`（22）、`windows.yaml`（17）、`im.yaml`（10）、`browsers.yaml`（6），共 76 条内置规则与 18 个白名单 `template_id` | P2.6 作为 Tauri 静态资源随 `apps/desktop` 打包分发（开发期读取仓库根 `rules/`，发布期读取可执行文件资源目录 `rules/`） |

---

## 二、权限分离架构与 `PrivilegedBackend` Trait 契约（P2.5 冻结）

### 1. 进程职责边界（硬不变量）

- **主桌面进程 `apps/desktop`（`diskpulse.exe`，永远普通用户权限）**：
  - 承载 Tauri v2 WebView2 UI、用户态配置（`config.json`）、便携数据目录探针（`resolve_data_dir()`）、SQLite 持久化（`core-snapshot`）、规则引擎与目录画像（`core-rules`）、本地卷枚举与普通权限降级扫描（`ScanMode::WalkFallback`）。
  - 内存中缓存当前激活卷的 `DirectoryTree`、`VolumeSummary` 与 `TreeClassification`，因此即使提权 Helper 因空闲超时或用户点击「立即释放管理员权限」而退出，用户仍可零中断浏览目录树、切换存量 ⇄ Diff、交互 Treemap、检索路径与保存快照。
  - Windows 应用 Manifest 严禁声明 `requireAdministrator`（固定 `asInvoker`）。
- **按需提权助手 `apps/helper`（`diskpulse-helper.exe`，仅在需要特权时拉起）**：
  - 仅执行需要管理员权限的操作：原始卷 NTFS `$MFT` 扫描 + VSS 卷影配额查询（P2.5），以及后续 `P3` 的特权瘦身命令与受限目录处置。
  - **显式用户上下文强制传递**：每次请求必须携带发起方真实用户的 `UserContext`；Helper 严禁读取自身提权令牌的 `%USERPROFILE%` / `%LOCALAPPDATA%` / `HKCU` 或任何用户级环境变量（如 `ONEDRIVE*` / `CARGO_HOME` / `HF_HOME`）。任何路径展开必须经隔离构造的 `EnvContext::from_user_context(&ctx.user_profile, Some(&ctx.local_app_data), &ctx.user_env_overrides)`（仅继承系统级白名单变量并注入 UI 显式透传的真实用户变量），任何按用户注册表采集必须经 `InstalledSoftwareInventory::collect_for_user_sid(Some(&ctx.user_sid))`（查询 `HKEY_USERS\<SID>` 与 `HKEY_USERS\<SID>_Classes`）。
  - Helper 可执行文件解析顺序：优先 `current_exe().parent()/diskpulse-helper.exe`（便携/发版默认布局）；开发态允许环境变量 `DISKPULSE_HELPER_PATH` 或同级 `target/{debug,release}/diskpulse-helper.exe` 回退（仅开发构建启用）。

### 2. `PrivilegedBackend` Trait 签名（`crates/core-protocol/src/ipc.rs`）

为保持 `core-protocol` 纯同步与零 `tokio` 依赖，并确保 V1 `OnDemandHelperBackend` 与 V1.5 `WindowsServiceBackend` 无缝切换，Trait 定义为同步阻塞接口；`apps/desktop` 在 Tauri async command 中统一通过 `tauri::async_runtime::spawn_blocking` 调用：

```rust
pub trait PrivilegedBackend: Send + Sync {
    /// 返回当前后端类型（OnDemandHelper / WindowsService）。
    fn backend_kind(&self) -> BackendKind;

    /// 查询当前连接与提权存活状态（不主动触发 UAC）。
    fn status(&self) -> HelperStatus;

    /// 探活握手；若尚未启动则在需要时拉起（或由上层显式触发）。
    fn ping(&self, user_ctx: &UserContext) -> Result<PongInfo, IpcError>;

    /// 在特权上下文执行单卷扫描（$MFT 优先 + VSS 查询）并回传总账与完整二进制目录树。
    fn scan_volume(
        &self,
        user_ctx: &UserContext,
        req: &ScanVolumeIpcRequest,
    ) -> Result<ScanVolumeIpcOutput, IpcError>;

    /// 按需在特权上下文采集本机及指定用户 SID 的软件安装清单（常规场景 UI 本地采集即可）。
    fn collect_software_inventory(
        &self,
        user_ctx: &UserContext,
    ) -> Result<InstalledSoftwareInventoryPayload, IpcError>;

    /// 主动释放管理员权限：发送 Shutdown、关闭管道并等待 Helper 退出。
    fn shutdown(&self) -> Result<(), IpcError>;
}
```

> **结构拆分说明**：为避免 `core-protocol` 反向依赖 `core-mft` 或 `core-rules`，`ScanVolumeIpcOutput` 在 `core-protocol` 层承载 `ScanVolumeMeta` + 原始二进制字节流 `binary_tree_payload: Vec<u8>`（由 `core-mft::decode_tree_binary` 解码为 `DirectoryTree`），`InstalledSoftwareInventoryPayload` 承载 `serde_json::Value` 或透明 JSON 字符串（由 `core-rules` 反序列化）；亦可在 `apps/helper` 与 `apps/desktop` 共享薄桥接辅助函数完成强类型转换。

### 3. IPC 命令与信封明细（`protocol_version = 1`）

#### 请求与响应信封

```rust
pub const IPC_PROTOCOL_VERSION: u16 = 1;

pub struct UserContext {
    pub user_sid: String,          // 如 "S-1-5-21-..."，用于 DACL 与 HKEY_USERS\<SID> / <SID>_Classes
    pub user_profile: String,      // 真实登录用户 %USERPROFILE%，如 "C:\\Users\\Alice"
    pub local_app_data: String,    // 真实登录用户 %LOCALAPPDATA%
    pub username: Option<String>,  // 仅用于诊断日志脱敏展示，不参与权限判定
    #[serde(default)]
    pub user_env_overrides: BTreeMap<String, String>, // UI 显式透传的真实用户级覆盖变量（APPDATA/ONEDRIVE*/CARGO_HOME 等）
}

pub struct IpcRequestEnvelope {
    pub protocol_version: u16,     // 固定 1；不匹配直接返回 ProtocolVersionMismatch
    pub request_id: u64,           // 会话内单调递增请求号
    pub user_context: UserContext,
    pub command: IpcCommand,
}

pub struct IpcResponseEnvelope {
    pub protocol_version: u16,
    pub request_id: u64,
    pub result: Result<IpcResponse, IpcErrorPayload>,
    pub has_binary_attachment: bool, // true 时紧随若干 0x02 二进制分块帧直至 EOF 帧
}
```

#### 命令全集（P2.5 生效 + P3/V1.5 预留）

| 命令枚举 `IpcCommand` | 阶段 | 请求关键参数 | 响应载荷 `IpcResponse` | 备注 |
| :--- | :--- | :--- | :--- | :--- |
| `Ping` | **P2.5** | 无 | `Pong { helper_pid, helper_version, is_elevated, uptime_ms, idle_timeout_ms, remaining_idle_ms }` | 启动后首帧双向核验与心跳 |
| `GetStatus` | **P2.5** | 无 | `Status(HelperStatus)` | 查询剩余空闲倒计时与运行态 |
| `ListVolumes` | **P2.5** | 无 | `Volumes(Vec<VolumeDriveInfo>)` | 枚举本地卷；UI 亦可免提权直调 |
| `ScanVolume` | **P2.5** | `{ volume, allow_fallback, force_fallback, query_vss, include_ntfs_meta_highlight, max_vhdx_highlights }` | `ScanVolumeMeta { summary: VolumeSummary, fallback_reason, mft_record_count, binary_node_count, binary_byte_len }` + **紧随 `0x02` 二进制树流** | 核心特权通道；调用 `core_mft::scan_and_reconcile_volume` |
| `CollectSoftwareInventory` | **P2.5** | `{ include_machine_hives: bool }` | `SoftwareInventoryJson { json: String }` | 使用 `user_context.user_sid` 防账号错位 |
| `Shutdown` | **P2.5** | `{ reason: String }` | `Ack { message: String }` | 立即退出 Helper（释放权限 / UI 退出） |
| `ReservedAction`（P3 占位） | P3 预留 | 未来拆分为 `CheckFileLocks` / `Quarantine*` / `Junction*` / `ExecuteCommandTemplate` | P2.5 若收到未知命令统一返回 `IpcErrorCode::UnsupportedCommand` | 对应 P2.3 冻结的 18 个 `template_id` 白名单 |
| `ReservedUsn`（V1.5 占位） | P5 预留 | 未来拆分为 `QueryUsnDelta` / `GetLiveTreeSnapshot` | 同上 | 待 P5.0 规格冻结 |

#### 标准化错误码 `IpcErrorCode`

| 错误码 (`snake_case`) | 含义与前端处理约定 |
| :--- | :--- |
| `elevation_cancelled` | 用户取消 UAC 弹窗（Win32 `ERROR_CANCELLED = 1223`）；前端提示「已取消提权」，提供「重试 UAC 扫描」与「使用普通权限降级扫描」两个显式按钮 |
| `helper_not_found` | 未找到 `diskpulse-helper.exe`；提示检查便携包完整性 |
| `helper_start_timeout` | Helper 在 `15s` 内未就绪或异常退出 |
| `auth_rejected` | DACL / 客户端 PID / 进程创建时间 / 服务端镜像路径校验失败；立即断开并告警 |
| `protocol_version_mismatch` | UI 与 Helper 版本不一致；提示重启应用或重新解压便携包 |
| `invalid_request` | 非法卷号、非法路径或参数超界 |
| `scan_failed` | 扫描执行失败（附详细底层原因，不吞错） |
| `pipe_broken` | 管道中途断开（如 Helper 超时回收或被外部终止）；客户端清理失效连接并允许下次请求自动重建 |
| `unsupported_command` | 当前版本未启用该保留命令 |
| `internal_error` | 未分类内部错误 |

---

## 三、Named Pipe 帧协议、鉴权与生命周期铁律（P2.5 施工基准）

### 1. 传输帧协议与 `BinaryTreeV1` 大树高速回传

为避免百万级 `DirectoryTree` 节点经 JSON 序列化导致数百 MB 内存峰值与数秒延迟，Named Pipe 统一采用定长头帧协议（小端序）：

```text
+-----------------------+-------------------+-------------------------------+
| payload_len: u32 (LE) | frame_type: u8    | payload: [u8; payload_len]    |
+-----------------------+-------------------+-------------------------------+
```

- `frame_type = 0x01`（`JsonControl`）：UTF-8 JSON 信封，单帧上限 **`16 MiB`**（超限立即拒收并断开）。
- `frame_type = 0x02`（`BinaryChunk`）：分块二进制附件，单块建议 **`2 MiB`**、上限 **`4 MiB`**，整附件总上限 **`512 MiB`**；块内前 4 字节为小端 `chunk_seq: u32`（从 `0` 递增校验防错序）。
- `frame_type = 0x03`（`BinaryEof`）：附件结束哨兵帧，`payload_len = 8`，载荷为 `[total_chunks: u32][crc32_or_xxh3_low32: u32]`（采用既有 `xxhash-rust` `xxh3_64` 低 32 位对完整二进制流做完整性校验，零新增依赖）。

#### `BinaryTreeV1` 编码布局与解码安全约束（新增于 `crates/core-mft/src/wire.rs`）

- 魔数 `"DPT1"`（4 字节）+ 版本 `u16 = 1` + `scan_mode: u8` + `reserved: u8` + `volume_len: u16` + `volume_utf8` + `TreeStats` 固定 15 个 `u64` 字段 + `node_count: u32`。
- 每条 `TreeNode` 按固定字段小端写出：`parent: u32`（`u32::MAX` 表示 `None`）、`first_child: u32`、`next_sibling: u32`、`frn_present: u8` + `frn: u64`、`flags: u8`（位打包 `is_dir | is_meta | is_reparse_point | is_cloud_placeholder | is_compressed_or_sparse | is_hardlink_duplicate`）、`reparse_tag_present: u8` + `reparse_tag: u32`、`hard_link_count: u16`、`file_attributes: u32`、`modified_time_ms: i64`、`own_allocated_bytes: u64`、`allocated_bytes: u64`、`logical_bytes: u64`、`file_count: u64`、`dir_count: u64`、`name_len: u16` + `name_utf8`。
- **编解码安全校验硬约束（防越界 panic 与 OOM）**：
  - 编码端须显式检查 `volume_utf8.len() <= u16::MAX`、每个 `name_utf8.len() <= u16::MAX` 以及 `nodes.len() <= u32::MAX as usize`，超界返回错误（严禁静默截断）。
  - 解码端须在构建 `DirectoryTree` 前完整校验：`1 <= node_count <= 20_000_000`、`scan_mode` 枚举值合法、根节点 `nodes[0].parent == None`、所有非 `u32::MAX` 的 `parent`/`first_child`/`next_sibling` 均严格 `< node_count` 且无自环（`parent != idx`、`first_child != idx`、`next_sibling != idx`）、所有字符串为严格合法 UTF-8，且帧字节流解码完毕后无截断、无尾随冗余字节。
- 百万节点体积约 `70–95 MiB`，本机 Named Pipe 传输与解码目标耗时 `< 150ms`，且 100% 保留 `DirectoryTree` 全部字段与 Arena 拓扑。

### 2. Named Pipe 命名与启动参数契约

- **Pipe 名称**：`\\.\pipe\DiskPulse.Helper.<ui_pid>.<128bit_hex>`
  - `<128bit_hex>` 必须由 Windows CSPRNG `BCryptGenRandom` 生成 16 字节并编码为 32 位小写十六进制；严禁使用时间戳或伪随机种子。
- **启动命令行参数（UI 通过 `ShellExecuteExW("runas")` 传入，严禁携带任何密钥或 Token）**：
  - `--pipe <pipe_name>`：Helper 必须正则/格式校验匹配 `\\.\pipe\DiskPulse.Helper.<client_pid>.<32hex>`。
  - `--client-pid <u32>`：发起方 UI 进程 PID。
  - `--client-creation-ft <u64>`：UI 进程 `GetProcessTimes` 得到的 64-bit `CreationTime` FILETIME（防 PID 复用）。
  - `--client-sid <sid>`：UI 进程当前用户 SID（`S-1-5-21-...`）。
  - `--idle-timeout-secs <u64>`：默认 `300`（5 分钟），Helper 硬钳位在 `30..=1800` 秒。

### 3. 四层纵深鉴权（服务端 + 客户端双向校验）

1. **管道内核硬属性**：Helper 调用 `CreateNamedPipeW` 时必须同时指定 `PIPE_ACCESS_DUPLEX | FILE_FLAG_FIRST_PIPE_INSTANCE | FILE_FLAG_OVERLAPPED` 与 `PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS`，且 `nMaxInstances = 1`，彻底阻断远程 SMB 接入与同名管道劫持。
2. **最小权限 SDDL DACL + Medium 完整性标签（MIC）**：
   - Helper 查询自身主令牌用户 SID `<helper_sid>`，与 `--client-sid` 校验合法性（`ConvertStringSidToSidW`）后拼装受保护 DACL 与 SACL Mandatory Label（**必须显式附加 `S:(ML;;NW;;;ME)`**，否则 High-IL 提权 Helper 创建的管道默认继承 High MIC `NO_WRITE_UP`，Medium-IL 普通权限 UI 调用 `CreateFileW(GENERIC_READ | GENERIC_WRITE)` 会因 MIC 先于 DACL 评估而在实机 UAC 场景直接报 `ERROR_ACCESS_DENIED`）：
     - 若 `<helper_sid> == <client_sid>`：`D:P(A;;GA;;;SY)(A;;GRGW;;;<client_sid>)S:(ML;;NW;;;ME)`
     - 若标准用户经管理员凭据提权（`<helper_sid> != <client_sid>`）：`D:P(A;;GA;;;SY)(A;;GA;;;<helper_sid>)(A;;GRGW;;;<client_sid>)S:(ML;;NW;;;ME)`
   - 对 `<client_sid>` 严格收窄为 `GRGW`（仅允许读写通信，严禁授予 `GA` / `WRITE_DAC` / `WRITE_OWNER` / `FILE_CREATE_PIPE_INSTANCE`）；严禁授予 `Everyone (WD)`、`Users (BU)` 或 `Authenticated Users (AU)` 任何权限。
3. **客户端 PID + CreationTime + SID 三重核验**：
   - `ConnectNamedPipe` 完成后，**在读取或写入任何字节之前**必须依次校验：
     1. `GetNamedPipeClientProcessId` 返回的 `actual_pid == --client-pid`；
     2. `OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, actual_pid)` + `GetProcessTimes` 得到的 `creation_ft == --client-creation-ft`；
     3. `OpenProcessToken` 解析客户端令牌 SID 与 `--client-sid` 一致。
   - 任一不匹配须**不读写任何字节**、立即 `DisconnectNamedPipe` 拒绝服务并记录拒绝事件，随后在剩余启动/空闲窗口内继续等待合法 UI 连接（绝不进入请求分发，也不因一次外部探测就误杀合法等待窗口）。
4. **UI 侧客户端内核级强绑定反校**：
   - UI 通过 `ShellExecuteExW("runas")` 拉起 Helper 时**必须设置 `SEE_MASK_NOCLOSEPROCESS`** 以获取子进程句柄 `sei.hProcess`（并在等待管道就绪循环中同时检测 `sei.hProcess` 退出状态，避免 Helper 启动失败后白等 15s）。
   - UI 调用 `CreateFileW`（附 `SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION`）连接后，优先以内核级 `GetNamedPipeServerProcessId(pipe) == GetProcessId(sei.hProcess)` 做强绑定核验（即便跨权限 `QueryFullProcessImageNameW` 返回 `ERROR_ACCESS_DENIED` 也能彻底抵御同用户恶意蹲坑管道）；同权限态再叠加校验 `QueryFullProcessImageNameW`，随后发送 `Ping` 核验 `helper_pid == server_pid` 与 `protocol_version == 1`。

### 4. 生命周期、防孤儿与免 UAC 自动化测试契约

- **启动等待超时**：Helper 创建管道后 `15s` 内若未收到合法 UI 客户端连接，自动退出。
- **UI 存活绑定（防僵尸提权进程）**：Helper 启动即打开 `--client-pid` 的 `SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION` 句柄并复核 `CreationTime`；在等待连接与空闲等待循环中通过 `WaitForMultipleObjects` 同时等待「管道 Overlapped I/O 事件」「UI 进程退出句柄」与「剩余空闲超时」——UI 进程一旦崩溃或被任务管理器强杀，Helper 在 `< 500ms` 内自动清理退出。
- **短空闲超时复用**：默认 `300s` 无新请求自动关闭管道退出；每次处理完请求刷新 `last_activity_ms`。
- **显式释放与优雅退出**：UI 状态栏点击「立即释放管理员权限」或主窗口退出时发送 `IpcCommand::Shutdown`，Helper 回复 `Ack` 后立即以退出码 `0` 结束。
- **P2.5 免 UAC 自动化测试要求**：
  - `OnDemandHelperBackend` 必须将进程启动器抽象为可替换策略（默认 `RunAsLauncher` 走 `ShellExecuteExW("runas")`，测试模式注入 `DirectProcessLauncher` 普通权限拉起真实 `diskpulse-helper.exe`）。
  - 集成测试须真实启动 `diskpulse-helper.exe` 验证：(a) `Ping` / `GetStatus` / `ScanVolume(force_fallback=true)` + `BinaryTreeV1` 端到端闭环；(b) 非预期 PID 第三方进程尝试连接同一 Named Pipe 被服务端 `auth_rejected` 立即拦截；(c) 极短空闲超时（如测试覆盖内部构造或短超时测试）自动退出；(d) 显式 `Shutdown` 立即退出且无残留进程。

---

## 四、`apps/desktop` 依赖、目录与脚本基线（P2.6 冻结）

### 1. Cargo Workspace 与 Rust 依赖增量授权

- 在根目录 `Cargo.toml` 的 `[workspace].members` 依次加入：
  - P2.5：`"apps/helper"`
  - P2.6：`"apps/desktop/src-tauri"`
- 在根目录 `Cargo.toml` 的 `[workspace.dependencies]` 补充：`core-rules = { path = "crates/core-rules" }`。
- **仅授权新增以下 Rust 依赖**（P2.5 零新增外部 crate，仅复用已有 `windows = "0.101"` 增量启用 Win32 特性）：
  - `apps/helper`：复用 `core-protocol`、`core-mft`、`core-rules`、`serde`、`serde_json`、`xxhash-rust`、`windows = "0.101"`（启用 `Win32_Foundation`、`Win32_Security`、`Win32_Security_Authorization`、`Win32_Security_Cryptography`、`Win32_Storage_FileSystem`、`Win32_System_IO`、`Win32_System_Pipes`、`Win32_System_Threading`）。
  - `apps/desktop/src-tauri`（P2.6 新增）：`tauri = "2"`、`tauri-build = "2"`（build-dependency），以及复用 workspace 的 `core-protocol`、`core-mft`、`core-snapshot`、`core-rules`、`serde`、`serde_json`、`windows = "0.101"`（追加 `Win32_Foundation`、`Win32_Storage_FileSystem`、`Win32_UI_Shell`、`Win32_System_Pipes`、`Win32_System_Threading`、`Win32_Security`、`Win32_Security_Authorization`、`Win32_Security_Cryptography`）。

### 2. 前端依赖与包管理器基线（`apps/desktop/package.json`）

- **工具链实测版本**：本机已验证 `Node v26.3.0` + `pnpm 12.26.0`（锁定使用 `pnpm`，严禁混用 `npm`/`yarn` 产生多 lockfile）。
- **授权依赖清单**：
  - `dependencies`：
    - `react` (`^19.0.0`)、`react-dom` (`^19.0.0`)
    - `@tauri-apps/api` (`^2.0.0`)
    - `lucide-react` (`^0.475.0`，轻量线性图标，按需 tree-shake，统一 Precision Workstation 视觉语言)
  - `devDependencies`：
    - `typescript` (`^5.7.0`)
    - `vite` (`^6.0.0`)、`@vitejs/plugin-react` (`^4.3.0`)
    - `@tauri-apps/cli` (`^2.0.0`)
    - `@types/react` (`^19.0.0`)、`@types/react-dom` (`^19.0.0`)
    - `vitest` (`^3.0.0`)、`jsdom` (`^26.0.0`)
    - `@testing-library/react` (`^16.2.0`)、`@testing-library/jest-dom` (`^6.6.0`)、`@testing-library/user-event` (`^14.6.0`)
- **明确禁装清单（防包体膨胀与风格漂移）**：不引入 Ant Design / MUI / Tailwind 重型全家桶 / ECharts / D3 / Redux；全部主题样式以 `apps/desktop/src/styles/tokens.css` 为唯一真源（对齐 `DESIGN.md` 与 `docs/prototype.html` 暗/亮双主题 Token），Treemap 使用纯 TypeScript Squarified 算法 + 原生高 DPI `<canvas>`。

### 3. 标准化脚本基线（P2.6 落地后回填 `AGENTS.md` §2）

```json
{
  "scripts": {
    "dev": "vite",
    "typecheck": "tsc --noEmit",
    "test:run": "vitest run",
    "build": "vite build",
    "tauri": "tauri",
    "tauri:dev": "tauri dev",
    "tauri:build": "tauri build --no-bundle"
  }
}
```

> **防卡死约束**：所有自动化测试脚本必须使用 `pnpm --dir apps/desktop test:run`（对应 `vitest run`），严禁裸跑 watch 模式。

### 4. `apps/desktop` 规划目录结构

```text
apps/desktop/
├── package.json / tsconfig.json / vite.config.ts / vitest.config.ts / index.html
├── src/
│   ├── main.tsx / App.tsx
│   ├── styles/
│   │   ├── tokens.css                  # DESIGN.md 暗/亮语义 Token 与 5 态风险色唯一真源
│   │   └── global.css                  # 精密工作台骨架、tabular-nums、长路径截断、reduced-motion
│   ├── types/ipc.ts                    # Rust ↔ TS 强类型契约（64 位哈希统一 string）
│   ├── services/
│   │   ├── bridge.ts                   # Tauri invoke 封装 + 浏览器预览/单测 Mock Bridge
│   │   └── format.ts                   # 字节 / Δ / 时间 / 百分比格式化纯函数
│   ├── components/
│   │   ├── TopBar.tsx                  # 单卷切换、MFT 秒扫、拍快照、Helper 权限状态/释放按钮、主题切换
│   │   ├── SideRail.tsx                # 左侧导航（概览雷达 / 空间探索 / 治理与安全网占位）+ 数据目录模式徽章
│   │   ├── RiskBadge.tsx               # 5 态语义标签（色标 + 图标 + 文字，禁纯色传意）
│   │   ├── LedgerCard.tsx              # 总账守恒条 + 幽灵差额 vs 可见系统大户防双计分离明细
│   │   ├── SnapshotTimeline.tsx        # 快照时间轴、近 7 天 SVG 趋势折线、创建/重命名/钉选/删除
│   │   ├── NestedTreeTable.tsx         # 存量 ⇄ Diff 嵌套目录树（懒加载展开、排序、键盘焦点）
│   │   └── TreemapCanvas.tsx           # 可折叠高 DPI Canvas Squarified Treemap（hover + 双击下钻）
│   ├── pages/
│   │   ├── HomePage.tsx                # P2.7 概览雷达
│   │   ├── ExplorerPage.tsx            # P2.8 空间探索（存量 ⇄ Diff 二合一）
│   │   └── GovernancePlaceholder.tsx   # P3 治理与安全网占位页（透明提示待 P3 接入）
│   └── __tests__/                      # Vitest 组件与算法单测
└── src-tauri/
    ├── Cargo.toml / build.rs / tauri.conf.json
    ├── capabilities/default.json       # Tauri v2 最小权限声明
    └── src/
        ├── main.rs / lib.rs            # 启动探针、规则编译、窗口退出释放 Helper 钩子
        ├── state.rs                    # DesktopState（内存扫描缓存、SnapshotStore、RuleEngine、Backend）
        ├── commands.rs                 # #[tauri::command] 命令层（spawn_blocking 包装）
        └── dto.rs                      # 前端专用 DTO 与 path_hash 十六进制字符串转换
```

---

## 五、Tauri v2 前后端 IPC 命令与防坑契约（P2.6–P2.8）

### 1. 跨语言数据序列化硬规则

1. **64 位 `path_hash` / `parent_hash` 强制字符串化**：JavaScript `number` 仅精确到 `2^53 - 1`，而 `core-protocol` 的 `xxh3_64` 为完整 64-bit `u64`。凡跨 Tauri JSON 传输的 `path_hash` 与 `parent_hash` 一律编码为 **16 位定长小写十六进制字符串**（如 `"0000000000000000"` 表示 `ROOT_PARENT_HASH`，`"8f3a12c09d4e5510"` 表示节点哈希），Rust 侧经 `u64::from_str_radix(s, 16)` 还原，严禁用 JS `number` 传输 64 位哈希。
2. **大字节数与时间戳**：字节计数（`u64`）与 Unix 毫秒时间戳（`i64`）在 9 PB / 公元 27 万年内均远小于 `2^53 - 1`，可直接序列化为 JSON `number`（Rust `i64`/`u64` 正常透传）。
3. **严禁一次性向前端传输百万节点树**：内存全量 `DirectoryTree` 始终常驻 Rust `DesktopState`，前端仅通过「按父节点分页懒加载」「Treemap Top-N 聚合」「后端路径检索」三种按需查询窗口读取视图数据；`DesktopState` 仅对**目录节点**按需建立 `HashMap<u64, NodeId>` 路径哈希反查索引（约 5–10 万项、占 ~2 MB），而非对百万单文件全量建表，兼顾低内存与 O(1) 懒加载响应。

### 2. Tauri Command 冻结清单

| Command 名称 | 阶段 | 入参摘要 | 返回 DTO 摘要 |
| :--- | :--- | :--- | :--- |
| `get_app_bootstrap` | **P2.6** | 无 | `AppBootstrapDto { app_version, data_dir, db_path, config_path, user_rules_dir, is_ui_elevated, user_profile, builtin_rule_count, user_rule_count, volumes, helper_status, default_volume, theme }` |
| `set_theme` | **P2.6** | `{ theme: "dark" \| "light" }` | `()`（持久化到 `data_dir/config.json`） |
| `list_volumes` | **P2.7** | 无 | `Vec<VolumeDriveInfo>`（普通权限直查所有本地盘符） |
| `get_helper_status` | **P2.7** | 无 | `HelperStatusDto`（不拉起 UAC） |
| `release_helper` | **P2.7** | 无 | `HelperStatusDto`（立即发送 `Shutdown` 释放管理员权限） |
| `scan_volume` | **P2.7** | `{ volume, prefer_mft, auto_save_snapshot, snapshot_label? }` | `ScanSessionDto { summary, tree_stats, fallback_reason?, saved_snapshot?: SaveSnapshotReportDto, classification_counts, helper_status }` |
| `get_home_overview` | **P2.7** | `{ volume, base_snapshot_id? }` | `HomeOverviewDto { volume, summary, snapshots, active_base_snapshot_id?, trend_points, delta_vs_base?, top_growth, quick_wins, unknown_heavyweights_count, unknown_heavyweights_bytes, reclaimable_estimate_bytes }` |
| `list_snapshots` | **P2.7** | `{ volume? }` | `Vec<SnapshotMeta>` |
| `create_snapshot` | **P2.7** | `{ volume, label, is_pinned }` | `SaveSnapshotReportDto`（将 `collisions[].path_hash` 编码为 16 位小写十六进制字符串，严禁直接返回裸 `u64`） |
| `rename_snapshot` | **P2.7** | `{ id, label }` | `SnapshotMeta` |
| `set_snapshot_pinned` | **P2.7** | `{ id, is_pinned }` | `SnapshotMeta` |
| `delete_snapshot` | **P2.7** | `{ id, force_if_pinned? }` | `bool`（钉选快照在 `force_if_pinned != true` 时返回保护错误） |
| `get_explorer_children` | **P2.8** | `{ volume, mode: "stock" \| "diff", parent_path_hash?, base_snapshot_id?, target_snapshot_id?, risk_filter?, query?, noise_threshold_bytes?, offset?, limit? }` | `ExplorerChildrenResponse { parent_path, breadcrumbs, total_children, items: Vec<ExplorerRowDto> }` |
| `get_treemap_tiles` | **P2.8** | `{ volume, mode: "stock" \| "diff", root_path_hash?, base_snapshot_id?, target_snapshot_id?, max_tiles?, risk_filter? }` | `TreemapResponse { root_path, total_metric_bytes, tiles: Vec<TreemapTileDto> }`（尾部自动归并 `其他 (N 项)`） |
| `search_explorer_nodes` | **P2.8** | `{ volume, mode: "stock" \| "diff", query, risk_filter?, base_snapshot_id?, target_snapshot_id?, limit? }` | `SearchNodesResponse { total_matched, items: Vec<ExplorerRowDto> }` |
| `get_node_profile` | **P2.8** | `{ volume, path_hash, probe_authenticode? }` | `DirectoryProfileDto`（直接映射 `core_rules::DirectoryProfile`，含 `file_contents_read: false`） |

### 3. 核心前端渲染与防双计契约（P2.7–P2.8 必守）

- **总账守恒与防双计（修正原型简化口径）**：
  - `LedgerCard` 主分段条必须严格渲染 `total_used = file_allocated + ghost_bytes` 与 `free_bytes = total_capacity - total_used`，绝不把 `system_highlights` 再次叠加到总账条中。
  - 展开明细面板严格分为两栏：
    1. **不可见幽灵差额（`ghost_breakdown`，合计等于 `ghost_bytes`）**：展示 `VSS 卷影副本`（`vss_available == false` 时显示「普通权限下不可读取，提权扫描后可见」）+ `卷保留区与未计元差额`（`unaccounted_meta_bytes`）。
    2. **可见系统大户（`system_highlights`，徽标明示「已计入文件实占，不重复加总」）**：展示 `hiberfil.sys`、`pagefile.sys`、`swapfile.sys`、`DriverStore`、`Windows.edb` 及 `.vhdx`（若 `compactable_hole_bytes > 0`，附加「可压缩空洞约 X GB」提示）。
- **单卷切换**：顶部栏提供本地盘符下拉选择器（默认 `C:`，支持切换任意本地卷），切换卷时同步刷新该卷的 `HomeOverviewDto`、`snapshots` 时间轴与探索树上下文；V1 不做多卷合并视图。
- **存量 ⇄ Diff 二合一嵌套树（P2.8）**：
  - 切换 `存量视图` ⇄ `快照对比 Diff` 时复用同一嵌套树表格组件；`Diff` 模式默认以最近历史快照为基准对比当前实时扫描（也支持下拉任选两份持久化快照），后端构造树时自动开启 `DiffOptions { preserve_ancestor_dirs: true, .. }` 保证祖先链路不断裂。
  - 所有字节与 `Δ` 列强制等宽 `tabular-nums`，路径列单行省略配完整 `title` tooltip，行点击可展开轻量详情卡展示 `explain` 与 Layer 2 `DirectoryProfile`（完整 3 步处置抽屉留待 `P3.5` 联调）。
- **可折叠 Canvas Treemap（P2.8）**：
  - 基于纯 TS Squarified 布局算法在 `<canvas>` 按 `window.devicePixelRatio` 渲染，支持展开/折叠按钮、5 态风险语义着色、悬停提示完整路径/体积/`Δ`、单击高亮联动目录树行、双击目录块下钻与顶部面包屑逐级返回。
- **视觉与键盘底线**：
  - 暗色默认 + 亮色一键切换，复用 `tokens.css` 与 5 态风险色（绿/琥珀/橙/红/紫），所有状态均配文字/图标而非纯色。
  - 适配 `1280×800` 及窄至 `1024×700` 无横向裁切，支持 `Tab` / `Enter` / `Esc` 键盘主流程与 `prefers-reduced-motion: reduce`。

---

## 六、`P2.5–P2.8` 阶段验收映射与 `M-P2` 核验衔接

| 阶段 | 核心交付 | 自动化验收命令 |
| :--- | :--- | :--- |
| **P2.5** | `core-protocol::ipc`、`core-mft::wire`（`BinaryTreeV1`）、`apps/helper`（随机 Named Pipe + SDDL DACL + PID/CreationTime 校验 + 显式 `UserContext` + 空闲超时/UI 退出绑定/Shutdown）与免 UAC 端到端安全集成测试 | `cargo test --workspace && cargo clippy --workspace --all-targets -- -D warnings` |
| **P2.6** | `apps/desktop`（Tauri v2 + React + TS + `tokens.css` + `resolve_data_dir` 探针 + `rules/*.yaml` 加载与资源配置 + `vitest run` 单测），并实测回填 `AGENTS.md` §2 命令表 | `cargo test --workspace && pnpm --dir apps/desktop typecheck && pnpm --dir apps/desktop test:run && pnpm --dir apps/desktop build` |
| **P2.7** | 前端「概览雷达」页面（单卷切换、防双计总账条与明细双栏、快照时间轴与近 7 天趋势图、Helper 权限状态胶囊与「立即释放管理员权限」控制、降级扫描回退提示） | `pnpm --dir apps/desktop typecheck && pnpm --dir apps/desktop test:run && pnpm --dir apps/desktop build` |
| **P2.8** `[CHECKPOINT]` | 前端「空间探索」页面（存量 ⇄ Diff 嵌套目录树、可折叠 Canvas Treemap、路径检索与 5 态风险筛选、Layer 2 本地画像预览）+ P2 全仓联调回归，停机衔接 `M-P2` 实机核验 | `cargo test --workspace && pnpm --dir apps/desktop typecheck && pnpm --dir apps/desktop test:run && pnpm --dir apps/desktop build` |
