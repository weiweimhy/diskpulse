# DiskPulse 总体架构与子系统设计

> **适用版本**：V1.0–V2.0 CLI-First（绿色便携 Helper + 可选常驻哨兵 Service + 普通权限 Agent-Ready 无头 CLI，当前预发布 `v2.0.0-rc.1`）  
> **技术栈**：Rust（Cargo Workspace）+ Tauri v2 + React / TypeScript + SQLite  
> **关联文档**：[Roadmap.md](./Roadmap.md) ｜ [rules-guide.md](./rules-guide.md) ｜ [SKILL.md](./skills/diskpulse-cli/SKILL.md) ｜ `docs/specs/`

---

## 一、总体分层与权限分离架构

核心原则：**主 UI 进程与无头 CLI 永远以普通用户权限（`asInvoker`）运行，绝不把 WebView2 或命令行暴露在高权限上下文下**。特权底层能力封装在独立 Rust Crates 中，通过 `PrivilegedBackend` Trait 抽象 IPC 边界，实现按需提权 Helper 与可选常驻 Service 的平滑切换：

- **按需提权 Helper 模式（默认零常驻）**：普通权限的 Tauri 应用（`diskpulse.exe`）负责界面、用户态配置、SQLite 查询与 `HKCU\Environment` 写入；仅当扫描 `$MFT`、查询系统幽灵空间或执行特权瘦身/搬家时，按需以 `ShellExecuteExW("runas")` 拉起助手 `diskpulse-helper.exe`，并显式传递当前登录用户的 `%USERPROFILE%` 与 SID（彻底规避标准用户 UAC 提权后路径错指 `Administrator` 的问题）。Helper 采用随机 Named Pipe（`\\.\pipe\DiskPulse.Helper.<ui_pid>.<128bit_hex>`）+ 严格 DACL 与客户端 PID/创建时间校验防蹭调，并采用**短空闲超时复用**（默认 5 分钟无请求自动退出、UI 退出时主动关闭、支持手动立即释放权限）。绿色便携版数据目录采用 **`exe 同级\data\` 可写优先，不可写自动回退 `%LOCALAPPDATA%\DiskPulse`**。
- **可选常驻 Service 模式（`DiskPulseSvc.exe`）**：将 `PrivilegedBackend` 切换为 `WindowsServiceBackend`，通过受 ACL 保护的 Named Pipe 对接可选安装的轻量服务（常驻内存目标 `< 30MB`），挂接 NTFS USN Change Journal 实现免 UAC 0 秒秒开、单飞合并实时快照与短 TTL 内存缓存、非监控卷冷基线复用及实时暴涨预警。
- **CLI-First 无头引擎与外部 Agent 协作（`diskpulse-cli.exe`）**：桌面端彻底剥离内置 AI 客户端与 API Key 托管（抽屉保留一键 `%USERPROFILE%` 脱敏诊断摘要复制）；独立普通权限可执行文件 `diskpulse-cli.exe`（Schema v2，显式嵌入 `asInvoker` Manifest）面向外部 AI Agent 与脚本自动化，与桌面端共享 `<data_dir>/diskpulse.db` 与 `<data_dir>/autopilot.lock` 独占文件锁。`DiskPulseSvc.exe` 的 `ClientImagePolicy` 仅放行同级 `diskpulse-cli.exe` 访问只读命令子集，服务端硬拒绝 CLI 发起的一切变更或特权 RPC，严禁把常驻服务变成高权限定时执行器。

```mermaid
flowchart TB
    subgraph UI["前端界面层 (普通权限 · Tauri v2 WebView2 + React + TS)"]
        Views["空间清理(USN 建议) / 空间探索(6 态) / 安全箱与记录(5 KPI) / 设置(7 分区) / 右侧抽屉"]
        Charts["嵌套目录树 + Treemap + 按软件(卸载追踪) + 休眠项目 + 重复文件 + 大文件 Top N"]
    end

    subgraph Bridge["宿主桥接与 Agent-Ready CLI 层 (apps/desktop & apps/cli · 普通权限 asInvoker)"]
        Router["PrivilegedBackend Trait\n按需 Helper | 常驻 Service (CLI 硬锁定只读子集)"]
        AgentCLI["diskpulse-cli.exe (Schema v2)\n只读勘察 / hotspots / 批量取证 / snapshots create / 两阶段 plan+apply"]
        UserOps["用户态读写 & 自治调度\nSQLite / autopilot.lock / playbooks/*.yaml / 可选用户级 Task Scheduler"]
    end

    subgraph Core["特权与核心引擎 (crates/*)"]
        MFT["core-mft\n$MFT 解析 + 非 NTFS 并行降级 + 幽灵对账 + 内存树实时同步"]
        USN["USN Journal 追踪 (apps/service 只读 + 单飞/TTL 缓存) & UI 侧治理顾问/冷却"]
        Snap["core-snapshot\n剪枝快照、自动基线滚动保留与 Diff 引擎"]
        Rule["core-rules\n8 场景域 224 条 YAML + 路径探测 + 指纹 + 孤儿/归属 + 卸载残留/重复文件/休眠/多版本 + 路径脱敏/剧本"]
        Action["core-actions\n黑名单 / RM / 隔离直清 / WOF / 提权 Junction / OneDrive / KnownFolder / 配置改道 / IM 归档 / MSIX / 卸载启动与受控定时引擎"]
    end

    subgraph OS["Windows 原语 & 本地存储"]
        WinAPI["Win32/WinRT: Raw Volume / DeviceIoControl / virtdisk.dll / WOF / CloudFilters\nIKnownFolderManager / PackageManager / TaskScheduler(LUA) / RestartManager / Registry / VSS"]
        DB[("SQLite & 便携配置\n快照树 / 迁移·WOF·归档·卸载·冷却·自治台账 / config.json / playbooks/*.yaml")]
    end

    UI <--> Bridge
    Bridge <--> Core
    Bridge <--> DB
    Core <--> WinAPI
```

---

## 二、当前目录结构（Cargo Workspace）

```text
diskpulse/
├── AGENTS.md                  # AI 协作与项目基座规范
├── DESIGN.md                  # 视觉、Token 与交互规范
├── README.md / README.en.md   # 中英开源项目概览与快速开始
├── CHANGELOG.md               # 版本变更记录
├── CONTRIBUTING.md            # 贡献指南与提交流程
├── SECURITY.md                # 安全架构、漏洞披露与完整性校验
├── CODE_OF_CONDUCT.md         # 开源社区行为准则
├── LICENSE                    # 开源协议（MIT）
├── Cargo.toml                 # Cargo Workspace 根配置
├── .github/                   # GitHub Actions CI/Release 工作流与 Issue/PR 模板
├── crates/
│   ├── core-protocol/         # UI ↔ Helper/Service 共享 IPC 协议、DTO 与便携数据目录探针
│   ├── core-mft/              # NTFS $MFT 原始解析 + 非 NTFS 并行降级 + 幽灵对账 + 内存树同步
│   ├── core-snapshot/         # SQLite 剪枝快照存储、自动基线保留与增量 Diff 计算
│   ├── core-rules/            # 声明式 YAML 规则库 + 路径探测 + 指纹 + 孤儿/正向归属 + 卸载残留/重复文件/休眠/多版本 + 脱敏/剧本
│   └── core-actions/          # 黑名单 / RM / 温和关进程 / 隔离直清 / WOF / 提权 Junction / OneDrive / KnownFolder / 配置改道 / IM 归档 / MSIX / 卸载启动与定时引擎
├── apps/
│   ├── desktop/               # Tauri v2 桌面端（普通权限 asInvoker + React + TypeScript）
│   ├── cli/                   # 普通权限 Agent-Ready 无头命令行 diskpulse-cli.exe（Schema v2 + 两阶段 plan/apply）
│   ├── helper/                # 按需提权助手 diskpulse-helper.exe（Named Pipe 四层鉴权 + 流式进度/取消）
│   ├── service/               # 可选轻量后台哨兵 DiskPulseSvc.exe（USN 实时追踪 + 单飞/TTL 缓存 + 免 UAC 秒开）
│   └── poc-cli/               # P1 命令行扫描/幽灵对账/Diff 原型验证工具
├── rules/                     # 内置开源声明式 YAML 规则库（7 文件 / 8 场景域 / 224 条）
├── scripts/
│   ├── package-portable.ps1   # 绿色便携版自动化打包、四二进制 PE/版本戳/路径卫生与三 asInvoker Manifest 审计脚本
│   ├── check-oss-hygiene.ps1  # 开源仓库卫生、三端版本对齐、YAML 唯一性与文档链接校验脚本
│   └── verify-review-ledger.ps1 # 发布审查台账确定性门禁校验脚本
└── docs/
    ├── Roadmap.md             # 薄索引路线图与历史阶段进度
    ├── architecture.md        # 本文档
    ├── rules-guide.md         # YAML 规则编写与合规指南
    ├── prototype.html         # 立项期可交互高保真原型参考
    ├── skills/diskpulse-cli/  # 外部 AI Agent 配套 Skill（SKILL.md）
    ├── V1.0-发布审查台账.md    # R1/R2/R3 代码审查问题与闭环台账
    ├── specs/                 # 需求边界与各版本阶段施工图（01–10 + R1）
    └── handoff/               # 各里程碑阶段交接归档记录
```

---

## 三、五大核心子系统设计

### 1. NTFS `$MFT` 扫描与“幽灵空间”对账（`core-mft`）
- **四条 NTFS 底层不变量**：
  1. 解析 Record 0（`$MFT` 自身）完整 Data Runs，含 `$MFT` 碎片化溢出至 **`$ATTRIBUTE_LIST (0x20)`** 的场景。
  2. 每条 1024 字节记录先应用 **Fixup Array (USA)** 还原扇区尾字节。
  3. 合并扩展记录（`BaseFileRecordSegment != 0`）至主 FRN，避免大碎片文件统计缺失。
  4. 稀疏/压缩文件（如 WSL2 `ext4.vhdx`）必须读取非驻留 `$DATA` 头的 **`CompressedSize`**（偏移 `0x40`），微小驻留文件数据区占用记为 `0`。
- **防误导与防死循环口径**：
  - 内存中以扁平 Arena 索引数组构建目录树；识别 `FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS` / `FILE_ATTRIBUTE_OFFLINE`，OneDrive 云端占位符物理占用记为 `0`。
  - 按唯一 FRN 对硬链接去重计算总账；识别 `FILE_ATTRIBUTE_REPARSE_POINT`，绝不递归穿越跨卷/循环 Junction。
  - 非 NTFS 卷或卷句柄受限时，无缝降级为 Rust 并行遍历（`jwalk` + `GetCompressedFileSizeW`）。
- **总账严格守恒**：`total_used (GetDiskFreeSpaceEx) = file_allocated + ghost_bytes`；独立呈现 `ghost_breakdown`（VSS 阴影副本 + 卷保留区）与 `system_highlights`（`hiberfil.sys`、`pagefile.sys`、`DriverStore`、`Windows.edb`、`.vhdx` 空洞），绝不重复加总；治理后原位刷新内存目录树总账。

### 2. 轻量快照与增量 Diff（`core-snapshot`）
- **剪枝落盘策略**：仅保存**全量目录聚合节点 + 单文件 `≥ 10MB` 大文件节点**（典型 C 盘单份快照约 2–5 MB，写入 `< 300ms`），固定使用 `xxh3_64` `path_hash` 与写入前防撞检测。
- **自动基线、CLI 持久化与 Diff 引擎**：支持桌面自动基线、冷启动只读预览以及 `diskpulse-cli snapshots create` 持久化基线；线性合并任意两份快照（或快照 vs 实时树）并过滤 `< 1MB` 噪声，支持打标与钉选保护。

### 3. 确定性识别引擎、软件归属与 CLI-First 协作（`core-rules` + `apps/cli`）
1. **离线 0ms 规则与指纹**：8 大正交场景域 **224 条**声明式 YAML 规则（兼容旧个人规则 `ai_dev`/`im`）+ Steam/微信/QQ 非默认路径探测 + 通用结构指纹（Chromium/Electron 缓存、AI 权重、日志/崩溃转储、陈旧未完成下载、视频序列帧、Ollama blobs、Scoop 与工作区缓存等）+ 卸载孤儿检测 + 已安装软件正向归属（Win32 + Appx/MSIX + Scoop + 外置数据目录指针）+ 5 生态休眠项目 `ArtifactRoot`、多版本家族 `VersionFamilyAdapter`、官方卸载残留审查与三阶段重复文件发现（排除隔离区内部与数据库定长分片）。
2. **本地目录结构画像**：未命中规则时，本地纯代码计算 Top 扩展名分布、结构化子目录、最近修改时间、年龄分桶与关联可执行文件 Authenticode 签名。
3. **CLI-First 外部 Agent 协作**：彻底移除桌面端内置 AI 客户端与凭据托管；`core-rules::redact` 提供统一 `%USERPROFILE%` 路径脱敏，`diskpulse-cli.exe`（Schema v2）输出严格四层分离（`facts` / `evidence` / `policy` / `decision`）的 JSON/Markdown/Table 观测结果并支持活跃锚点（进程/服务/环境变量）探测；用户自定义剧本（`<data_dir>/playbooks/*.yaml`）采用封闭枚举零 Shell 解析并统一编译为标准 `ActionPlan`。

### 4. 事务性安全处置引擎（`core-actions`）
- **双模式诚实隔离区与安全缓存直清**：多盘默认跨盘隔离（`D:\.DiskPulseQuarantine`，即时实释 C 盘）；单盘同盘暂存优先写可写目录并支持普通权限用户目录回退，UI 与 CLI 均诚实区分「同盘暂存待清空」与「跨盘即时实释」，满 7 天仅提醒永不静默删除。🟢 安全缓存支持可选「直接彻底清理」，仍强制过黑名单与占用预检。
- **占用检测与受保护温和关闭**：动作前经 Windows Restart Manager 列出锁文件进程；针对非系统用户态进程，在 7 条 `ProcessCloseGuard` 安全红线保护下支持二次确认 `WM_CLOSE` 温和关闭重检。
- **原生迁移、源头改道与白名单提权搬家**：
  - 真实用户态独占执行：OneDrive 官方脱水（`ActionKind::Dehydrate` + `CF_PLACEHOLDER_STATE_IN_SYNC`）、已知文件夹 COM STA `IKnownFolderManager::Redirect`（阻断 OneDrive KFM）、AI/工具链配置感知迁移（`≤ 1 MiB` + SHA-256 备份回滚）、微信/QQ 冷媒体跨盘归档（硬排除聊天 `.db`，SQLite + `manifest.json` 精确恢复）、MSIX 便携可行性双门禁试点。
  - 6 步可恢复 Junction 状态机与白名单提权 RPC（`ExecuteJunctionAction` + OS-SID 独立授权）。
  - 全版本通用原生瘦身：`virtdisk.dll` 优先 + `diskpart` 兜底（前置双路径 WSL 停机硬门禁）、WOF 原地透明压缩（仅放行 `WOF_PROVIDER_FILE` 叶文件，按 FRN 校验一键幂等撤销）及强类型零 Shell `CommandTemplate` 白名单。

### 5. 后台哨兵、USN 联动治理与受控自治守护（`apps/service` + `apps/cli` + `core-actions::autopilot`）
- **哨兵服务只读与缓存优化（`apps/service`）**：可选安装轻量 Windows Service，启动 `$MFT` 建树后消费 `FSCTL_READ_USN_JOURNAL`，提供单飞合并实时快照、短 TTL 内存缓存与非监控卷冷基线复用；严禁在服务内引入规则引擎或自主定时清理。
- **UI 侧 USN 联动建议与防反馈环**：将暴涨目录确定性映射为治理建议，支持 `6h/24h/7d` 冷却、路径静音、高增量突破及 DiskPulse 自身操作期 + `60s` 自抑制。
- **受控定时治理与两阶段 CLI 执行**：桌面端与 `diskpulse-cli.exe` 共用 `core-actions::autopilot` 策略/熔断引擎与 `<data_dir>/autopilot.lock` 并发锁；定时策略默认 `preflight_only`，`auto_execute` 仅放行 3 类低风险可逆动作并强制策略指纹校验；Agent 写入仅开放 `plan`（SHA-256 `plan_hash`）→ 人工确认 → `apply --execute` 与两阶段 `quarantine purge`/`gc`。

---

## 四、关键工程风险与硬护栏

| 风险 | 架构级硬护栏 |
| :--- | :--- |
| 外部 AI Agent 幻觉或剧本诱导破坏系统 | `diskpulse-cli.exe` 硬拒直接永久删除（退出码 `3`），`apply` / `quarantine purge` / `gc` 强制两阶段 SHA-256 Hash 确认与默认 `--dry-run`；自定义剧本禁止任意 Shell；引擎层硬编码系统核心黑名单禁止删除与迁移 |
| 搬家过程断电或进程锁死 | Restart Manager 预检 + 完整复制 + SHA-256 校验 + 原子改名备份 + SQLite 事务状态机自动恢复/回滚 |
| 杀软误报原始卷读取 | 全开源、无加壳混淆、标准 Win32 API 调用，构建门禁审计三可执行文件 PE `RT_MANIFEST` (`asInvoker` + `uiAccess="false"`) 与全量 `SHA256SUMS.txt` |
| 提权导致账号路径错乱或服务越权 | UI 与 `diskpulse-cli.exe` 永远普通权限；Helper 显式接收真实用户 Profile；`DiskPulseSvc.exe` 对 CLI 硬锁定仅放行只读命令且严禁服务自主定时写/删 |
| 卸载误删活软件或重复清理丢主本 | 卸载残留强制重采卸载表确认已卸载并交叉剥离同厂商共享目录；重复文件后端强校验每组留存 `>= 1` 份验活主本、跳过同 FRN 硬链接与云占位符、默认不做自动硬链接合并；两者均强制走双模式诚实隔离区 |
