# DiskPulse 项目基座（AGENTS.md）

> 面向极客与 AI/开发重度用户的 Windows 磁盘空间感知、快照 Diff 与安全治理桌面工具。  
> **当前状态**：`v2.0.0`（已完成全路线图 `P1–P5`、发布审查 `R1`–`R3`、`E1–E6`、**CLI-First 架构演进**、224 条全域规则库、应用内 GitHub Releases SHA-256 校验自更新及 GitHub Actions 自动化打包发版流水线；桌面端零内置 AI 客户端与零 API Key 托管，普通权限无头命令行 `diskpulse-cli.exe` 升级为面向外部 AI Agent 的 Schema v2 引擎，配套 [docs/skills/diskpulse-cli/SKILL.md](./docs/skills/diskpulse-cli/SKILL.md)；详见 [docs/Roadmap.md](./docs/Roadmap.md)）。

## 1. 技术栈与形态锚点

- **核心架构**：Cargo Workspace（Rust：`core-protocol` / `core-mft` / `core-snapshot` / `core-rules` / `core-actions` + `apps/desktop` / `apps/helper` / `apps/service` / `apps/cli` / `apps/poc-cli`）+ Tauri v2 + React / TypeScript + SQLite，内置 7 份声明式 YAML 规则库（8 大场景域、224 条高价值规则）、4 视图桌面工作台（空间清理 / 空间探索 6 态 / 安全箱与记录 5 枚 KPI 导航 / 设置 7 分区 + 统一处置抽屉），以及面向外部 AI Agent 的完整无头 CLI（`diskpulse-cli.exe` Schema v2，含 `report` 脱敏体检摘要卡与 SARIF 2.1.0 导出）。
- **权限分离模型**：主 UI 进程（`apps/desktop`）与无头命令行（`apps/cli`）**永远以普通用户权限（`asInvoker`）运行**；特权操作经 `PrivilegedBackend` Trait 路由至独立进程——V1 为按需提权助手（`apps/helper`，Named Pipe IPC），V1.5 切换为可选常驻轻量服务（`apps/service`，挂载 NTFS USN Change Journal；服务端对 `diskpulse-cli.exe` 硬锁定仅放行只读命令子集，严禁服务自主定时写/删）。
- **视觉与交互参考**：设计规范见 [DESIGN.md](./DESIGN.md)，可交互高保真原型见 [docs/prototype.html](./docs/prototype.html)。

## 2. 命令与验证闭环（已实测）

| 用途 | 实测命令 | 说明 / 防卡死约束 |
| :--- | :--- | :--- |
| Rust 单包快测 | `cargo test -p <crate>` | 日常修改优先定向单包（如 `core-mft`、`diskpulse-desktop`）；不先跑全仓打包 |
| Rust 全仓回归 | `cargo test --workspace` | 覆盖全部核心 Crate、`apps/poc-cli`、`apps/cli`、`apps/helper`、`apps/service` 与 `apps/desktop/src-tauri` |
| Rust 静态检查 | `cargo clippy --workspace --all-targets -- -D warnings` | 零告警通过；严禁靠 `#[allow(...)]` 掩盖真实缺陷 |
| 前端类型检查 | `pnpm --dir apps/desktop typecheck` | 对应 `tsc --noEmit`（锁定 `pnpm`，`apps/desktop/pnpm-workspace.yaml` 显式放行 `esbuild`） |
| 前端非阻塞单测 | `pnpm --dir apps/desktop test:run` | 对应 `vitest run` 非 watch 模式，禁止裸跑 `vitest` watch |
| 前端构建检查 | `pnpm --dir apps/desktop build` | 对应 `vite build`，验证前端资产打包并跳过完整桌面安装包构建 |
| Rust 格式与文档检查 | `cargo fmt --all -- --check` & `$env:RUSTDOCFLAGS="-D warnings"; cargo doc --workspace --no-deps` | 与 GitHub CI 一致的格式与 Rustdoc 零告警门禁 |
| 开源仓库卫生检查 | `pwsh -File scripts/check-oss-hygiene.ps1` | 校验四处版本对齐、224 条 YAML 规则唯一性、零本机路径残留与公开文档链接完整性 |
| 版本统一同步 | `pwsh -File scripts/bump-version.ps1 -Version <SemVer>` | 一键同步 Cargo/package/Tauri/previewBridge 与 README 版本并联动卫生门禁 |
| 绿色便携版打包 | `pwsh -File scripts/package-portable.ps1` | 校验版本对齐、构建 Release 四二进制（`diskpulse.exe`/`diskpulse-helper.exe`/`DiskPulseSvc.exe`/`diskpulse-cli.exe`）、三非提权二进制 `asInvoker` PE Manifest 及路径卫生审计，输出 `dist/portable/*.zip` 与 `SHA256SUMS.txt` |

## 3. 系统不变量与隐形地雷（必读）

以下约束从单文件代码里看不出来，违反会直接导致严重数据安全事故或跨版本崩溃：

1. **禁止高权限运行 WebView2（账号错位与安全面）**：标准用户通过管理员凭据 UAC 提权单进程时，`%USERPROFILE%` 与 `HKCU` 会错指 `Administrator`。因此 UI 永远普通权限运行，`helper` 必须接收 UI 显式传入的真实用户 Profile 与目标路径。
2. **NTFS `$MFT` 四条解析不变量**：必须处理 `$MFT` 碎片化溢出 `$ATTRIBUTE_LIST (0x20)`、每条记录先执行 Fixup Array (USA) 修复、归并扩展记录（`BaseFileRecordSegment != 0`）、对稀疏/压缩文件（如 `.vhdx`）读取 `CompressedSize` 而非仅读 `AllocatedSize`；硬链接在总账按 FRN 去重，绝不穿越重解析点导致死循环；非 NTFS 卷自动降级为并行遍历（`GetCompressedFileSizeW`）。
3. **诚实隔离区与安全直清边界（禁假释放与误杀）**：移入同卷隔离区不释放 C 盘可用空间。多盘机器默认跨盘隔离（如 `D:\.DiskPulseQuarantine`）以即时释放 C 盘；单盘机器采用同盘原子暂存时，UI 必须诚实区分「暂存待清空」与「已真实释放」，严禁虚报释放体积。面向 🟢 安全缓存提供「直接彻底清理」模式时，仍必须严格执行硬黑名单与占用预检、明示不可恢复风险并同步刷新内存目录树总账。
4. **Windows 全版本虚拟盘压缩（禁强依赖 `Optimize-VHD`）**：Windows 10/11 家庭版默认无 Hyper-V PowerShell 模块。`.vhdx` 压缩必须优先调用原生 `virtdisk.dll`（`OpenVirtualDisk` + `CompactVirtualDisk`），并以 `diskpart` 兜底。
5. **三级搬家与 Junction 硬黑名单**：原生迁移（`wsl --manage --move` / Docker / 应用内设置）与环境变量重定向优先于 Junction；`C:\Windows`（仅窄白名单允许清理缓存，全子树禁 Junction）、`C:\Windows.old`、`Program Files\WindowsApps`、`AppData\Local\Packages`、OneDrive / Google DriveFS / Dropbox / iCloudDrive 双向云同步根与 WSL 目录严禁创建 Junction 或误删。
6. **CLI-First 外部 Agent 协作与隐私护栏**：DiskPulse 桌面端不内置 AI 客户端或托管外部 API Key，也不执行任意 Shell 命令；外部 AI Agent 通过普通权限 `diskpulse-cli.exe` 接入——只读勘察命令（`summary`/`tree`/`inspect`/`large-files`/`software`/`snapshots`/`diff`/`quarantine list`/`preflight`）支持 `--redact-paths`（用户名脱敏为 `%USERPROFILE%`）且**绝不读取文件内容**（`file_contents_read: false`），写入仅开放两阶段可逆原语（`plan --action quarantine|dehydrate` → 人工确认 `plan_hash` → `apply --confirm-plan-hash ... --execute`），系统核心黑名单目录在引擎层硬编码禁止删除。

## 4. 自主与确认边界

- **Always（放手直做）**：按 `docs/Roadmap.md` 与 `docs/specs/` 推进当前阶段实现、补充单元测试与边界用例、在授权范围内打磨 UI 细节、运行局部快速验证并如实汇报。
- **Ask First（先给方案再动）**：变更 IPC 协议契约、修改 SQLite 持久化 Schema、调整系统黑名单/安全护栏规则、新增核心第三方依赖、推翻视觉方向或全局换架构、执行真实磁盘破坏性实测。
- **Never（硬红线）**：读写 `.env` / API Key 明文或个人文档内容；跳过 Dry-run 或回滚校验直接删用户目录；虚报未运行的命令/测试已通过；顺手修改与当前阶段无关的模块。

## 5. 前端与 UI 衔接底线

- 涉及 UI / 样式改动前，先读 [DESIGN.md](./DESIGN.md) 与 [docs/prototype.html](./docs/prototype.html)，复用共享语义 Token 与 5 态风险色，不散落硬编码色值。
- UI 改动完成后，必须在真实渲染视口核查暗/亮主题、长路径截断、关键交互状态与键盘焦点，并如实说明验收范围。

## 6. 按需路由表

| 任务场景 | 先读文档 |
| :--- | :--- |
| 查看当前阶段进度、验收门禁与下一步指针 | [docs/Roadmap.md](./docs/Roadmap.md) |
| 了解总体架构、Workspace 划分与五大子系统设计 | [docs/architecture.md](./docs/architecture.md) |
| 了解版本变更历史与最新未发布改动 | [CHANGELOG.md](./CHANGELOG.md) |
| 了解立项痛点背景与明确的非目标边界 | [docs/specs/01-背景与需求边界.md](./docs/specs/01-背景与需求边界.md) |
| 实现 V1 规则 Schema、SQLite 表、AI 协议与状态机 | [docs/specs/02-V1核心规格与规则契约.md](./docs/specs/02-V1核心规格与规则契约.md) |
| 实现桌面端、按需提权 Helper 与 Named Pipe / Tauri IPC | [docs/specs/03-V1桌面端与IPC契约.md](./docs/specs/03-V1桌面端与IPC契约.md) |
| 扩展 8 大场景域全域规则库、正向软件归属与按软件聚合视图 | [docs/specs/04-V1.2全域规则图谱与软件归属规格.md](./docs/specs/04-V1.2全域规则图谱与软件归属规格.md) |
| 维护自动基线快照、流式进度取消、大文件 Top N、设置中心与进程温和关闭 | [docs/specs/05-V1.3体验打磨与交互闭环规格.md](./docs/specs/05-V1.3体验打磨与交互闭环规格.md) |
| 推进 V1.4（`E3.1–E3.7`）交互防呆、视觉瘦身、通知与多格式报告导出 | [docs/specs/06-V1.4交互防呆与深度体验规格.md](./docs/specs/06-V1.4交互防呆与深度体验规格.md) |
| 推进 V1.5（`P5.1–P5.3`）`DiskPulseSvc.exe` 哨兵服务与 USN 实时追踪 | [docs/specs/07-V1.5哨兵服务与USN规格.md](./docs/specs/07-V1.5哨兵服务与USN规格.md) |
| 推进 V1.6（`E4.1–E4.6`）空间回收（休眠项目猎杀、Docker/WSL 瘦身、WOF 原地压缩与软件级计划） | [docs/specs/08-V1.6空间回收与软件治理规格.md](./docs/specs/08-V1.6空间回收与软件治理规格.md) |
| 推进 V1.7（`E5.1a–E5.7`）原生迁移与源头改道（OneDrive 脱水、已知文件夹、配置感知迁移、IM 冷归档、旧版本、MSIX 验证与提权 Junction RPC） | [docs/specs/09-V1.7原生迁移与源头改道规格.md](./docs/specs/09-V1.7原生迁移与源头改道规格.md) |
| 推进 V1.8（`E6.1a–E6.8`）自治守护与卸载残留（官方卸载残留审查、重复文件发现与主本保留、USN 联动建议冷却、无头 CLI 与受控定时治理、AI Recipe 推荐与自定义剧本） | [docs/specs/10-V1.8自治守护与卸载残留规格.md](./docs/specs/10-V1.8自治守护与卸载残留规格.md) |
| 查阅发布前全仓/增量代码审查标准、闭环契约与历史问题台账 | [docs/specs/R1-V1.0发布审查标准与闭环契约.md](./docs/specs/R1-V1.0发布审查标准与闭环契约.md) · [docs/V1.0-发布审查台账.md](./docs/V1.0-发布审查台账.md) |
| 编写或扩展 `rules/*.yaml` 声明式规则 | [docs/rules-guide.md](./docs/rules-guide.md) |
| 外部 AI Agent 调用 `diskpulse-cli.exe` 勘察与两阶段受控处置 | [docs/skills/diskpulse-cli/SKILL.md](./docs/skills/diskpulse-cli/SKILL.md) |
| 涉及页面布局、语义色 Token、组件选型与视觉验收 | [DESIGN.md](./DESIGN.md) |
