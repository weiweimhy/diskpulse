<div align="center">

# DiskPulse

**面向极客、开发者与 AI Agent 的 Windows 磁盘空间感知、快照溯源与安全治理工作台**

简体中文 ｜ [English](./README.en.md)

[![CI](https://github.com/weiweimhy/diskpulse/actions/workflows/ci.yml/badge.svg)](https://github.com/weiweimhy/diskpulse/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/weiweimhy/diskpulse?display_name=tag&color=2ea043)](https://github.com/weiweimhy/diskpulse/releases)
[![Platform](https://img.shields.io/badge/platform-Windows%2010%2F11%20x64-0078D6?logo=windows)](https://github.com/weiweimhy/diskpulse/releases)
[![Rust](https://img.shields.io/badge/Rust-%3E%3D1.88-DEA584?logo=rust)](https://www.rust-lang.org/)
[![Tauri](https://img.shields.io/badge/Tauri-v2-FFC131?logo=tauri)](https://v2.tauri.app/)
[![License](https://img.shields.io/badge/license-MIT-blue)](./LICENSE)

[快速开始](#快速开始) · [核心能力](#核心能力) · [AI Agent CLI](#cli-first-外部-ai-agent-引擎) · [权限与安全模型](#权限分离与安全模型) · [参与贡献](./CONTRIBUTING.md)

</div>

---

## 为什么做 DiskPulse？

传统磁盘扫描工具（如 WizTree / SpaceSniffer）能快速展示**“现在谁很大”**，但在真实的 Windows 开发、容器与本地 AI 工作流里，真正耗费精力的是接下来的三个问题：

1. **何时涨的、谁涨的？** 缺少轻量快照时间轴与增量 Diff，模型缓存、构建产物或 `.vhdx` 虚拟盘悄悄吃掉几十 GB 时很难溯源。
2. **是什么、能不能动？** 面对 `AppData`、`WinSxS`、`DriverStore`、Scoop 与各种 AI/IDE 缓存目录，需要确定性的语义规则、已安装软件正向归属与不可绕过的防误删黑名单。
3. **怎么安全腾空间且不再复发？** 删除只是最后手段——更多场景需要原生无损瘦身（`virtdisk.dll` / `DISM` / WOF 透明压缩）、源头改道（Known Folders / 环境变量 / 配置感知迁移 / OneDrive 脱水）、可回滚事务搬家，以及一套可安全委派给外部 AI Agent 的 **CLI-First 无头引擎**。

### 能力对比一览

| 维度 | 传统扫描工具 | DiskPulse |
| :--- | :--- | :--- |
| **扫描与对账** | 快速列举文件大小，常忽略幽灵空间或双计硬链接 | 原生 NTFS `$MFT` 解析 + FRN 硬链接去重 + 严格总账守恒（拆分 VSS/系统大户防双计） |
| **增长溯源** | 仅静态现状 | SQLite 剪枝快照（2–5 MB/份）+ 线性 Diff + 可选 `<30 MB` USN 哨兵实时暴涨预警 |
| **风险定性** | 依赖用户经验肉眼判断 | **224 条**声明式 YAML 规则（8 大场景域）+ 结构指纹 + 软件归属 + 5 态语义风险色 |
| **安全治理** | 直接删除，易误伤系统/云盘 | 双模式诚实隔离区 + 6 步 SHA-256 事务 Junction + WOF 透明压缩撤销 + 原生迁移/改道 |
| **AI 协作方式** | 无，或内嵌 API Key | **CLI-First**：桌面零 Key 托管，`diskpulse-cli.exe` Schema v2 只读取证 + 两阶段 Hash 确认 |
| **分发与升级** | 手动覆盖下载 | 绿色便携单目录（零注册表残留）+ 内置 GitHub Releases **SHA-256 校验原地自更新** |

---

## 核心能力

### 1. 极速 NTFS `$MFT` 扫描与幽灵空间对账
- 原生解析 `$MFT` 二进制记录：完整支持碎片化 `$ATTRIBUTE_LIST (0x20)`、USA Fixup 修复、扩展记录合并、稀疏/压缩文件 `CompressedSize` 口径（精准识别 `.vhdx`）、FRN 硬链接去重、重解析点防循环与 OneDrive 云占位物理归零；非 NTFS 卷或普通权限自动无缝降级为并行遍历（`jwalk` + `GetCompressedFileSizeW`）。
- 严格总账守恒：`total_used = file_allocated + ghost_bytes`，明确拆分不可见幽灵空间（VSS 卷影副本、卷保留区）与可见系统大户（`hiberfil.sys` / `pagefile.sys` / `DriverStore` / `.vhdx` 空洞），拒绝虚报或双计。

### 2. 轻量快照、线性 Diff 与可选 `<30 MB` 常驻哨兵
- **剪枝快照（`core-snapshot`）**：将目录聚合与 `>= 10 MiB` 大文件存入本地 SQLite，单份快照约 2–5 MB，支持自动基线、冷启动只读预览、钉选保护与任意两点线性 Diff。
- **可选后台哨兵（`DiskPulseSvc.exe`）**：默认**不安装、零后台常驻**；按需启用后基于 NTFS USN Change Journal 追踪变动，提供免 UAC 秒开、单飞缓存、每日静默快照与 10m / 1h 暴涨治理建议（带冷却/静音，**严禁服务自主删除任何文件**）。

### 3. 224 条全域规则库与全链路安全治理工作台
- **确定性规则与指纹引擎（`core-rules`）**：内置 7 份声明式 YAML 规则、**224 条**全局唯一规则，覆盖 `ai` / `dev` / `office` / `social` / `entertainment` / `browser` / `system` / `orphan` 8 大场景域，并显式将 `.ssh`/GPG/`.aws`、密码库与加密钱包标记为 `forbidden`（`actions: []`）严防误删。
- **4 视图桌面工作台 + 统一处置抽屉（`apps/desktop`）**：
  - **空间清理**：卷健康总账、本次会话诚实释放战果条、回收站/旧安装包复核、USN 暴涨建议与专项快捷入口。
  - **空间探索（6 态）**：目录树 + Treemap / 按软件聚合（含官方卸载与残留审查） / 大文件 Top N / 三阶段重复文件发现（`>= 1` 主本不灭铁律） / 快照增长 Diff / 休眠项目构建产物（`cargo`/`node`/`dotnet`/`gradle`/`python`）。
  - **安全箱与记录（5 枚 KPI 导航）**：双模式诚实隔离区（跨盘实释 vs 同盘暂存明确区分） / 6 步事务搬家台账与一键迁回 / 原生迁移与默认位置（配置感知迁移、Known Folders 重定向、微信/QQ 冷媒体跨盘归档索引） / WOF 透明压缩台账与 FRN 校验一键撤销 / 不可变审计日志与自治执行记录。
  - **设置中心**：外观与常规（含原生桌面通知与**应用内 GitHub Releases 自更新**）、清理隔离偏好、忽略列表、后台哨兵、定时与 CLI、个人 YAML 规则与零 Shell 自定义剧本。

### 4. CLI-First 外部 AI Agent 引擎
DiskPulse 桌面端**零内置 AI 客户端、零 API Key 托管**（处置抽屉提供一键「复制脱敏诊断摘要」）；面向 Claude Code、Codex、Antigravity、Cursor 等外部 AI Agent，提供独立的普通权限（`asInvoker`）无头引擎 `diskpulse-cli.exe`（Schema v2）与配套 Skill [docs/skills/diskpulse-cli/SKILL.md](./docs/skills/diskpulse-cli/SKILL.md)：

- **100% 只读勘察与脱敏体检报告**（默认 `file_contents_read: false`，支持 `--json` / `--compact-json` / `--redact-paths`）：
  - `summary`、`report`（自动隐藏用户名生成可分享 Markdown 体检卡、JSON 或 **SARIF 2.1.0**）、`hotspots`、`tree`、`inspect`（批量最多 64 路径深度取证，含进程/服务/环境变量活跃锚点与年龄分布）、`large-files`、`software`、`snapshots`、`diff`、`preflight`、`quarantine list`。
- **两阶段受控可逆处置**：
  - `plan --action quarantine|dehydrate` 生成带黑名单/占用预检、诚实释放口径与 SHA-256 `plan_hash` 的标准计划（硬拒直删，退出码 `3`）；
  - `apply --plan-file <file> --confirm-plan-hash <hash>` 默认 `--dry-run`，仅人工确认并显式传入 `--execute` 时加 `autopilot.lock` 执行；`quarantine purge` / `gc` 遵循同等两阶段 Hash 协议。

### 5. 应用内安全自更新（GitHub Releases）
- 桌面端内置基于原生 WinHTTP（零新增第三方网络依赖）的 GitHub Releases 更新检查器，支持 2 小时静默冷却、ETag 缓存、版本跳过与预发布通道切换。
- **端到端完整性保护**：仅允许官方 GitHub 域名白名单 HTTPS 下载与逐跳重定向校验；强制比对 Release 官方 `.zip.sha256` / `SHA256SUMS.txt` 并于安装前复验；通过独立脱离辅助进程原地替换程序文件与规则库，**严格保留 `<install_dir>\data\` 用户数据库与配置**，失败自动回滚。

---

## 权限分离与安全模型

```mermaid
flowchart LR
    User["用户 / 外部 AI Agent"] --> UI["diskpulse.exe\n普通权限 asInvoker\nTauri v2 + React/TS"]
    User --> CLI["diskpulse-cli.exe\n普通权限 asInvoker\nSchema v2 观测 + 两阶段 plan/apply"]
    UI <-->|"Named Pipe 四层双向鉴权"| Helper["diskpulse-helper.exe\n按需 UAC 提权助手 · 空闲自动退出"]
    UI <-->|"Named Pipe 受保护 DACL"| Svc["DiskPulseSvc.exe (可选)\nUSN 实时只读哨兵 · <30MB"]
    CLI -.->|"服务端硬锁定只读子集"| Svc
    UI <--> DB[("data/diskpulse.db\n快照 / 台账 / 审计 / 剧本")]
    CLI <--> DB
```

- **硬编码不可绕过黑名单**：`C:\Windows`（除窄白名单 `children_only`）、`C:\Windows.old`、`C:\Windows\Installer`、`WindowsApps`、`AppData\Local\Packages`、`System Volume Information`、`$Recycle.Bin`、OneDrive / Google DriveFS / Dropbox / iCloudDrive 双向云同步根、WSL 与反作弊目录均在引擎层硬编码拦截误删与 Junction。
- **禁止高权限 WebView2**：`diskpulse.exe` 与 `diskpulse-cli.exe` 始终嵌入 `level="asInvoker" uiAccess="false"` PE Manifest，避免管理员提权导致 `%USERPROFILE%`/`HKCU` 错位。

---

## 快速开始

### 方式一：下载绿色便携版（推荐）

前往 [GitHub Releases](https://github.com/weiweimhy/diskpulse/releases) 下载最新绿色便携包 `DiskPulse-v2.0.0-win64-portable.zip`，解压至任意可写目录（如 `D:\Tools\DiskPulse\`）：

1. **启动桌面端**：双击 `diskpulse.exe`（便携数据保存在同级 `.\data\`，零注册表残留；后续可直接在底部状态栏或「设置 → 外观与常规」中一键检查并原地更新）。
2. **命令行与 AI Agent 快速体验**：

```powershell
# 查看卷总账与一步穿透热点目录（已启用哨兵时免 UAC，否则可附加 --from-snapshot / --fallback）
.\diskpulse-cli.exe summary C: --json --compact-json
.\diskpulse-cli.exe hotspots C: --limit 20 --json --compact-json

# 导出可分享的自动脱敏「C 盘体检摘要卡」（支持 markdown / json / sarif）
.\diskpulse-cli.exe report C: --output .\diskpulse-health-card.md
.\diskpulse-cli.exe report C: --format sarif --output .\diskpulse-audit.sarif

# 批量取证指定目录（含进程/服务/环境变量活跃锚点与 15 天年龄分布）
.\diskpulse-cli.exe inspect --path "$env:LOCALAPPDATA\uv\cache" --older-than 15d --include activity,age_buckets --json

# 两阶段受控可逆隔离（先生成 plan_hash，人工确认后再 --execute）
.\diskpulse-cli.exe plan --action quarantine --volume C: --target "$env:LOCALAPPDATA\npm-cache" --output .\plan.json --json
.\diskpulse-cli.exe apply --plan-file .\plan.json --confirm-plan-hash "<plan_hash>" --dry-run --json
```

外部 AI Agent 可直接加载便携包内的 `skills\diskpulse-cli\SKILL.md`（源码路径：[docs/skills/diskpulse-cli/SKILL.md](./docs/skills/diskpulse-cli/SKILL.md)）。

### 方式二：从源码编译与打包

#### 环境要求
- Windows 10 / 11 (x64)
- Rust `>= 1.88`（含 `rustfmt` / `clippy`）
- Node.js `>= 20` 与 `pnpm >= 9`
- PowerShell 7+（`pwsh`）
- Microsoft Edge WebView2 Runtime（Windows 11 默认内置）

#### 全仓校验与本地便携构建

```powershell
# 1. Rust 格式、Clippy 零告警、Rustdoc 零告警与全仓回归测试
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
$env:RUSTDOCFLAGS = "-D warnings"; cargo doc --workspace --no-deps
cargo test --workspace

# 2. 前端依赖安装、类型检查、单元测试与生产构建
pnpm --dir apps/desktop install --frozen-lockfile
pnpm --dir apps/desktop typecheck
pnpm --dir apps/desktop test:run
pnpm --dir apps/desktop build

# 3. 开源卫生门禁 & 绿色便携包构建与安全审计
pwsh -File scripts/check-oss-hygiene.ps1
pwsh -File scripts/package-portable.ps1
```

#### 版本管理与自动化发版

仓库提供统一版本同步脚本 [scripts/bump-version.ps1](./scripts/bump-version.ps1) 与 GitHub Actions 自动打包发布流水线 [.github/workflows/release.yml](./.github/workflows/release.yml)：

```powershell
# 一键同步 4 处版本号与 README 下载文件名，并跑通卫生门禁
pwsh -File scripts/bump-version.ps1 -Version 2.0.1

# 提交并推送 v* 标签，自动触发 GitHub Actions 全量门禁、构建便携包与发布 Release
git tag -a v2.0.1 -m "Release DiskPulse v2.0.1"
git push origin main --follow-tags
```

---

## 二进制完整性与 SmartScreen 自查

开源免费便携版未购买商业 EV 代码签名证书，且 `diskpulse-helper.exe` 调用标准 Win32 API 读取 `$MFT`，首次运行时 Windows SmartScreen 可能给出未签名提示。下载后请务必核对 SHA-256 哈希：

```powershell
# 校验压缩包哈希（对照 .zip.sha256）
Get-FileHash .\DiskPulse-v2.0.0-win64-portable.zip -Algorithm SHA256

# 解压后校验 4 个核心二进制（对照 SHA256SUMS.txt）
Get-FileHash .\diskpulse.exe, .\diskpulse-helper.exe, .\DiskPulseSvc.exe, .\diskpulse-cli.exe -Algorithm SHA256
```

全仓源码公开、零混淆加壳、零遥测上报；三份非提权二进制均经打包脚本校验内嵌 `asInvoker` Manifest。发现安全问题请勿在公开 Issue 披露，请参阅 [SECURITY.md](./SECURITY.md)。

---

## 文档导航与社区

- **贡献指南**：[CONTRIBUTING.md](./CONTRIBUTING.md) ｜ **规则编写指南**：[docs/rules-guide.md](./docs/rules-guide.md)
- **安全策略**：[SECURITY.md](./SECURITY.md) ｜ **行为准则**：[CODE_OF_CONDUCT.md](./CODE_OF_CONDUCT.md)
- **架构设计**：[docs/architecture.md](./docs/architecture.md) ｜ **视觉规范**：[DESIGN.md](./DESIGN.md)
- **Agent CLI Skill**：[docs/skills/diskpulse-cli/SKILL.md](./docs/skills/diskpulse-cli/SKILL.md)
- **路线图与设计规格**：[docs/Roadmap.md](./docs/Roadmap.md) ｜ `docs/specs/`
- **版本变更记录**：[CHANGELOG.md](./CHANGELOG.md)

## License

本项目采用 [MIT License](./LICENSE) 开源。
