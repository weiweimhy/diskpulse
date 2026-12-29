# Changelog

All notable changes to DiskPulse are documented in this file.

## [Unreleased]

## [2.0.0] - 2026-12-29

面向 GitHub 开源社区的首个正式版本（GA），在完成 **CLI-First 架构演进**、**224 条全域声明式 YAML 规则库**、`diskpulse-cli report` 脱敏体检摘要卡 / **SARIF 2.1.0** 导出与 10 万节点零分配性能回归的基础上，正式落地**应用内 GitHub Releases 安全自更新**、**统一版本管理与自动化打包发版流水线**，并完成开源文档与社区工程体系收口。

### 新增与优化

- **应用内 GitHub Releases 安全自更新（`apps/desktop`）**：
  - 零新增第三方网络依赖：复用工作区原生 `windows` `Win32_Networking_WinHttp` 实现 HTTPS 文本拉取与流式下载，集成 SemVer 2.0 比较、2 小时自动检查冷却、ETag 条件缓存、版本跳过与预发布通道切换；
  - 端到端安全护栏：禁用 WinHTTP 自动重定向并对每一跳转发严格校核官方 GitHub 域名白名单，下载完成后强制核对 Release 官方 `.zip.sha256` / `SHA256SUMS.txt` 并于安装前复验防 TOCTOU，检测到运行中 `DiskPulseSvc.exe` 或活动任务时安全拦截提示；
  - 便携版原地升级器：采用 detached `cmd.exe /d /s /c -> powershell.exe` + UTF-8 JSON 配置传递路径，原地覆盖程序二进制与规则/Skill 资源并**严格排除并保护 `<install_dir>\data\` 用户数据库与配置**，失败自动从 rollback 恢复并重新拉起旧版；
  - 完整 UI 闭环：底部状态栏新增版本/更新进度胶囊，支持更新详情与日志弹窗（`AppUpdateModal`）、设置页「版本与自动更新」管理区（`AppUpdateSettingsSection`）及实时下载进度事件（`diskpulse://update-download-progress`）。
- **统一版本管理与 GitHub Actions 自动发版流水线（`scripts/` + `.github/`）**：
  - 新增 `scripts/bump-version.ps1` 一键同步 4 处强对齐版本号与双语 README 下载名并联动卫生门禁；
  - 升级 `.github/workflows/release.yml`，增加 `v*` Tag 与 `Cargo.toml` 版本严格一致硬门禁、`draft` 模式支持以及 `diskpulse-cli.exe report --help` 冒烟验证；
  - 将 `scripts/check-oss-hygiene.ps1` 个人路径检测重构为通用防泄露正则，并同步精简整理公开文档、重构中英双语 `README` 与新增 [docs/RELEASE_NOTES_v2.0.0.md](./docs/RELEASE_NOTES_v2.0.0.md)。
- **内置声明式 YAML 规则库扩充至 224 条（164 → 224 条，`rules/` + `core-rules` + `apps/desktop`）**：
  - AI 时代补强（+17）：新增 `ai-ollama-logs`、`ai-huggingface-datasets`、`ai-huggingface-xet-cache`、`ai-lmstudio-backends`、`ai-sd-webui-models`、`ai-llamacpp-cache`、`ai-openwebui-data`、`ai-vllm-flashinfer-cache`、`ai-wandb-tensorboard-cache`、`ai-tensorrt-onnx-cache`、`ai-ml-pretrained-weights`、`ai-vscode-insiders-cache`、`ai-vscode-insiders-extensions`、`ai-antigravity-extensions`、`ai-zed-extensions`、`ai-continue-opencode-cache`、`ai-cherry-studio-data`，并在 `ai-ide-workspace-storage` 增补 VS Code Insiders；
  - 开发者与游戏引擎生态补强（+31）：新增 Cargo Git 缓存、Rustup 工具链、Go SDK / golangci-lint、Android 构建缓存、Gradle daemon 日志、JDKs、Scala/sbt/Coursier、Unity Hub / Editor / LocalLow 缓存、Unreal 缓存 / VaultCache、Godot 缓存 / 导出模板、Mamba/Micromamba、Ruff/pre-commit、Corepack/Turborepo/Nx、nvm/fnm/Volta、Selenium、JetBrains Toolbox/JCEF、Docker Desktop 日志缓存、Postman/GitHub Desktop/Insomnia/Apifox、Bazel/Conan、Terraform/Helm/kubectl、Composer/Ruby、.NET HTTP/符号缓存、MSYS2 pacman 与本地数据库（PostgreSQL/MySQL/MongoDB/LocalDB，仅 `native_move`）；
  - 创作/浏览器/办公/系统与高敏资产显式保护（+12）：新增 DaVinci Resolve 日志、Adobe Camera Raw、Figma、Zen Browser、Chrome Canary/Chromium、Edge Beta/Dev、Obsidian、Logseq/Typora、显卡驱动解压残留、资源管理器缩略图缓存，并新增 `.ssh`/GPG/`.aws`（`dev-credentials-ssh-gpg`）、密码管理器（`office-password-managers`）与加密钱包（`win-crypto-wallets`）三条 `forbidden`（`actions: []`）高敏保护规则及全套负向护栏单测。
- **CLI 体检摘要卡与 SARIF 2.1.0 脱敏报告导出（`apps/cli` + `docs/skills/diskpulse-cli/SKILL.md`）**：
  - 新增 `diskpulse-cli report <C:>` 100% 只读子命令（`file_contents_read: false`，默认开启路径脱敏自动隐藏用户名替换为 `%USERPROFILE%`，可显式 `--no-redact` 关闭），支持导出可分享 Markdown 体检摘要卡（默认，含容量进度条/健康评级/风险与 8 域分布/壳层穿透热点/安全缓存/休眠产物/重复元数据候选）、Schema v2 结构化 JSON、标准 **SARIF 2.1.0**（去重 `tool.driver.rules`、正斜杠脱敏 URI 与 `diskpulsePathHash/v1` 指纹）及 Table 格式，支持原子防重解析点 `--output` 落盘。
- **核心扫描/排序/规则匹配零分配优化、基准回归与深层循环防护（`core-protocol` + `core-mft` + `core-rules` + `apps/*`）**：
  - `core-protocol` 新增零分配 `compute_normalized_path_hash`；`core-rules` 落地增量 `norm_buf`、`MatchRank<'a>` 借用、2/4 段字面量前缀分桶通配符索引、零分配 ASCII 通配符匹配与 `fingerprint` 热点名称零分配判定（224 规则 10 万节点 Release 分类达 `24.8ms` / `~404 万节点/秒`）；
  - `core-mft` 消除同体积目录排序 `to_lowercase()` 堆分配、优化 `find_by_path` 非 ASCII 惰性降级、补齐 `from_snapshot_nodes` 多节点父环断环逻辑，并新增 25 层嵌套 + 互环/自环/祖先环/悬空 Junction 真实遍历防放大回归与 10 万节点构建/排序/查找基准；
  - 同步修复 `apps/cli` / `apps/desktop` / `apps/helper` / `apps/service` 在 `debug_assertions` 模式下回溯深度不兼容 Cargo 1.100+ `target/debug/build/<crate>/<hash>/out/` 布局的问题。

### 新增与修复（`v2.0.0-rc.1` 开源发布体检与 2026 规则补强）

- **内置声明式 YAML 规则库扩充至 164 条（`rules/` + `core-rules` + `apps/desktop`）**：
  - 新增 7 条 2026 开发者与 AI/创作高价值规则：`dev-pixi-rattler-cache`（Pixi/Rattler）、`dev-compiler-caches`（sccache/ccache）、`dev-python-poetry-pdm-cache`（精确避开 `pypoetry\Cache\virtualenvs`）、`dev-deno-zig-cache`、`ai-kiro-cache`、`ai-kiro-extensions`（🟠 `migrate`）与 `ent-blender-cache`（严格避开 Roaming 配置与插件）；同步扩展 `dev-bun-cache`（`BUN_INSTALL_CACHE_DIR` 引流）、`ai-windsurf-cache`/`ai-antigravity-cache`（`CachedExtensionVSIXs`）、`ai-ide-workspace-storage`、`ai-lmstudio-cache`、`ai-comfyui-cache` 与 `ai-cuda-nv-cache`（`OptixCache`），并在桌面端 `governance.rs` 补齐零子进程 `PATH` 探测。
- **Agent-Ready CLI Schema v2 边界加固（`apps/cli`）**：
  - `tree`/`hotspots`/`large-files`/`plan` 支持在省略 `--volume` 时自动延迟展开 `%USERPROFILE%` 并推断卷符（`plan` 现对 `--target`/`--target-file` 执行 `%USERPROFILE%` 展开）；
  - 修复 `tree`/`hotspots`/`inspect` 单路径未找到或跨卷报错，以及 `plan` `children_only` 占用探测告警在 `--redact-paths` 下的原始路径/用户名泄漏；
  - 修复 `preflight --from-snapshot --verify-duplicate-hashes` 误将 `hard_link_count` 填为 `1` 而非 `null`；
  - 拒绝 `plan --action dehydrate` 与 `--quarantine-drive`/`--quarantine-policy` 冲突参数组合；`--output` 写入升级为同目录临时文件 + `sync_all` + 原子替换；同步修正 `diff --help` 的 `--include` 说明。
- **CI/Release 工作流、便携打包与开源文档防漂移加固**：
  - 修复 `.github/workflows/release.yml` 多命令 `pwsh` 门禁缺少 `$PSNativeCommandUseErrorActionPreference = $true` 导致的失败吞错风险，并补齐 `cargo doc`（`-D warnings`）与 `verify-review-ledger.ps1 -Mode release-gate` 校验以及无 `v` 前缀标签规范化；
  - 修复 `scripts/package-portable.ps1` `PORTABLE-README.txt` 双引号 Here-String 反引号转义问题并将规则总数改为动态统计；
  - 扩展 `scripts/check-oss-hygiene.ps1` 覆盖 `previewBridge.ts` 版本对齐、`docs/Roadmap.md` / `docs/RELEASE_NOTES_*.md` 及 HTML `<a href>` 相对链接校验；
  - 修复 `docs/rules-guide.md` Schema 示例中 `children_only` 错置于 `match:` 的致命错误与 `.github/ISSUE_TEMPLATE/rule_request.yml` 风险枚举名（`protected` → `forbidden`），同步更新 `DESIGN.md`、`previewBridge.ts`、`README*.md`、`AGENTS.md`、`docs/architecture.md`、`docs/Roadmap.md` 与 `docs/skills/diskpulse-cli/SKILL.md`。

## [2.0.0-rc.1] - 2026-12-25

面向 GitHub 开源社区的首个 **V2.0 CLI-First 预发布候选版（Pre-release）**：完成架构向 **Agent-Ready 无头 CLI + 轻量高专注桌面工作台** 的全面演进，扩充至 **157 条内置 YAML 规则**，升级哨兵服务实时快照并发缓存，并补齐完整的开源工程基础设施（GitHub Actions CI/Release、中英双语文档、安全策略、贡献指南与自动化仓库卫生门禁）。

### ⚠️ 破坏性变更与迁移指引（Breaking Changes）

- **彻底移除桌面端与核心库内置 AI 客户端（CLI-First 架构演进）**：
  - `core-rules`：抽离纯路径脱敏模块 `redact.rs`（`redact_user_path` / `redact_embedded_paths_in_text` / `FORBIDDEN_SHELL_KEYS`），彻底删除 `ai_audit.rs` 与 `ai_recipe.rs`。
  - `apps/desktop/src-tauri`：彻底删除内置 OpenAI/Ollama HTTP 客户端（`ai_client.rs`）、Windows Credential Manager API Key 托管（`ai_credentials.rs`）、本地 AI CLI 子进程通道（`ai_cli.rs`）、SQLite `ai_cache` 封装（`ai_cache.rs`）、目录 AI 鉴定与 Recipe 推荐模块（`ai.rs` / `ai_recipe.rs`），并移除 `Win32_Networking_WinHttp` 与 `Win32_Security_Credentials` 依赖特性；保留对旧版 `config.json` 与历史 SQLite `audit_logs` 的向后兼容读取。
  - `apps/desktop/src`：删除 `AiPayloadPreviewModal`、`categorySuggest.ts`、AI 多选送审逻辑、死 AI CSS 及设置页 AI 分区（设置页收敛为 7 分区）；在右侧处置抽屉 `InspectorDrawer` 新增零依赖「复制脱敏诊断摘要」按钮（含 `%USERPROFILE%` 脱敏结构摘要与 `diskpulse-cli inspect` 命令）。
  - **迁移方式**：桌面端不再保存或管理任何外部 AI API Key；如需 AI 辅助诊断与受控清理，请直接让 Claude Code / Codex / Antigravity / Cursor 等外部 AI Agent 加载 [docs/skills/diskpulse-cli/SKILL.md](./docs/skills/diskpulse-cli/SKILL.md) 并调用 `diskpulse-cli.exe`。

### 新增与改进

- **Agent-Ready 无头 CLI 升级至 Schema v2（`apps/cli` + `docs/skills/diskpulse-cli/SKILL.md`）**：
  - 建立四层语义契约（`facts` / `evidence` / `policy` / `decision`），支持 `--detail compact|standard|full`、`--include` 按需分段展开、`--compact-json`、`--redact-paths` 与稳定分页。
  - 新增并强化全套只读观测命令：`summary`、`hotspots`（一步穿透壳层直达热点）、`tree`（多路径批量下钻、按风险全树穿透、`--older-than` 与 `age_buckets`）、`inspect`（最多 64 路径批量深度取证、进程/服务/环境变量活跃锚点 `activity_probe.rs` 与离线签名探测）、`large-files`、`software`（Win32 + Appx/MSIX + Scoop + 外置数据目录指针与重复合并）、`snapshots` / `snapshots create`（持久化剪枝基线快照）、`diff`、`preflight`（默认 `file_contents_read: false`，按需 `--verify-duplicate-hashes`）与 `quarantine list`。
  - 完善两阶段受控可逆处置：`plan --action quarantine|dehydrate`（支持 `--target-file` 与 `--older-than` 展开、物理实占估算、诚实释放口径与 SHA-256 `plan_hash`，硬拒直删退出码 `3`）、`apply --plan-file <file> --confirm-plan-hash <hash>`（默认 `--dry-run`、显式 `--execute` 加 `autopilot.lock`），以及两阶段 Hash 确认的 `quarantine purge` 与 `quarantine gc`。
- **内置规则库与结构指纹扩展（`core-rules` + `rules/`，145 → 157 条）**：
  - 扩充现代 AI 工具、Scoop 生态与软件更新残留规则至 **157 条**（7 份 YAML / 8 大场景域）；扩展结构指纹覆盖陈旧未完成下载、视频序列帧、Ollama blobs、Scoop 与工作区缓存；为重复文件与预检新增隔离区内部与数据库定长分片过滤以降低误报。
- **后台哨兵服务实时快照并发与缓存优化（`apps/service`）**：
  - 实现 `GetLiveTreeSnapshot` 单飞合并（Singleflight）、短 TTL 内存缓存与非监控卷冷基线复用，降低多客户端并发勘察时的重复扫盘与内存抖动。
- **桌面工作台精简与隔离区普通权限回退（`core-actions` + `apps/desktop`）**：
  - 精简工作台交互动线、视觉层级与直清确认体验；新增普通权限同盘隔离区用户目录回退并同步接入桌面端；优化前端 Vite `manualChunks` 拆包（零 chunk 超体积告警）并移除遗留死组件 `RulesAndIgnoreModal.tsx` 与 600+ 行死 AI 样式。
- **GitHub 开源工程化与质量防线**：
  - 统一全仓 `cargo fmt` 格式与 `.editorconfig` / `.gitattributes` / `rustfmt.toml` 跨平台规范；声明准确 MSRV（`rust-version = "1.88"`）与完整 Cargo 元数据；清零全部 `cargo doc` 告警（`RUSTDOCFLAGS="-D warnings"` 零告警通过）。
  - 新增 `.github/workflows/ci.yml`（Rust fmt/clippy/doc/test + 前端 typecheck/test/build + 仓库卫生门禁）、`.github/workflows/release.yml`（Tag 触发便携包构建/审计与自动预发布 Release）、Issue/PR/Dependabot 模板、`CONTRIBUTING.md`、`SECURITY.md`、`CODE_OF_CONDUCT.md`、`README.en.md`、`docs/rules-guide.md` 与 `scripts/check-oss-hygiene.ps1`。
  - 清理仓库与测试中的开发者本机路径残留，并将内部自动化配置 `.roadmap-runner.json` 移出版本跟踪。

## [1.8.0] - 2026-12-19

绿色便携版 `v1.8.0`（Space Autopilot 自治守护与卸载残留版本），让系统盘从「人工想起时手动清理」进化为「卸载无残留、重复有交代、暴涨即献策、低危可定时、剧本可复用」的受控自治守护闭环，落地 V1.8 SQLite 4 表台账与并发文件锁、官方卸载追踪与共享厂商保护残留审查、三阶段重复文件发现与主本不灭铁律、USN 暴涨联动治理建议与冷却静音、独立普通权限无头 CLI（`diskpulse-cli.exe`）与受控定时治理/可选用户级计划任务、AI 受控 Recipe 推荐与 `<data_dir>/playbooks/*.yaml` 自定义剧本，以及全套桌面工作台与含 `diskpulse-cli.exe` 的绿色便携包审计闭环（`E6.0–E6.8`，零新增第三方依赖）。

### 新增与改进（V1.8 自治守护与卸载残留 `E6.1a–E6.8`）

- **V1.8 SQLite 4 表增量台账、并发锁与公共枚举基座（`E6.1a`：`core-protocol` + `core-actions` + `apps/desktop`）**
  - 在 `<data_dir>/diskpulse.db` 以 `CREATE TABLE IF NOT EXISTS` 新增 `uninstall_sessions`、`usn_advisory_cooldowns`、`autopilot_schedules` 与 `autopilot_runs` 四张台账表（启动自动将无活跃锁持有的残留 `running` 标记为 `interrupted`，复用 `append_audit_log_on_conn` 同事务写审计日志）。
  - 在 `DataDirResolution` 新增 `playbooks_dir()`（`<data_dir>/playbooks/`）与 `autopilot_lock_path()`（`<data_dir>/autopilot.lock`），落地 Win32 `LockFileEx` 跨进程独占文件锁；增量扩展 `RecipeKind`（+4）、`PlanStepKind`（+2）、`AuditActionType`（+6）与 `SoftwarePlanHintKind`（+1）并同步前后端 DTO。
- **官方卸载追踪与残留审查可逆回收（`E6.2a–E6.2b`：`core-rules` + `core-actions` + `apps/desktop`）**
  - 新增 `uninstall.rs` 与 `uninstall_residue.rs`：默认推荐打开 `ms-settings:appsfeatures`，仅对严格通过白名单校验的本地交互式 Win32 卸载器（`msiexec /X{GUID}` 或安装目录内本地 `.exe`）开放次选启动，硬拒绝 `cmd`/`powershell`/`pwsh`/`rundll32`/`mshta`/`/qn`/UNC/重解析点与元字符拼接。
  - 实现重采 `InstalledSoftwareInventory` 卸载确认硬门禁（未真正卸载标 `still_installed` 阻断清理）、剩余在装软件反向交叉保护同厂商共享目录、个人文档默认不勾与 `PathGuard` 拦截；落地 `begin_uninstall_watch` / `scan_uninstall_residue` / `list_uninstall_sessions` / `dismiss_uninstall_session` 及 `RecipeKind::UninstallResidueReclaim`（100% 强制走双模式诚实隔离区，绝不暴露直删绕过）。
- **三阶段重复文件发现与主本不灭铁律（`E6.3a–E6.3b`：`core-rules` + `apps/desktop`）**
  - 新增 `duplicates.rs`：Stage 1 零二次遍历内存体积分桶，按 `(volume_serial, frn)` 折叠并跳过同 FRN 硬链接副本（诚实统计 `already_hardlinked_skipped`），硬排除云占位符、重解析点与系统/开发目录 → Stage 2 `xxh3_64` 头中尾 64 KiB 局部哈希 → Stage 3 `SHA-256` 全量精确校验与变更跳过。
  - 实现 5 类 `DuplicateRetentionPolicy`（默认 `KeepOldest`），落地 `discover_duplicate_files`（支持流式进度与取消）及 `RecipeKind::DuplicateQuarantine`：后端硬校验每组留存 `>= 1` 份存活主本（`duplicate_group_no_primary_retained`），隔离前逐组复验主本存活与 `SHA-256` 一致，仅走双模式诚实隔离区且默认绝不自动硬链接合并。
- **USN 增长事件联动治理顾问与冷却期（`E6.4a–E6.4b`：`apps/desktop`）**
  - 保持 `DiskPulseSvc.exe` 极简只读追踪，在普通权限 UI 侧新增 `usn_advisor.rs` 将 `UsnSurgeAlert.top_contributors` 确定性映射至既有安全 `RecipeKind` 建议；持久化 `usn_advisory_cooldowns` 支持 `6h / 24h / 7d` 冷却与路径永久静音、`+5 GiB` / `< 5 GiB` 低余量升级突破，以及 DiskPulse 自身活动变更期 + `60s` 自抑制防反馈环。
  - 新增 `list_usn_governance_advisories` / `snooze_usn_advisory` / `mute_usn_advisory_path` / `unmute_usn_advisory_path` 并升级暴涨 Toast 摘要，严守暴涨仅建议绝不自动删文件底线。
- **独立普通权限无头 CLI 与受控定时治理（`E6.5a–E6.5b`：`core-actions` + `apps/service` + `apps/cli` + `apps/desktop`）**
  - 新增 `core-actions/src/autopilot.rs` 单一策略与熔断引擎：默认 `preflight_only`，`auto_execute` 仅放行 3 类低风险可逆动作（跨盘隔离安全缓存 / 高置信 `>= 60d` 休眠产物跨盘隔离 / `>= 30d` 非固定 OneDrive 脱水），强制 `policy_fingerprint` 防篡改校验、单次规模/目标盘余量熔断与 RM 截断保守跳过。
  - 扩展 `apps/service` `ClientImagePolicy` 仅允许同级 `diskpulse-cli.exe` 连接并硬锁定只读命令子集（`Ping`/`GetUsnTelemetry`/`GetLiveTreeSnapshot`/`ScanVolume`/`CollectSoftwareInventory`），服务端硬拒绝 CLI 发起的一切变更或特权 RPC。
  - 新增工作区二进制 `apps/cli`（`diskpulse-cli.exe`，零新增依赖、显式嵌入 `asInvoker` Manifest 与版本戳），支持 `preflight` / `schedule list|show|validate|run`（默认 `--dry-run`，`--apply` 必带 `--confirm-policy-hash`）与 `playbook list|validate|preview` 及确定性退出码 `0..5`；桌面端打通定时策略 CRUD、运行历史、应用/托盘周期调度及可选普通权限用户级 Windows Task Scheduler（`\DiskPulse\Schedule-<id>`，`TASK_RUNLEVEL_LUA`）Opt-in 注册/注销。
- **AI 受控 Recipe 推荐与用户自定义 YAML 剧本（`E6.6a–E6.6b`：`core-rules` + `apps/desktop`）**
  - 新增 `ai_recipe.rs` 与 `preview_ai_recipe_payload` / `run_ai_recipe_recommend` / `validate_ai_recipe_response`（复用 4 种 AI 通道与隐私预览），强制 `verify_payload_privacy` 校验、拒绝 `FORBIDDEN_SHELL_KEYS` 并仅允许返回本地预审候选与预批 `allowed_recipes` 交集。
  - 新增 `playbook.rs` 与 `list/save/delete/preview_user_playbook` 托管 `<data_dir>/playbooks/*.yaml`（8 类封闭 `RecipeKind`、`deny_unknown_fields`、`<= 256 KiB`、`<= 16` 步、零 Shell），统一编译为带 TTL/指纹/确认/强归因回执的标准 `ActionPlan`。
- **自治守护桌面工作台与 `diskpulse-cli.exe` 便携包审计闭环（`E6.7a–E6.8`：`apps/desktop` + `scripts/package-portable.ps1`）**
  - 升级 `SoftwareUsageView` 官方卸载追踪弹窗（`UninstallWatchModal`）与残留横幅、`ExplorerPage` 6 态（增 `DuplicatesView`）、`InspectorDrawer`（含 `V18PlanContextCards`）15 类统一计划渲染、`HomePage` USN 联动建议卡与轻量快捷入口、`AiPayloadPreviewModal` 双模式 Recipe 推荐页签、`SettingsPage` 8 分区（增 `AutopilotSettingsSection` 与 `PlaybooksSettingsSection`），以及 `GovernancePage`（严守 5 Tab / 5 KPI，`audit` Tab 内增 `AutopilotRunsSubView` 自治执行记录子视图与 6 类 V1.8 审计标签）。
  - 更新 `scripts/package-portable.ps1` 纳入 `diskpulse-cli.exe` 构建与四项安全门禁（PE x64、内嵌 `DISKPULSE_BUILD_VERSION`、双编码本机路径卫生、双 `asInvoker` Manifest 强制审计），同步升级三端版本号至 `v1.8.0` 并重打绿色便携包；真浏览器暗/亮双主题 `1280×720` 与 `1024×700` 视口实测修复设置页 8 分区锚点平滑滚动回跳（将 `ignoreScrollSpyUntilRef` 窗口从 `350ms` 放宽至 `800ms`），确认零整页横向溢出、零重叠、零 Console/Page 异常。

## [1.7.0] - 2026-12-19

绿色便携版 `v1.7.0`（Native Relocation 原生迁移与源头改道版本），聚焦「保留软件与数据完整性、释放系统盘空间，并从源头改写未来写入路径」，落地 V1.7 统一迁移与归档 SQLite 台账、白名单提权 Junction RPC、OneDrive 官方脱水、已知文件夹原生重定向、AI 模型/工具链/包管理器配置感知迁移、微信/QQ 冷媒体跨盘归档与精确原位恢复、`VersionFamilyAdapter` 旧版本治理与 `AttributedData` 下钻、MSIX 便携形态可行性验证双门禁试点，以及原生迁移桌面工作台与治理台账闭环（`E5.0–E5.7`，零新增第三方依赖）。

### 新增与改进（V1.7 原生迁移与源头改道 `E5.1a–E5.7`）

- **统一迁移/归档 SQLite 台账与公共枚举基座（`E5.1a`：`core-actions` + `apps/desktop`）**
  - 在 `diskpulse.db` 以 `CREATE TABLE IF NOT EXISTS` 新增 `relocation_records`、`im_archive_batches` 与 `im_archive_entries` 三张台账表（启动自动将残留 `running` 标记为 `interrupted`，复用 `append_audit_log_on_conn` 同事务落盘审计日志）；扩展 `RecipeKind`（+6）、`PlanStepKind`（+7）、`AuditActionType`（+8）与 `SoftwarePlanHintKind`（+4）并同步前后端 DTO。
- **白名单提权 Junction RPC（`E5.1b`：`core-protocol` + `core-actions` + `apps/helper` + `apps/service` + `apps/desktop`）**
  - 新增 `CAP_JUNCTION_PRIVILEGED_V1` 能力令牌、`IpcCommand::ExecuteJunctionAction`、`IpcResponse::JunctionActionJson` 与无状态阶段原语 `PrivilegedJunctionOp`（`PlanMigrate` / `CopyAndVerifyStaging` / `SwapAndActivate` / `RecoverInterrupted` / `RestoreActive`），全链路支持 `0x04` 进度帧与取消。
  - 服务端强制经 `PathGuard::from_privileged_ipc_context` 独立构造 OS-SID 白名单根（仅放行受控 `Program Files` / `Program Files (x86)` / `ProgramData` / `Local\Programs` 非系统应用目录），校验 `dry_run == !op.is_mutating()`，拒绝 OS 子目录、反作弊目录与跨用户路径，并打通桌面端受保护目录搬家、中断恢复与一键迁回。
- **OneDrive 官方脱水与已知文件夹原生重定向（`E5.2a–E5.2b`：`core-actions` + `apps/desktop`）**
  - 启用 `windows` `Win32_Storage_CloudFilters` 与 `Win32_System_Com`，保持普通权限进程独占执行（严禁跨账号或 `LocalSystem` 路由）。
  - 新增 `ActionKind::Dehydrate`（不放松 Delete/Junction/Compress 对 `OneDriveRoot` 的硬黑名单，反向校验活跃 `CfGetSyncRootInfoByPath`）、零二次扫盘水合候选发现、逐文件 `CF_PLACEHOLDER_STATE_IN_SYNC` 硬门禁、固定文件默认保护与 `confirm_unpin_onedrive_files`、`CfOpenFileWithOplock` + `CfDehydratePlaceholder` 执行器与 `pending_async_bytes` 诚实归因。
  - 实现 6 个标准已知文件夹（`Downloads` / `Documents` / `Desktop` / `Pictures` / `Videos` / `Music`）COM STA `IKnownFolderManager::Redirect` 重定向：内置 OneDrive KFM 托管硬互斥阻断、`GetRedirectionCapabilities` 策略检查、`KF_REDIRECT_CHECK_ONLY` 预检、先流式复制校验 SHA-256 再原子 `Redirect` + `SHChangeNotify`，落盘 `relocation_records` 支持一键回滚。
- **AI 模型 / 工具链 / 包管理器配置感知迁移（`E5.3a–E5.3b`：`core-actions` + `apps/desktop`）**
  - 新增 `config_relocate.rs` 覆盖 Ollama、HuggingFace、ModelScope、Torch、Triton、uv/uv Python、pnpm、npm、pip、Conda、Maven、Go、Gradle、Cargo、LM Studio 与 Jan 适配器；检测配置文件覆盖环境变量的优先级冲突，严守 `≤ 1 MiB` 读入上限、`<data_dir>/config_backups/` SHA-256 备份与原子替换，复杂/损坏 Schema 自动降级只读指引，支持 `RedirectOnly` / `CopyAndKeepSource` / `MoveToTarget` 与一键回滚；新增 `probe_config_relocations`、`list_relocation_records` 与 `rollback_relocation`。
- **微信 / QQ 冷媒体跨盘归档与精确原位恢复（`E5.4a–E5.4b`：`core-actions` + `apps/desktop`）**
  - 复用 `core-rules/src/path_probes.rs` 实现微信 3.x / 微信 4.0 / NTQQ / 旧版 QQ 路径发现与 `discover_im_cold_media`，引擎层严格限定媒体白名单子树并硬禁止任何聊天数据库（`Msg*.db` / `db_storage` / `nt_db`）与配置目录；强制客户端关闭锁检，逐文件 SHA-256 复制校验后删源，每 `≤ 128` 文件提交 SQLite 并写入独立可读 `manifest.json`，严守 `cross_volume_moved_bytes` 诚实归因；新增 `list_im_archive_batches` 与防冲突跳过的 `restore_im_archive_batch` 精确原位恢复。
- **`VersionFamilyAdapter` 旧版本治理、`AttributedData` 下钻与 MSIX 双门禁试点（`E5.5a–E5.5b`：`core-rules` + `core-actions` + `apps/helper` + `apps/desktop`）**
  - 新增多版本家族识别器（JetBrains / Electron-Squirrel / IM·浏览器 / 开发 SDK 运行时），多信号并集硬保护活跃与最高语义版本、版本数 `< 2` 拒绝生成候选，旧版本仅走双模式诚实隔离区；新增 `discover_version_families` 与 `inspect_software_attributed_data`（Top 20 未知子目录画像 + V1.7 适配器下钻与能力元数据卡）。
  - 启用 `windows` `Management_Deployment` / `ApplicationModel` / `Foundation_Collections` 实现 `probe_msix_relocation`（包卷枚举、系统/框架包过滤与便携无包身份运行时可行性判定）；满足同账号提权门禁时支持 `RecipeKind::MsixNativeMove` 与 `relocation_records` 迁回，遇 OS 身份限制自动诚实降级并引导 `ms-settings:appsfeatures`（永不削弱 `WindowsApps` 硬黑名单）。
- **原生迁移工作台、治理中心 3 子视图与真实视口打磨（`E5.6a–E5.7`：`apps/desktop`）**
  - 升级 `SoftwareUsageView` 主行 V1.7 推荐结论与 `AttributedData` 下钻面板；升级 `InspectorDrawer` + `V17PlanContextCards` 统一渲染 11 类 `ActionPlan`、白名单提权 Junction 标记、KFM/固定文件/配置冲突提示与强归因回执；升级 `HomePage` 紧凑「原生迁移与改道」快捷入口条；`GovernancePage` 保持 5 Tab 结构将 `env` Tab 演进为「原生迁移与改道」3 子视图（`配置与源头改道` / `已知文件夹与迁移台账` / `微信 QQ 冷归档索引`），搬家 Tab 补齐提权恢复/迁回标识，审计日志补齐 8 类 V1.7 中文标签，同步 `previewBridge.ts` 完整夹具。
  - 真浏览器暗/亮双主题 `1280×720` 与 `1024×700` 视口实测修复两处布局瑕疵：收紧 `.gov-status-stack` 文本截断防止已知文件夹 KFM 阻断说明溢出遮挡右侧按钮，并将治理页 5 KPI 在 `1024×700` 窄屏下收敛为单行紧凑布局兼容器级滚动保护。

## [1.6.0] - 2026-12-19

绿色便携版 `v1.6.0`（Space Reclaimer 空间回收与软件治理版本），在不卸载、不强迫搬家前提下落地四口径分离与最小 `ActionPlan`/强归因回执框架、已扫描卷休眠项目构建产物猎杀、Docker/WSL 深度瘦身与双路径停机硬门禁、WOF 应用原地透明压缩与身份校验一键撤销，以及软件处置工作台与治理 5 Tab 闭环（`E4.0–E4.6`，零新增第三方依赖），并整合 `v1.5.0` 后的产品图标、抽屉聚焦重构、哨兵/核心稳定性加固与 Antigravity CLI (`agy`) 探测增强。

### 新增与改进（V1.6 空间回收与软件治理 `E4.1a–E4.6`）

- **四口径分离、软件聚合纠偏与最小 `ActionPlan` 引擎（`E4.1a–E4.1b`：`apps/desktop`）**
  - 修复 `software.rs` 软件聚合忽略扣除：跳过 `is_ignored` 条目并扣除已归属祖先内未独立归属的被忽略子树（最长前缀去重防双扣），新增 `ignored_bytes` 保持 `total_bytes + ignored_bytes` 守恒；新增 `SafeCacheDesc`、`EstimatedReclaimDesc`（`None` 恒排在后，绝不兜底混入 `safe_bytes`）与确定性 `recommended_plan_hint`。
  - 新增后端内存 `ActionPlan` 状态机（`preview_software_plan` / `execute_software_plan`，复用 `cancel_operation`）：锁内原子切换 `Previewed → Executing → Terminal` 防重放，强制校验 15 分钟 TTL、SHA-256 指纹、`scan_generation` 与后端反向补齐的 `required`/`depends_on`/`confirmation` 执行闭包，任意 `critical` 步骤失败或取消即停但必跑结算与审计。
  - 新增可空强归因回执 `PlanReceipt` / `AttributedSpaceDelta`，收紧旧命令卷余量兜底（不可测时诚实返回 `None` 而非冒充实释）；落地单软件 `SoftwareSafeCache` 独立预检（严禁夹带全局批选或忽略子树）并修正通用 Junction `requires_elevation` 诚实标注。
- **已扫描卷休眠项目构建产物猎杀（`E4.2a–E4.2b`：`core-rules` + `apps/desktop`）**
  - 新增零二次扫盘的 5 生态 `ArtifactRoot` 识别器（`cargo` `target`、`node` `node_modules` 区分有无锁文件、`dotnet` `bin`/`obj` 严排除仅 `.sln`、`gradle` `build` 校验标准输出、`python` `.venv`/`venv` 默认不勾），严格区分常规文件与目录修改时间、处理 `walker.rs` 时间/身份缺失降级为 `low` 置信度、跨生态嵌套统一去重并标注硬链接共享文件。
  - 新增 `discover_dormant_projects` 与 `DormantProjectArtifacts` 计划：叠加路径忽略、USN 近期写入与 Restart Manager 占用检查（显式标记 `4096` 文件 / 深度 `16` `truncated` 状态），严格限定仅走双模式诚实隔离区（严禁自动标绿或绕过 `RiskLevel::Safe` 直清门禁）。
- **Docker / WSL 深度瘦身剧本与双路径停机硬门禁（`E4.3a–E4.3b`：`core-actions` + `apps/helper` + `apps/service` + `apps/desktop`）**
  - 新增普通权限 `probe_docker_wsl`：检查 `DOCKER_HOST`/`DOCKER_CONTEXT` 仅放行本地白名单命名管道并冻结 `daemon_id`（执行前复验），解析 `docker system df`/`docker ps`（Local Volumes 仅只读展示绝不自动清理），UTF-16LE 解码 `wsl --list --verbose` 并查询当前用户 `HKCU\...\Lxss` `.vhdx` 物理/逻辑大小。
  - 扩展 `CommandTemplate` 白名单至 23 项：`DockerBuilderPrune` 升级为全默认字段 struct variant（兼容旧无参 JSON，支持 `until_hours`/`keep_storage_mb`/`all`）并新增 `DockerImagePruneDangling`（均保持 `requires_elevation() == false`）；同步修复桌面主路径与引擎兜底路径的 WSL 停机硬门禁（失败/超时/取消立即阻断，绝不带 `shutdown_wsl_first: false` 提交后端），支持单发行版 `wsl --terminate` 与全 `.vhdx` 入口 `10s` 轮询占用复验。
- **WOF 应用原地透明压缩、受控双模板与幂等撤销台账（`E4.4a–E4.4d`：`core-protocol` + `core-actions` + `apps/helper` + `apps/service` + `apps/desktop`）**
  - 保留 `is_metadata_reparse_point` 原始语义并新增 `ReparsePointKind` 操作级允许矩阵（仅普通叶文件 `WOF_PROVIDER_FILE` 放行，WIM/目录/未知/查询失败一律 fail-closed；跨盘复制按逻辑大小预检剩余空间）及独立 `ActionKind::Compress`。
  - 新增 `estimate_wof_compression`（NTFS/WOF 卷能力检测、硬排除系统/反作弊/小文件 `< 4096B`/已压缩/稀疏/硬链接/数据库/媒体/模型权重，同卷 ACL 临时目录 RAII 分层抽样并按物理字节加权计算区间，不可抽样返回 `None`）。
  - 新增 `WofCompactUser`（`false`）与 `WofCompactPrivileged`（`true`）双模板与后端能力声明协商，采用结构化相对路径分批（严禁 `file_list_path`、拒通配符/设备路径/ADS/`..`/跨卷，每批 `≤ 256` 文件且 `< 32,000` UTF-16 字符），特权端独立校验应用根白名单与句柄级 `GetFileInformationByHandle` 身份，优先原生 WOF IOCTL / `wofutil.dll`（兜底绝对路径 `compact.exe` 逐文件复验）。
  - 在 `diskpulse.db` 新增 `wof_compression_batches` 与 `wof_compression_entries` 台账表（`running` 意图持久化 + 逐小批与 `audit_logs` 同事务提交 + 启动残留自动标 `interrupted`），落地 `list_wof_batches` 与幂等 `undo_wof_batch`（剩余空间预检 + 逐文件核验 `volume_serial`/`file_id`/`before_logical_bytes`/provider/算法，应用升级替换文件安全跳过标 `undo_skipped_changed`）。
- **软件处置工作台、抽屉统一计划与治理页 5 Tab 闭环（`E4.5a–E4.5c`：`apps/desktop`）**
  - `SoftwareUsageView` 升格为软件处置工作台主行（推荐结论 + 主操作、「系统卸载」退次级、四口径列头分离、展开三区分组与独立「仅预检本软件安全缓存」）；`HomePage` 新增已扫描态 4 目标快捷分流；`ExplorerPage` 扩展 5 态视图并新增 `DormantProjectsView`。
  - 新增 `ActionPlanExecutionPanel` 接入 `InspectorDrawer`（必选锁定与 `depends_on` 双向联动、中断实体清单、失败即停提示、动态确认、折叠专家参数区含 Docker/WOF 及单动作 `DISM /ResetBase` 二次确认、可空强归因 `PlanReceipt` 与需提权 Junction 诚实提示）；`GovernancePage` 扩展至 5 独立 Tab 与 5 KPI，新增 `WofLedgerTab` 分页台账、中断恢复提醒与一键幂等撤销弹窗。

### 同步整合的体验与稳定性加固（`v1.5.0..v1.6.0`）

- **品牌视觉、抽屉重构与 AI CLI 通道增强**：接入 DiskPulse 品牌图标与徽标；完成右侧处置抽屉决策聚焦三段式重构与独立结果态；本地 AI CLI 新增 Antigravity CLI（`agy`）自动探测与注册表 `PATH` 兜底。
- **核心引擎、哨兵服务与发布构建加固**：加固 Junction 恢复防丢数据、安全直清部分失败口径与原子快照淘汰；加固 `DiskPulseSvc.exe` USN 锚点重放、代际冷缓存事务、硬上限退避与按卷拆锁；修复桌面扫描提交边界、托盘巡检反馈、Diff 缓存失效与前端遥测竞态；在三份 Release 二进制嵌入 `DISKPULSE_BUILD_VERSION` 标记并在 `scripts/package-portable.ps1` 强制校验版本对齐。

## [1.5.0] - 2026-12-12

绿色便携版 `v1.5.0` 正式收口版本，整合安全缓存直清与内存目录树实时对账、V1.4 交互防呆与深度体验闭环（`E3.0–E3.7`）、V1.5 哨兵守护进化版（`P5.0–P5.3`），以及 R3 扩展版增量代码审查与独立复审闭环（累计 `82` 项 `VERIFIED`，`P0 = 0`、`P1-核心 = 0`）。

### 新增与改进（V1.5 哨兵守护进化版 `P5.0–P5.3`）

- **可选轻量 Windows Service 与无感后端路由（`apps/service` + `apps/desktop`）**
  - 新增 `DiskPulseSvc.exe`（`DiskPulseService`，`LocalSystem` 运行）与 `PrivilegedBackendRouter` 无感切换：服务未安装时保持按需提权 Helper 零后台常驻；单次 UAC 安装启用后自动切换至 Named Pipe 服务通道（受保护 DACL + 显式授权 SID + `PinnedUiExe` 校验 + 严格 `UserContext` 隔离），卸载支持 `--purge-config` 零残留清理，重装与 SID 变更自动重启服务即时生效。
- **NTFS USN Change Journal 实时增量追踪与暴涨预警（`apps/service` + `core-mft`）**
  - 实现 `Capture-Before-Scan` 基线锚定、`FSCTL_READ_USN_JOURNAL` 增量消费、`OpenFileById` 零文件内容测量、冷热分层压缩目录拓扑（`< 30MB` 常驻内存基线）与 10 分钟 / 1 小时滚动时间窗暴涨检测。
- **免 UAC 0 秒秒开、每日静默快照与托盘预警闭环（`apps/desktop` + `scripts/package-portable.ps1`）**
  - 哨兵运行态冷启动自动经 `GetLiveTreeSnapshot` 免 UAC 0 秒同步内存目录树；支持 `SnapshotTrigger::Scheduled` 每日静默快照滚动剪枝、按需 `tray-icon` 系统托盘最小化/唤醒、前后台按 `dedup_key` 协同去重的异常暴涨原生 Toast 预警，以及 `StatusBar`/`HomePage`/`SettingsPage` 全套哨兵控制与 `package-portable.ps1` 同步审计打包 `DiskPulseSvc.exe`。

### 安全加固与问题修复（R3 扩展增量审查与视觉验收闭环）

- **USN 拓扑、硬链接补丁与并发边界加固**：修复 `CompactDirTopology::collect_descendant_indices` 覆写 `memo[target_idx]` 导致子孙目录漏删（`REV-R3-001`）、`DirectoryTree::apply_usn_patch_ops` 硬链接副本覆写/驱逐主 FRN（`REV-R3-002`）、`handle_rename_new` 未登记目标父目录（`REV-R3-006`）、内存树空树/重解析点 `reparse_tag`/中间层目录重排（`REV-R3-007`）、规则 `MatchRank` 非传递比较环（`REV-R3-008`）、`StrictPreflight` 局部删除计数偏差（`REV-R3-010`）、桌面通知 `dedup_key` TOCTOU 竞态（`REV-R3-004`）及 `empty_recycle_bin` 空白盘符参数防护（`REV-R3-005`）。
- **前端挂起态与真实视口打磨**：修复 `AiPayloadPreviewModal` 保存规则后点击「管理个人规则」先清状态的挂起丢失缺陷（`REV-R3-003`）、Helper 状态轮询依赖缺失（`REV-R3-009`），以及真浏览器视口验收发现的设置页分区重复序号、抽屉扩展名百分比重复显示与侧栏盘符状态间距瑕疵。

### 新增与改进（V1.4 交互防呆、视觉瘦身与深度体验闭环 `E3.1–E3.7`）

- **处置抽屉视觉瘦身、防呆梯度对齐与批量温和关进程（`E3.1`：`core-actions` + `apps/desktop`）**
  - 重构 `InspectorDrawer` 为三段固定吸底结构（`.drawer-head` / `.drawer-scroll-body` / `.drawer-sticky-footer`），移除与盘符胶囊重复的目标数据盘下拉框；Step 1 成分画像与 Step 2 透明命令默认收敛为单行摘要可展开（错误、黑名单阻断、占用告警与 `warnings` 永远默认展开不遮蔽）。
  - 消除不可逆清理防呆倒挂：`InspectorDrawer` 与 `BatchCleanModal` 在 `direct_delete` 模式下首击进入高对比红色二次确认区并提供「改用 7 天隔离区」一键退路；剥离局部临时切换与全局默认偏好，仅在用户主动点击「设为全局默认」时写入 `config.json`。
  - 抽屉 `ai_cache` 卡片补齐 8 大场景域自选转存，执行结果卡新增按动作类型直达治理页对应 Tab（`quarantine` / `junction` / `env` / `audit`）的快捷按钮；新增 `graceful_close_locking_processes_batch` 命令（上限 16 个进程，逐项复核 7 条 `ProcessCloseGuard` 红线与启动时间戳防 PID 复用，共享等待后单次 RM 重检并独立记审计日志）。
- **探索页分页纠偏、大文件多维排序与自主多选批量 AI（`E3.2`：`apps/desktop`）**
  - 切换探索视图模式时自动清空隔离搜索词，`stock` 存量模式隐藏 `仅看正增量` 芯片并自动复位；修复任意 `[aria-modal="true"]` 模态框打开时 `Ctrl+F` 穿透聚焦后台搜索框的问题。
  - `search_explorer_nodes` 扩展 `offset` / `has_more` / `capped_at`（有界堆窗口上限 `2,000`），前端破除 `120/200` 静默截断，支持每页 100 项「加载更多」并保留顶部路径面包屑与「返回目录树」按钮；`get_large_files` 新增四维单趟有界堆排序（`size_desc` / `mtime_desc` / `mtime_asc` / `name_asc`）。
  - 目录树与平铺列表支持自主多选目录送审批量 AI（工具栏切换 + 右键加入 + 底部紫色 `AiSelectionBar`，上限 20 个目录，与 🟢 清理勾选严格分离）；修复 `AiPayloadPreviewModal` 离线 `copy_prompt_only` 两步复制/导入按钮、全缓存命中态「直接查看缓存结果（0 次联网）」以及跳设置/进抽屉时挂起保活恢复。
- **治理页 4 Tab 重构、审计分页与批量治理升级（`E3.3`：`core-actions` + `apps/desktop`）**
  - 将「审计日志」拆分为独立 4 Tab 之一（`env` / `junction` / `quarantine` / `audit`），顶部 4 枚 KPI 卡片升级为语义按钮支持直达对应 Tab 且应用记忆上次激活 Tab；`AuditLogStore::count_filtered` 修复筛选计数并支撑独立审计 Tab 分页「加载更多」。
  - 源头引流新增「仅改道 / 迁移旧数据并改道」策略切换（无旧目录平滑退化）、已改道项一步换盘、「仅看本机已安装」筛选及经确认弹窗的「一键批量引流」（`apply_env_redirects_batch`，串行校验 + 单条审计 + 统一广播 1 次 `WM_SETTINGCHANGE`）。
  - 隔离区新增活跃项表格勾选批量恢复（`restore_quarantine_batch`）与强制 `confirmed == true` 门禁的按勾选批量清空（`purge_quarantine_selected`）；隔离区与无损搬家记录长路径补齐行内「打开文件夹 / 复制路径」快捷图标。
- **设置页完整化、内存态连通性测试与全局入口收口（`E3.4`：`apps/desktop`）**
  - `test_ai_connection` 新增 `api_key_override` 支持单次内存态连通性测试（错误响应严格脱敏），前端彻底移除测试前静默写 Windows Credential Manager 的行为；AI 接入方式恢复 3 态完整分段器（`API 接口` / `本地 CLI` / `离线复制 Prompt`）。
  - 新增「桌面通用与快捷键」分区（暗/亮主题双向同步、默认扫描方式、启动自动扫描、窗口几何多屏安全记忆、长任务桌面通知开关与键盘快捷键速查），落地 5 分区锚点滚动联动、独立脏态徽标与「放弃修改」、数值/URL 实时行内校验及切 Tab/切盘前未保存拦截确认弹窗；收敛状态栏存储浮层规则/忽略入口直跳设置页锚点，消除 `RulesAndIgnoreModal` 弹窗套娃。
- **工作台诚实战果正反馈、回收站/旧下载入口与原生系统通知（`E3.5`：`apps/desktop`）**
  - 按卷累计诚实口径「本次会话已真实释放 XX GB」战果条与剩余空间对比微条（严格排除同盘暂存待清空字节）；`1280×720` 等高 DPI 视口下行动清单滚动超 `40px` 自动收起 `LedgerCard` 为紧凑单行态并收敛列表高权重徽章至每行 `≤ 2` 个。
  - 新增免提权 `SHQueryRecycleBinW` 回收站体积识别（坚守 `$Recycle.Bin` 🔴 容器红线，任意本地盘符仅开放受控 `empty_recycle_bin` 且绝不双计）与 `%USERPROFILE%\Downloads` 纯内存陈旧安装包/镜像聚合复核入口；首次未扫描空态补温和 UAC 信任缓冲说明，`SideRail` 盘符卡片新增已扫时间/快照态与待治理估算。
  - 零新增依赖基于 Win32 `Shell_NotifyIconW` 实现 `send_desktop_notification` 原生桌面通知（零注册表残留、RAII 图标句柄释放、60s 自动摘除与退出清理、尊重前台焦点与勿扰模式），覆盖搬家/虚拟盘压缩/批量清理/全盘扫描耗时 `≥ 5s` 场景。
- **软件卸载直达联动、两层视觉图标与多格式诊断报告导出（`E3.6`：`core-rules` + `apps/desktop`）**
  - 新增普通权限 `open_windows_apps_settings` 命令，仅通过常量白名单 `ShellExecuteW("ms-settings:appsfeatures")` 打开 Windows「已安装的应用」（绝不拼接或执行注册表 `UninstallString`），前端自动复制软件名便于搜索卸载。
  - `InstalledSoftwareEntity` 透传 `display_icon_path` / `display_icon_index`，新增 `get_software_icons`（仅按 `software_id` 查索引、拒 UNC、单批上限 40、256 项缓存、RAII GDI 释放与零依赖 PNG Data URL 编码），前端实现 8 场景域语义图标（Layer A）+ 按需本机图标（Layer B）两层渲染。
  - 基于独立 STA 线程 Win32 COM `IFileSaveDialog` 新增 `export_report`（严禁前端传写盘路径、拒 UNC、同目录 `.tmp` + `sync_all` 原子落盘），支持目录树 / 快照 Diff / 大文件 Top N / 按软件聚合 / 审计日志 5 类视图导出 CSV（UTF-8 BOM + RFC 4180 + 防公式注入）、Markdown（GFM 转义）与 JSON（`schema_version: "1.0"`），默认开启 `%USERPROFILE%` 路径脱敏。

### 新增与改进（`v1.3.0` 后增量演进）

- **安全缓存直接彻底清理与内存目录树实时对账同步（`core-actions` + `core-mft` + `apps/desktop`）**
  - 为 🟢 安全缓存落地「直接彻底清理」完整后端与前端交互闭环，仍强制执行硬编码系统黑名单与 Restart Manager 占用预检；`BatchCleanModal` 接入 `QuarantineVolumeSnapshot` 跨盘空间预算预检，支持「7 天隔离 / 直接彻底清理」与隔离策略本地即时重算，减少重复 IPC 往返。
  - 在 `core-mft` 目录树与桌面宿主状态新增原位实时对账同步，清理完成后即时扣减节点与祖先聚合字节并刷新工作台/探索视图总账，避免小幅清理后反复全盘重扫。
- **不可删软件分级迁移建议与 Junction 适配度预检（`apps/desktop`）**
  - `RemediationInspectionDto` 新增 `MigrationAdvisoryDto`（覆盖 7 类迁移场景与 `recommended` / `caution` / `forbidden` 三级软链接适配度），在处置抽屉内分层展示「官方原生迁移设置」与「NTFS Junction 风险预检」。
- **脱敏 AI 迁移建议协议与高频原生迁移规则扩充（`core-rules` + `rules/`）**
  - `ValidatedAiDiagnosisDto` 与 `ai_cache` 扩展只读迁移建议字段（`native_move_hint` / `junction_advice`），命中系统/云盘/Store/WSL 黑名单时引擎层强制覆写为 `avoid`，严禁幻觉诱导建软链接。
  - 增补网易云/QQ 音乐下载目录、Epic Games 默认安装库、阿里云盘与夸克网盘下载目录 4 条高频原生迁移规则，并补全 `WindowsApps` 原生移动指引，内置声明式规则库总量扩充至 **145 条**（7 份 YAML / 8 大场景域）。

## [1.3.0] - 2026-12-11

绿色便携版 `v1.3.0` 正式打包版本，整合 V1.2 全域规则图谱与软件归属聚合（`E1.0–E1.6`）、V1.3 桌面端体验打磨与交互闭环（`E2.0–E2.6`），以及 R2 增量安全竞态修复与本地 AI CLI 通道（零新增商业闭源依赖、零破坏性 SQLite Schema 迁移、旧个人规则平滑兼容）。

### 新增与改进

- **8 大正交场景域与 140 条全域规则库（`core-rules` + `rules/`）**
  - 升级 `RuleCategory` 为 8 大场景域（`ai` / `dev` / `office` / `social` / `entertainment` / `browser` / `system` / `orphan`），在 `Dev`/`Social` 挂接 `serde(alias = "ai_dev" / "im")` 确保旧个人规则零丢失平滑加载。
  - 重构内置规则库为 7 份 YAML 文件（`ai.yaml`、`dev.yaml`、`office.yaml`、`social.yaml`、`entertainment.yaml`、`browsers.yaml`、`windows.yaml`），扩充至 140 条全球 + 国内 GB 级高价值规则（Trae/Windsurf/Cherry Studio/Jan/PyTorch Triton、VS/Conda/uv/Unreal/Unity/Podman/Flutter、Outlook/Thunderbird/Foxmail/主流网盘/云盘、Telegram/Discord/腾讯会议/Zoom/Slack/Teams/飞书、剪映/Adobe/Steam/Epic/战网/WeGame/HoYoPlay/B 站/音乐/模拟器、QQ/360/夸克/搜狗浏览器、`C:\Windows\Installer`、`C:\Windows.old` 等）。
  - 新增 `core-rules/src/path_probes.rs` 只读轻量非默认数据路径探测（Steam `libraryfolders.vdf`、微信 3.x/4.0 与 QQ 自定义目录配置），动态注入编译规则引擎并经受同一套黑名单合规校验。
- **已安装程序正向软件归属引擎与「按软件聚合」无双计视图（`core-rules` + `apps/desktop`）**
  - 复用 `InstalledSoftwareInventory` 实现 `SoftwareAttributionIndex`（6 级严格优先级，绝不改写未识别节点 `risk_state`），为未命中 YAML 规则的目录提供高置信所属应用与发行商上下文，并透出至目录树中性胶囊与处置抽屉 Step 1。
  - 治理页「源头引流」新增 4 级零子进程本机已安装工具探测，已安装工具自动置顶并标注依据。
  - 新增普通权限命令 `get_software_aggregation`，严格执行单节点单归属、组内/跨组最小祖先覆盖去重与 6 桶守恒恒等式；「空间探索」支持「目录树 / 增长对比 / 按软件查看 / 大文件 Top」四态切换。
- **自动基线快照、冷启动预览与默认跨盘可逆清理（`core-snapshot` + `apps/desktop`）**
  - 首次扫卷或距上次自动基线超过可配间隔时自动保存非钉选快照并按上限滚动淘汰；应用冷启动直接加载最近快照只读概览。
  - 多盘机器默认选中跨盘隔离（7 天可恢复并即时实释空间），持久化用户清理与搬家目标盘偏好。
- **原生文件夹选择、长操作流式进度与安全取消回滚（`core-actions` + `apps/helper` + `apps/desktop`）**
  - 接入免新增依赖的 Win32 `IFileOpenDialog` 原生文件夹选择器与处置抽屉「目标盘符余量快捷切换胶囊」，支持复用已有空目录并前置校验迁移占用锁。
  - 为 6 步 Junction 搬家、跨盘隔离、`virtdisk.dll` 虚拟盘压缩与卷扫描补齐 Named Pipe `0x04` 进度帧、`operation-progress` 流式进度及 `CancelToken` 安全取消与自动回滚；新增传递优化缓存清理与驱动包体积统计。
- **全盘大文件 Top N、右键快捷菜单、路径忽略与个人规则管理（`apps/desktop`）**
  - 新增单趟最小堆全盘大文件 Top N 检索（按高频扩展名与体积阈值筛选，直达处置抽屉），为目录树、工作台列表与按软件明细行补齐统一 `ContextActionMenu` 右键菜单与行内悬浮快捷操作（资源管理器打开、复制路径、快速忽略）。
  - 落地路径忽略/白名单持久化并自动从工作台可治理口径扣除；`AiPayloadPreviewModal` 支持 8 大场景域自选转存个人规则，支持个人 YAML 规则列表查看、安全删除热重载与一键打开 `rules/`/`data/` 目录。
- **统一「设置与规则中心」、本地 AI CLI 通道与进程温和关闭（`apps/desktop`）**
  - 侧栏底部新增统一「设置与规则中心」，集中管理 AI 引擎（DeepSeek / 硅基流动 / 阿里百炼 / OpenRouter / Ollama 5 项公开预设、WinHTTP 连通性测试、Ollama 本机模型探测）、清理/搬家/自动快照偏好、忽略白名单与个人规则。
  - 新增本地 AI CLI 免 Key 鉴定通道（`ai_cli.rs`，支持 Claude Code / Codex CLI / Gemini CLI / Ollama CLI 及自定义 `stdin` CLI），全程普通权限于系统临时目录运行，脱敏 Prompt 仅经 `stdin` 传递并强制经过 4 动作白名单与系统黑名单复核。
  - Restart Manager 占用拦截卡片新增受 `ProcessCloseGuard` 7 条安全红线保护的非系统用户态进程 `WM_CLOSE` 温和关闭并重检闭环；同步完成去工程黑话双层文案、1280px/1024px 高 DPI 响应式收敛与治理页跨卷源盘筛选。

### 安全加固与问题修复

- **双端防误杀黑名单与路径规范化加固**：`ProtectedBlacklist` 与 `PathGuard` 双端增补 `C:\Windows.old` 与国际双向云同步盘根（`Google\DriveFS`、`Dropbox`、`iCloudDrive`）删除及 Junction 硬阻断；`orphan.rs` 增补反作弊与云盘防误报保护；收紧 `core-rules` / `core-actions` 路径规范化与规则加载边界校验。
- **R2 增量安全竞态修复**：修复桌面端/Helper Named Pipe 管道通信、隔离区清空、Restart Manager 占用检测、数据目录探针与前端处置抽屉/设置页多处异步竞态与状态边界问题，并补齐专项自动化回归测试。
- **未签名便携版透明度与自查指引**：同步更新 `README.md` 与 `PORTABLE-README.txt` 中的 SmartScreen / 杀毒误报说明及 `SHA256SUMS.txt` 三步自查指引。

## [1.0.0] - 2026-12-09

V1.0 绿色便携版首个正式发布（普通权限 UI + 按需提权 Helper，零后台常驻）。已完成发布前 5 域全仓代码审查与独立复审闭环（`R1.1–R1.8` + `R1.GATE` 签发 `RELEASE_READY`），累计闭环 56 项审查修复（`P0 = 0`、`P1-核心 = 0`、`P1-边缘 = 0`）。

### 核心功能

- **极速 `$MFT` 扫描与幽灵空间防双计对账（`core-mft`）**
  - 原生 NTFS `$MFT` 二进制解析（支持碎片化 `$ATTRIBUTE_LIST (0x20)`、USA Fixup 修复、扩展记录归并、`CompressedSize` 稀疏/压缩口径、硬链接 FRN 去重、重解析点防死循环、OneDrive 云占位物理占用归零）。
  - 非 NTFS 卷或受限权限自动无缝降级为并行遍历（`jwalk` + `GetCompressedFileSizeW`）。
  - 严格总账守恒：`total_used = file_allocated + ghost_bytes`；独立区分不可见幽灵差额（VSS 卷影副本 + 卷保留区）与可见系统大户（`hiberfil.sys`、`pagefile.sys`、`DriverStore`、`Windows.edb`、`.vhdx` 空洞），绝不重复加总。
- **轻量剪枝快照与线性 Diff 引擎（`core-snapshot`）**
  - SQLite 静态内嵌持久化（`snapshots` + `snapshot_nodes`），按全量目录 + 单文件 `≥ 10MB` 剪枝落盘，固定使用 `xxh3_64` 路径哈希并内建防撞告警。
  - 支持任意两份快照或历史快照 vs 当前实时树的线性 Diff，支持标签重命名与钉选保护。
- **三层语义识别漏斗（`core-rules` + 脱敏 AI 客户端）**
  - Layer 1（离线 0ms）：76 条内置声明式 YAML 规则库（AI 工具、开发缓存、Windows 系统大户、国产 IM、主流浏览器）+ 3 类通用结构指纹（Chromium/Electron 缓存、本地 AI 模型权重、日志/崩溃转储）+ 注册表/Appx 已卸载孤儿检测。
  - Layer 2（离线 0ms）：本地纯代码目录画像（Top 3 扩展名占比、文件数、最近修改时间、关联可执行文件 Authenticode 签名）。
  - Layer 3（按需显式触发）：脱敏结构提取器（`%USERPROFILE%` 替换、深度 ≤ 2、零文件内容读取）、发送前载荷透明预览弹窗、单点/批量 AI 客户端（OpenAI 兼容 API / 本地 Ollama / 零 Key 复制 Prompt 粘贴导入）、Windows Credential Manager 本机 DPAPI 安全存 Key、`ai_cache` 缓存与一键转存个人规则热重载。
- **事务性安全处置引擎与安全网（`core-actions`）**
  - 引擎层硬编码系统核心路径黑名单与 Junction 禁止列表、Windows Restart Manager 占用进程预检与不可变 `audit_logs` 审计日志。
  - 双模式诚实隔离区（多盘跨盘立即实释 vs 单盘原子暂存明确标注不虚报）、原位恢复防覆盖、7 天到期仅 UI 提醒永不静默自动删除。
  - 6 步可恢复事务性 Junction 无损搬家状态机（`junction_ledger` + SHA-256 校验树 + 中断自动恢复/回滚 + 一键迁回）。
  - 19 项强类型无 Shell 命令白名单 `CommandTemplate`（原生 `virtdisk.dll` 两阶段 `CompactVirtualDisk` + `diskpart` 兜底、`wsl --manage --move`、`DISM`、`powercfg`、`vssadmin`、`pnputil`、包管理器）与 `HKCU\Environment` 源头引流器。
- **权限分离桌面工作台与绿色便携打包（`apps/desktop` + `apps/helper`）**
  - Tauri v2 + React/TypeScript 普通权限 UI（`asInvoker`）+ 按需 UAC 提权 Helper（随机 Named Pipe、SDDL DACL + Medium MIC、PID/CreationTime/SID 双向校验、5 分钟空闲回收与手动一键释放）。
  - 绿色便携数据目录探测（`<exe_dir>\data` 可写优先，不可写静默回退 `%LOCALAPPDATA%\DiskPulse`），支持暗/亮双主题与全键盘交互。
  - 新增 `scripts/package-portable.ps1` 绿色便携包自动化构建、PE x64 / `asInvoker` Manifest 权限校验、双编码本机路径卫生扫描与 SHA-256 校验和生成脚本。

### 发布前全仓审查与安全加固（R1 闭环）

- **引擎安全边界与系统黑名单加固**：`core-rules` 与 `core-actions` 对 `C:\Windows` 子树统一收紧为默认拒绝 + 7 条窄系统缓存白名单，补齐多账户 `Users\<AnyUser>` 受保护子树拦截；阻止 AI 诊断将非 `safe` 路径转存为 🟢 个人规则并强制系统缓存目录 `children_only: true`；为内置 Windows 系统缓存规则补全 `children_only: true`，移出企业微信账号级附件目录误标 🟢 风险。
- **崩溃一致性、FFI 与并发可靠性**：修复 6 步 Junction 状态机在活链接写入演进后错误回滚、一键迁回中断恢复与根重解析点占用检测；修复隔离区重试清空残留 `*.diskpulse_purging_*` 孤儿目录、`children_only` 批量 Restart Manager 二分提速与 `EnvRedirector` 改名后 TOCTOU 复核；修复 Helper Overlapped I/O RAII 排空、客户端超时/并发释放防重拉、Win32 Job Object 进程树超时强杀、`diskpart` UTF-16 LE BOM 中文路径兼容与 `CompactVhdx` 跨账号 UAC `wsl --shutdown` 边界。
- **扫描、规则分类与脱敏隐私边界**：收紧 `$MFT` USA Fixup 与 Data Run 算术溢出校验、降级遍历重解析点 Fail-Closed、超长路径 UTF-16 无损规范化与 `vssadmin` 8 秒超时；修复日志指纹吞并 YAML/项目目录与孤儿检测敏感数据保护，预编译通配符前缀消除全树分类高分配瓶颈；补齐 AI 脱敏 `depth2_subdirs`/含空格用户名/UNC 边界、WinHTTP 本机回环免代理与总超时零化请求头。
- **桌面工作台、启动容错与打包卫生**：`DesktopState` 启动支持损坏 `config.json` 备份回退与坏用户 YAML 规则降级；全卷检索改有界 Top-K 堆；修复 Release 二进制 `CARGO_MANIFEST_DIR` 本机路径泄露、为 `diskpulse.exe` 显式嵌入 Common Controls v6 + `asInvoker` Win32 Manifest 并在打包脚本新增双编码卫生门禁；前端补齐多动作顺序治理、切卷/分页/AI 弹窗异步竞态防护、破坏性弹窗内联报错、Step 2→3 搬家盘符联动、窄屏树表横向滚动、键盘事件防劫持与 WCAG AA 主题对比度。
- **受控已知限制**：无 `P1-边缘` 受控已知限制；其余 12 项非阻断 `P2` 打磨项记入仓库 `docs/V1.0-发布审查台账.md`，留待 `V1.0.x` 迭代跟踪。
