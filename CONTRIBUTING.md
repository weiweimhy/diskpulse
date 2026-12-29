# 贡献指南（Contributing to DiskPulse）

感谢你关注并愿意参与 **DiskPulse** 开源项目！无论是提交 Bug 报告、新增软件清理/迁移 YAML 规则、改进桌面端交互，还是增强 Rust 底层引擎与 Agent CLI，我们都非常欢迎。

---

## 1. 开发环境要求

- **操作系统**：Windows 10 / 11 (x64)
- **Rust 工具链**：Rust `>= 1.88`（含 `rustfmt`、`clippy`）
- **Node.js & 包管理器**：Node.js `>= 20` 与 `pnpm >= 9`
- **WebView2**：Microsoft Edge WebView2 Runtime（Windows 11 默认内置）
- **PowerShell**：PowerShell 7+（`pwsh`，用于运行打包与仓库卫生校验脚本）

---

## 2. 仓库结构速览

```text
diskpulse/
├── crates/
│   ├── core-protocol/   # 共享 IPC 协议、DTO、路径哈希与便携数据目录探针
│   ├── core-mft/        # NTFS $MFT 二进制解析、Arena 树、降级遍历与幽灵空间对账
│   ├── core-snapshot/   # SQLite 剪枝快照与线性 Diff 引擎
│   ├── core-rules/      # YAML 规则引擎、结构指纹、孤儿/软件归属、重复文件与剧本解析
│   └── core-actions/    # 硬黑名单、Restart Manager、诚实隔离区、Junction/WOF/原生迁移与定时策略
├── apps/
│   ├── desktop/         # 普通权限 Tauri v2 桌面工作台（React + TypeScript）
│   ├── cli/             # 普通权限 Agent-Ready 无头命令行（diskpulse-cli.exe）
│   ├── helper/          # 按需提权助手（diskpulse-helper.exe，Named Pipe 四层鉴权）
│   ├── service/         # 可选常驻轻量哨兵服务（DiskPulseSvc.exe，USN 实时追踪）
│   └── poc-cli/         # P1 扫描/对账/Diff 命令行原型工具
├── rules/               # 内置声明式 YAML 规则库（7 文件 / 8 大场景域）
├── scripts/             # 绿色便携打包审计与仓库卫生校验脚本
└── docs/                # 架构文档、规格契约、规则贡献指引与 CLI Agent Skill
```

---

## 3. 提交前必须通过的本地验证门禁

任何代码或规则改动提交 PR 前，请确保以下命令全部通过：

```powershell
# 1. Rust 格式、静态检查、文档零告警与全仓测试
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
$env:RUSTDOCFLAGS = "-D warnings"; cargo doc --workspace --no-deps
cargo test --workspace

# 2. 前端类型检查、非阻塞单测与生产构建
pnpm --dir apps/desktop typecheck
pnpm --dir apps/desktop test:run
pnpm --dir apps/desktop build

# 3. 开源仓库卫生与链接完整性检查
pwsh -File scripts/check-oss-hygiene.ps1
```

如果改动涉及打包脚本、版本对齐或 Manifest 权限声明，请额外运行：

```powershell
pwsh -File scripts/package-portable.ps1
```

---

## 4. 贡献声明式 YAML 规则（最受欢迎！）

想为常用 AI 工具、开发框架、游戏平台、办公或社交软件补充清理或迁移规则？

1. 请先阅读 [规则编写与合规指南](./docs/rules-guide.md)。
2. 按 8 大正交场景域编辑对应的 `rules/*.yaml`（`ai.yaml`、`dev.yaml`、`office.yaml`、`social.yaml`、`entertainment.yaml`、`browsers.yaml`、`windows.yaml`）。
3. 严禁将系统目录、云同步根（OneDrive / Google Drive / Dropbox / iCloud）、聊天数据库或用户个人文档标为 `safe`；所有目录路径必须使用环境变量占位符（如 `%LOCALAPPDATA%`、`%APPDATA%`、`%USERPROFILE%`），**严禁硬编码个人用户名**。
4. 运行规则合规回归测试验证：
   ```powershell
   cargo test -p core-rules --test builtin_rules_compliance
   ```

---

## 5. 架构与安全红线（不可突破）

提交代码时请严格遵守以下核心不变量：

1. **权限分离**：`diskpulse.exe`、`diskpulse-cli.exe` 与 `DiskPulseSvc.exe` 的 PE Manifest 必须严格为 `level="asInvoker" uiAccess="false"`；绝不以管理员权限运行 WebView2。
2. **零任意 Shell 与硬编码黑名单**：禁止在规则、剧本、CLI 或 `CommandTemplate` 中拼装任意 Shell 命令；系统核心路径、云同步根、WSL 与反作弊黑名单必须在引擎层硬编码拦截。
3. **诚实空间口径**：严格区分「跨盘即时释放」「同盘暂存待清空」「跨盘搬移」与「无法测量（返回 `null`）」，绝不虚报释放体积。
4. **隐私与零内容读取**：只读勘察与诊断导出默认不读取用户文件内容，路径脱敏必须支持 `%USERPROFILE%` 替换；严禁在源码、测试或文档中混入开发者本机绝对路径或任何真实凭据。
5. **不弱化测试断言**：修复缺陷必须补齐可观察行为的回归测试，禁止通过删除或放宽断言换取 CI 通过。

---

## 6. 提交信息与 Pull Request 规范

- 请遵循 [Conventional Commits](https://www.conventionalcommits.org/)：`type(scope): 简洁清晰的摘要`
  - 常用 `type`：`feat`、`fix`、`refactor`、`docs`、`test`、`perf`、`chore`、`ci`、`style`
  - 示例：`feat(rules): 补充 Zed 编辑器缓存清理规则`、`fix(cli): 修复快照模式下空目录分页截断问题`
- 每个 PR 聚焦单一明确主题，按 `.github/PULL_REQUEST_TEMPLATE.md` 如实填写改动说明与已执行的验证命令。
- 参与社区讨论与协作请遵守 [行为准则（Code of Conduct）](./CODE_OF_CONDUCT.md)。
