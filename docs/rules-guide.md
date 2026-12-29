# 声明式 YAML 规则编写与合规指南

DiskPulse 内置 **7 份开源声明式 YAML 规则库**（`rules/*.yaml`），覆盖 **8 大正交场景域** 与 **224 条高价值规则**，在离线 0ms 阶段即可对磁盘目录做出确定性定性与安全处置引导。

---

## 1. 文件与场景域映射

| 规则文件 | `category` 值 | 涵盖范围 |
| :--- | :--- | :--- |
| `rules/ai.yaml` | `ai` | AI 编程工具、本地模型运行时、推理缓存、MCP / Agent 工作区 |
| `rules/dev.yaml` | `dev` | 编译器、包管理器、容器/虚拟化、IDE、构建缓存与 SDK |
| `rules/office.yaml` | `office` | 办公套件、邮件客户端、云盘同步与本地笔记工具 |
| `rules/social.yaml` | `social` | 即时通讯、会议协作软件的缓存与媒体目录 |
| `rules/entertainment.yaml` | `entertainment` | 游戏平台、创作剪辑软件、影音与模拟器 |
| `rules/browsers.yaml` | `browser` | 主流浏览器缓存、Shader 缓存与安装包残留 |
| `rules/windows.yaml` | `system` | Windows 核心系统受保护目录与官方窄白名单缓存 |

> 个人自定义规则可放置于 `<data_dir>/rules/*.yaml`（向后兼容旧版 `ai_dev` → `dev`、`im` → `social` 分类别名）。

---

## 2. 规则 Schema 结构

每份内置文件顶层为 `rules:` 列表，单条规则字段如下：

```yaml
rules:
  - id: ai-example-cache
    name: 示例工具缓存
    category: ai                  # ai | dev | office | social | entertainment | browser | system | orphan
    risk_level: safe              # safe (🟢) | command (🟡) | migrate (🟠) | forbidden (🔴)
    match:
      paths:
        - "%LOCALAPPDATA%\\ExampleTool\\Cache"
      exclude_paths: []           # 可选：需要排除的子路径模板
      min_size_bytes: 0           # 可选：触发该规则的最小物理体积（字节）
    explain:
      summary: "一句话说明该目录是什么、为什么会变大。"
      impact: "一句话说明清理或迁移的实际影响与重建代价。"
    actions:
      - type: quarantine          # quarantine | command | migrate | env_redirect | native_move
        label: "移入隔离区清理"
        children_only: false      # 可选：仅用于 quarantine；为 true 时只清子项、保留目录容器本体
```

### 支持的 5 类安全动作（严禁任意 Shell）

| `type` | 扩展字段 | 语义 |
| :--- | :--- | :--- |
| `quarantine` | `label`（必填），`children_only`（可选，默认 `false`） | 移入双模式诚实隔离区（🟢 缓存可直清或隔离；系统容器须设 `children_only: true`） |
| `command` | `label`、`template_id`（必填），`params`（可选键值映射） | 仅限 Rust `CommandTemplate` 强类型白名单（零任意 Shell） |
| `migrate` | `label`（必填），`default_subdir`（可选） | 6 步可恢复 NTFS Junction 无损搬家 |
| `env_redirect` | `label`、`env_var`、`default_subdir`（均必填） | 通过 `HKCU\Environment` 或配置感知源头引流 |
| `native_move` | `label`（必填），`guide` / `template_id`（均可选） | 软件内置迁移设置或系统应用页面引导 |

---

## 3. 安全红线（CI 强制门禁）

`crates/core-rules/tests/builtin_rules_compliance.rs` 会对所有内置规则执行自动审计，任何违反以下红线的 PR 都会被 CI 拒绝：

1. **禁止硬编码个人路径**：必须使用 `%LOCALAPPDATA%`、`%APPDATA%`、`%USERPROFILE%`、`%PROGRAMDATA%`、`%WINDIR%`、`%SCOOP%` 等标准环境变量占位符。
2. **绝不误标高危目录为 `safe`**：
   - 本地 AI 模型权重（`.gguf` / `.safetensors` 等）、代码工作区、聊天数据库（`Msg*.db` / `db_storage`）、用户设置（`User/settings.json`）及浏览器登录凭据**严禁标为 `safe` 或绑定 `quarantine`**。
   - 系统核心受保护目录（`C:\Windows` 非窄缓存白名单、`WindowsApps`、`AppData\Local\Packages`、`System Volume Information`、`$Recycle.Bin`、`C:\Windows.old`）与双向云同步根（OneDrive / Google DriveFS / Dropbox / iCloudDrive）**严禁绑定 `quarantine` 或 `migrate`**。
3. **系统窄白名单必须在 `quarantine` 动作中声明 `children_only: true`**：如 `Windows\Temp`、`SoftwareDistribution\Download` 等系统缓存目录只允许清空内部子项，绝不删除目录容器本身。
4. **规则 ID 全局唯一**：建议使用 `<domain>-<software>-<purpose>` 小写短横线命名，且不得包含 `TODO` / `FIXME` / `TBD` 占位符。

---

## 4. 本地验证命令

修改或新增规则后，运行以下命令完成全量合规测试与仓库卫生检查：

```powershell
cargo test -p core-rules --test builtin_rules_compliance
cargo test -p core-rules
pwsh -File scripts/check-oss-hygiene.ps1
```
