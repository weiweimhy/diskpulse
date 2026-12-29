# DiskPulse v2.0.0

**DiskPulse 首个面向 GitHub 开源社区的正式版本（GA）**：集成极速 NTFS `$MFT` 扫描与幽灵空间对账、轻量快照 Diff、可选 `<30 MB` USN 哨兵、224 条全域声明式 YAML 规则库、全链路安全治理桌面工作台、面向外部 AI Agent 的 **CLI-First 无头引擎（`diskpulse-cli.exe` Schema v2）**，以及内置 **SHA-256 完整性校验的 GitHub Releases 原地自更新**能力。

---

## 核心亮点

### 1. CLI-First 架构与 Agent-Ready 无头引擎（`diskpulse-cli.exe` Schema v2）
- 桌面端零内置 AI 客户端、零 API Key 托管，处置抽屉支持一键复制 `%USERPROFILE%` 脱敏诊断摘要；
- 面向 Claude Code、Codex、Antigravity、Cursor 等外部 AI Agent 提供完整只读取证（`summary`、`report`、`hotspots`、`tree`、`inspect`、`large-files`、`software`、`snapshots`、`diff`、`preflight`、`quarantine list`）与两阶段 Hash 确认可逆处置（`plan` → `apply --confirm-plan-hash --execute`、`quarantine purge/gc`）；
- 新增 `diskpulse-cli report <C:>`，一键导出默认自动隐藏用户名的 Markdown 体检摘要卡、结构化 JSON 或标准 **SARIF 2.1.0** 报告。

### 2. 224 条全域内置 YAML 规则库与高敏资产防护
- 覆盖 8 大正交场景域（`ai` / `dev` / `office` / `social` / `entertainment` / `browser` / `system` / `orphan`），涵盖主流 AI 模型运行时、IDE 扩展、开发构建缓存、游戏引擎、容器虚拟盘与本地数据库；
- 显式内置 `.ssh`/GPG/`.aws`、密码管理器与加密钱包三条 `forbidden` 高敏防护规则，并具备引擎层不可绕过黑名单与祖先拦截机制。

### 3. 全链路安全治理与性能基准
- 双模式诚实隔离区、Restart Manager 占用检测与温和关闭、6 步 SHA-256 事务性 Junction 搬家与一键迁回、`virtdisk.dll` 原生 `.vhdx` 压缩、WOF 原地透明压缩与 FRN 校验一键撤销、OneDrive 官方脱水、已知文件夹原生重定向、配置感知迁移、微信/QQ 冷媒体跨盘归档、休眠项目猎杀、三阶段重复文件发现与官方卸载残留审查；
- 核心 `$MFT` 与规则分类零分配优化：224 条规则下 10 万节点分类约 `25ms`（`~400 万节点/秒`），通过深层嵌套与互环/祖先环 Junction 防放大回归。

### 4. 应用内安全自更新（GitHub Releases）
- 新增基于原生 Windows WinHTTP（零新增第三方网络依赖）的 GitHub Releases 更新检查器，集成于底部状态栏与「设置 → 外观与常规」；
- 支持强制官方域名白名单与逐跳重定向校验、强制比对 `.zip.sha256` / `SHA256SUMS.txt` 与安装前复验，并通过脱离辅助进程原地替换程序文件与规则库，完整保留 `data/` 目录并支持失败自动回滚。

---

## 便携包校验与 SmartScreen 说明

本开源便携版未购买商业 EV 代码签名证书，首次运行可能触发 Windows SmartScreen 提示。下载解压后请务必对照随附的 `.zip.sha256` 与 `SHA256SUMS.txt` 校验完整性：

```powershell
Get-FileHash .\DiskPulse-v2.0.0-win64-portable.zip -Algorithm SHA256
Get-FileHash .\diskpulse.exe, .\diskpulse-helper.exe, .\DiskPulseSvc.exe, .\diskpulse-cli.exe -Algorithm SHA256
```

完整变更明细请参阅 [CHANGELOG.md](../CHANGELOG.md)。
