# DiskPulse Roadmap

> 本文档记录 DiskPulse 的大阶段演进状态、核心架构里程碑与下一阶段规划；详细技术契约位于 `docs/specs/`，总体架构见 [architecture.md](./architecture.md)。

---

## 当前状态（v2.0.0 GA）

- **当前版本**：`v2.0.0`（首个面向 GitHub 开源社区的正式版本）。
- **已交付核心体系**：
  - **V1.0 底座与安全闭环（P0–P4 & R1–R3）**：原生 NTFS `$MFT` 解析 + 幽灵空间防双计对账、SQLite 剪枝快照与线性 Diff、按需提权 Named Pipe 四层鉴权助手（`diskpulse-helper.exe`）、双模式诚实隔离区、6 步 SHA-256 事务 Junction 搬家、`virtdisk.dll` 原生 `.vhdx` 压缩、`HKCU` 源头引流与全仓安全审查台账清零（`P0=0`、`P1-核心=0`）。
  - **V1.2–V1.4 全域规则与工作台体验（E1–E3）**：8 大正交场景域、已安装软件正向归属与按软件聚合视图、自动基线快照、大文件 Top N、流式进度取消、进程温和关闭、交互防呆、多格式脱敏报告导出与高 DPI 适配。
  - **V1.5 哨兵守护（P5）**：可选常驻轻量服务 `DiskPulseSvc.exe`（`<30 MB`）、NTFS USN Change Journal 增量追踪、免 UAC 秒开、每日静默快照与暴涨预警。
  - **V1.6–V1.8 深度治理闭环（E4–E6）**：休眠项目构建产物猎杀、Docker/WSL 瘦身与停机硬门禁、WOF 原地透明压缩与 FRN 校验一键撤销；白名单提权 Junction RPC、OneDrive 官方脱水、Known Folders 重定向、配置感知迁移、微信/QQ 冷媒体跨盘归档、多版本旧版治理与 MSIX 双门禁试点；官方卸载残留审查、三阶段重复文件发现（主本不灭铁律）、USN 联动建议冷却、独立无头 CLI（`diskpulse-cli.exe`）与零 Shell 自定义 YAML 剧本。
  - **V2.0 开源正式版演进**：彻底演进为 **CLI-First 架构**（桌面端零内置 AI 客户端与零 API Key 托管，`diskpulse-cli.exe` 升级至 Agent-Ready Schema v2 并新增 `report` 体检摘要卡与 SARIF 2.1.0 导出）；内置规则库扩充至 **224 条**（含高敏凭据/钱包 `forbidden` 保护）；落地基于原生 WinHTTP + SHA-256 校验的**应用内 GitHub Releases 原地自更新**、统一版本管理脚本与 GitHub Actions 自动打包发版流水线。

---

## 一、里程碑总览

| 里程碑 | 主题 | 状态 | 核心规格参考 |
| :--- | :--- | :---: | :--- |
| **P0** | 立项、总体架构与交互原型 | 已完成 | [01-背景与需求边界.md](./specs/01-背景与需求边界.md) · [architecture.md](./architecture.md) |
| **P1** | NTFS `$MFT` 扫描、幽灵空间对账与 SQLite 快照底座 | 已完成 | [02-V1核心规格与规则契约.md](./specs/02-V1核心规格与规则契约.md) |
| **P2** | 规则引擎、按需提权 Helper IPC 与桌面工作台 | 已完成 | [03-V1桌面端与IPC契约.md](./specs/03-V1桌面端与IPC契约.md) |
| **P3** | 事务性处置引擎（隔离区 / Junction / 压缩 / 引流） | 已完成 | [02-V1核心规格与规则契约.md](./specs/02-V1核心规格与规则契约.md) |
| **P4 / R1–R3** | 全仓代码安全审查、缺陷清零与便携包构建审计 | 已完成 | [R1-V1.0发布审查标准与闭环契约.md](./specs/R1-V1.0发布审查标准与闭环契约.md) · [V1.0-发布审查台账.md](./V1.0-发布审查台账.md) |
| **E1** | V1.2 全域 8 场景域规则图谱、软件归属与聚合视图 | 已完成 | [04-V1.2全域规则图谱与软件归属规格.md](./specs/04-V1.2全域规则图谱与软件归属规格.md) |
| **E2** | V1.3 自动基线快照、流式取消、大文件 Top N 与设置中心 | 已完成 | [05-V1.3体验打磨与交互闭环规格.md](./specs/05-V1.3体验打磨与交互闭环规格.md) |
| **E3** | V1.4 交互防呆、视觉瘦身、桌面通知与多格式报告导出 | 已完成 | [06-V1.4交互防呆与深度体验规格.md](./specs/06-V1.4交互防呆与深度体验规格.md) |
| **P5** | V1.5 `DiskPulseSvc.exe` 可选哨兵服务与 USN 实时追踪 | 已完成 | [07-V1.5哨兵服务与USN规格.md](./specs/07-V1.5哨兵服务与USN规格.md) |
| **E4** | V1.6 空间回收（休眠项目、Docker/WSL 瘦身、WOF 透明压缩） | 已完成 | [08-V1.6空间回收与软件治理规格.md](./specs/08-V1.6空间回收与软件治理规格.md) |
| **E5** | V1.7 原生迁移与源头改道（OneDrive 脱水、已知文件夹、配置改道、IM 归档） | 已完成 | [09-V1.7原生迁移与源头改道规格.md](./specs/09-V1.7原生迁移与源头改道规格.md) |
| **E6** | V1.8 自治守护与卸载残留（卸载残留、重复文件、无头 CLI、自定义剧本） | 已完成 | [10-V1.8自治守护与卸载残留规格.md](./specs/10-V1.8自治守护与卸载残留规格.md) |
| **V2.0 GA** | CLI-First 架构演进、224 条规则库、SARIF 体检报告、应用内自更新与 GitHub CI/Release | 已完成 | [docs/skills/diskpulse-cli/SKILL.md](./skills/diskpulse-cli/SKILL.md) |
| **E7 (V2.1)** | Linked Git Worktree 空间感知与安全回收（隔离区模式，脏状态 fail-closed） | 远期规划 | 待定（`11-V2.1GitWorktree空间治理规格.md`） |

---

## 二、真机实测核验清单（发布验证参考）

以下核验项面向真实 Windows 10/11 环境手工抽检（覆盖无法在纯沙盒单测中替代的系统级交互）：

| 编号 | 核验范围 | 核心检查点 | 状态 |
| :--- | :--- | :--- | :---: |
| `M-P1` | `$MFT` 与快照对账 | 与 WizTree 对比扫描耗时（`≤ 4s`）及误差（`< 0.5%`）、总账守恒 | 已通过 |
| `M-P2` | 权限分离与工作台 | 普通权限 UI 拉起 UAC Helper、Named Pipe 鉴权、暗/亮主题与 Treemap | 已通过 |
| `M-P3` | 事务搬家与虚拟盘压缩 | 10 次 Junction 搬家/中断恢复/迁回零丢失、`virtdisk.dll` 实释空间 | 已通过 |
| `M-V2-1` | 绿色便携包与自更新 | 干净 Windows 机验证 `SHA256SUMS.txt`、四二进制运行与 GitHub Releases 应用内原地自更新（确认 `data/` 完整保留） | 待实测 |
| `M-V2-2` | 可选哨兵与 Agent CLI | 安装/卸载 `DiskPulseSvc.exe`（常驻 `< 30MB`、免 UAC 秒开、暴涨 Toast）及 `diskpulse-cli.exe` 只读观测、`report` 脱敏输出与两阶段 `plan`/`apply` | 待实测 |
| `M-V2-3` | V1.6 深度空间回收 | 休眠项目仅隔离回收、Docker/WSL 停机硬门禁与 `.vhdx` 实释、WOF 原地压缩与 FRN 校验一键撤销 | 待实测 |
| `M-V2-4` | V1.7–V1.8 原生迁移与自治 | OneDrive `IN_SYNC` 脱水、Known Folder 重定向与 KFM 阻断、工具链配置改道、微信/QQ 冷媒体归档恢复、官方卸载残留与重复文件主本保护 | 待实测 |
