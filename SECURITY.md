# 安全策略（Security Policy）

DiskPulse 是一个直接与 Windows 文件系统（NTFS `$MFT`、USN Change Journal、隔离区、NTFS Junction、WOF 压缩与原生迁移 API）交互的系统级工具。**数据安全、最小权限与零误删是本项目的最高优先级。**

---

## 1. 安全架构与核心护栏

DiskPulse 在架构层内置以下不可绕过的安全边界：

- **严格权限分离（`asInvoker`）**：主桌面程序 `diskpulse.exe` 与无头命令行 `diskpulse-cli.exe` 永远以普通用户权限运行（打包门禁通过 Win32 PE `RT_MANIFEST` 严格审计 `level="asInvoker" uiAccess="false"`），绝不以管理员权限暴露 WebView2。
- **按需提权与双向进程鉴权**：`diskpulse-helper.exe` 仅在扫描 `$MFT` 或执行特权瘦身/搬家时经 UAC 按需拉起，使用 128-bit 随机 Named Pipe、受保护 SDDL DACL + Medium MIC 以及客户端 PID / 创建时间 / SID 校验，并显式接收真实登录用户 Profile（杜绝账号错位）；空闲 5 分钟自动退出。
- **可选常驻哨兵严格只读锁定**：`DiskPulseSvc.exe` 默认不安装；启用后仅维护只读内存目录树与 USN 增量追踪，严禁服务自主定时写/删文件，且对 `diskpulse-cli.exe` 在服务端硬锁定只读命令子集。
- **引擎层硬编码黑名单**：`C:\Windows`（仅窄缓存白名单 `children_only`）、`C:\Windows.old`、`C:\Windows\Installer`、`WindowsApps`、`AppData\Local\Packages`、`System Volume Information`、`$Recycle.Bin`、OneDrive / Google DriveFS / Dropbox / iCloudDrive 双向云同步根、WSL 目录与反作弊目录均在引擎层硬编码拦截误删与 Junction。
- **CLI-First 零凭据托管与两阶段防篡改**：桌面端零内置 AI 客户端、零 API Key 存储；`diskpulse-cli.exe` 默认 `file_contents_read: false`，写入原语仅限可逆 `quarantine` / `dehydrate`，强制 `plan`（SHA-256 `plan_hash`）→ 人工确认 → `apply --confirm-plan-hash --execute`。
- **应用内自更新完整性保护**：基于原生 WinHTTP 的 GitHub Releases 自更新强制校验官方 HTTPS 域名白名单（含每一跳重定向）、强制比对官方 `.zip.sha256` / `SHA256SUMS.txt` 并在安装前二次复验防篡改；便携版原地替换严格排除 `<install_dir>\data\` 用户目录且失败自动回滚。

---

## 2. 受支持的版本

| 版本 | 是否接收安全修复 |
| :--- | :--- |
| `2.0.x`（当前稳定版） | 是 |
| `1.8.x` | 仅关键安全问题 |
| `< 1.8.0` | 否，请升级至最新版本 |

---

## 3. 报告安全漏洞

如果你发现了安全漏洞（例如：黑名单绕过、路径遍历/重解析点逃逸、Named Pipe 鉴权绕过、提权助手越权、隔离区/搬家数据丢失风险或供应链/打包脚本缺陷），请**不要**直接在公开 Issue 中披露可利用细节。

请通过以下方式负责任地报告：

1. **优先方式**：使用 GitHub 仓库页面的 **Security → Advisories → Report a vulnerability**（GitHub Private Vulnerability Reporting）提交私密报告。
2. **报告建议包含**：
   - 受影响的版本、二进制组件（`diskpulse.exe` / `diskpulse-helper.exe` / `DiskPulseSvc.exe` / `diskpulse-cli.exe`）与 Windows 版本；
   - 最小复现步骤、触发条件与潜在安全影响；
   - 如有修复思路或 PoC 回归用例，欢迎一并提供（请勿包含真实个人隐私路径或密钥）。

我们会在收到报告后的 **72 小时内** 确认受理，并在完成验证与修复后与报告者协调披露时间与致谢。

---

## 4. 二进制完整性校验与 SmartScreen 说明

当前开源预发布绿色便携包**未使用商业 EV 代码签名证书**，且 `diskpulse-helper.exe` 会调用标准 Win32 API 读取 NTFS `$MFT`，Windows SmartScreen 或部分杀毒软件可能给出未签名提示。下载发布压缩包后，请务必按以下步骤校验完整性：

```powershell
# 1. 校验便携压缩包 SHA-256（对照 .zip.sha256）
Get-FileHash .\DiskPulse-v<VERSION>-win64-portable.zip -Algorithm SHA256

# 2. 解压后校验 4 个核心二进制（对照 SHA256SUMS.txt）
Get-FileHash .\diskpulse.exe, .\diskpulse-helper.exe, .\DiskPulseSvc.exe, .\diskpulse-cli.exe -Algorithm SHA256
```

如对预编译二进制有疑虑，你也可以直接克隆本仓库，在本地运行 `pwsh -File scripts/package-portable.ps1` 从源码完全可复现地编译构建。
