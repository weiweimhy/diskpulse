<div align="center">

# DiskPulse

**Windows Disk Space Intelligence, Snapshot Diff & Safe Governance Workbench — Built for Power Users & AI Agents**

[简体中文](./README.md) ｜ English

[![CI](https://github.com/weiweimhy/diskpulse/actions/workflows/ci.yml/badge.svg)](https://github.com/weiweimhy/diskpulse/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/weiweimhy/diskpulse?display_name=tag&color=2ea043)](https://github.com/weiweimhy/diskpulse/releases)
[![Platform](https://img.shields.io/badge/platform-Windows%2010%2F11%20x64-0078D6?logo=windows)](https://github.com/weiweimhy/diskpulse/releases)
[![Rust](https://img.shields.io/badge/Rust-%3E%3D1.88-DEA584?logo=rust)](https://www.rust-lang.org/)
[![Tauri](https://img.shields.io/badge/Tauri-v2-FFC131?logo=tauri)](https://v2.tauri.app/)
[![License](https://img.shields.io/badge/license-MIT-blue)](./LICENSE)

[Quick Start](#quick-start) · [Key Capabilities](#key-capabilities) · [AI Agent CLI](#cli-first-agent-ready-headless-engine) · [Security Model](#privilege-separation--security-model) · [Contributing](./CONTRIBUTING.md)

</div>

---

## Why DiskPulse?

Fast scanners like WizTree answer *"what is big right now?"*, but real Windows engineering and local AI workflows require answering three harder questions:

1. **What grew, and when?** Lightweight SQLite snapshots and linear diffs pinpoint which AI runtime, package cache, or `.vhdx` silently consumed tens of gigabytes.
2. **What is this folder, and is it safe to touch?** Deterministic YAML rules, structural fingerprints, installed-software attribution, and hardcoded engine blacklists replace guesswork.
3. **How do I reclaim space safely without breaking apps?** Native slimming (`virtdisk.dll`, `DISM`, WOF transparent compression), native relocation (Known Folders, config-aware env redirection, OneDrive dehydration), transactional Junction migration, and a **CLI-First headless engine** for external AI Agents.

---

## Key Capabilities

- **Raw NTFS `$MFT` Scanner & Anti-Double-Count Accounting (`core-mft`)**
  - Parses raw `$MFT` records (`$ATTRIBUTE_LIST (0x20)` fragmentation, USA Fixup, extension record merging, `CompressedSize` for sparse/compressed files like `.vhdx`, FRN hard-link deduplication, reparse-point loop prevention, zero physical sizing for OneDrive cloud placeholders) with parallel fallback (`jwalk` + `GetCompressedFileSizeW`).
  - Enforces strict conservation `total_used = file_allocated + ghost_bytes`, isolating invisible ghost space (VSS shadow copies + volume reserve) from visible system highlights without double-counting.
- **Pruned SQLite Snapshots, Diff & Optional `<30 MB` USN Sentinel (`core-snapshot` + `DiskPulseSvc.exe`)**
  - Stores pruned snapshots (all directories + files `>= 10 MiB`, ~2–5 MB per snapshot) with linear diffing, labels, and pin protection.
  - Optional opt-in `DiskPulseSvc.exe` consumes the NTFS USN Change Journal under `< 30 MB` RAM for zero-UAC instant launch, singleflight snapshot caching, daily baseline snapshots, and 10m/1h surge advisories (**strictly read-only; never auto-deletes files**).
- **224 Declarative YAML Rules & Full-Spectrum Governance (`core-rules` + `core-actions` + `apps/desktop`)**
  - **224 unique built-in YAML rules** across 7 files and 8 scenario domains (`ai`, `dev`, `office`, `social`, `entertainment`, `browser`, `system`, `orphan`), including explicit `forbidden` protection for `.ssh`/GPG/`.aws`, password vaults, and crypto wallets.
  - Dual-mode honest quarantine (cross-drive immediate reclaim vs. honestly labeled same-drive staging), Restart Manager lock detection with protected `WM_CLOSE`, 6-step transactional Junction migration with SHA-256 verification and one-click restore, native `virtdisk.dll` VHDX compaction (works on Windows Home), WOF transparent compression with FRN-verified idempotent undo, OneDrive dehydration, Known Folder redirection, config-aware toolchain relocation, IM cold media archiving, dormant build artifact hunting, 3-stage duplicate discovery (`>= 1` verified primary retained), and uninstall residue review.
- **CLI-First Agent-Ready Headless Engine (`diskpulse-cli.exe`, Schema v2)**
  - Desktop embeds **zero built-in AI clients and zero API key storage** (with one-click `%USERPROFILE%`-redacted diagnostic copy in the drawer).
  - External AI Agents (Claude Code, Codex, Antigravity, Cursor, etc.) integrate via normal-privilege `diskpulse-cli.exe` and [docs/skills/diskpulse-cli/SKILL.md](./docs/skills/diskpulse-cli/SKILL.md):
    - **100% Read-Only Evidence & Reports** (`file_contents_read: false`): `summary`, `report` (auto-redacted shareable Markdown health card, structured JSON, or **SARIF 2.1.0**), `hotspots`, `tree`, `inspect` (up to 64 paths with process/service/env activity anchors & age buckets), `large-files`, `software`, `snapshots`, `diff`, `preflight`, `quarantine list`.
    - **Two-Stage Reversible Remediation**: `plan --action quarantine|dehydrate` produces a SHA-256 `plan_hash` (direct deletion rejected with exit code `3`); `apply --plan-file <file> --confirm-plan-hash <hash>` defaults to `--dry-run` and executes only with explicit `--execute` under `autopilot.lock`.
- **Built-In SHA-256 Verified Self-Updater (GitHub Releases)**
  - Powered by native Windows WinHTTP (zero external HTTP crate dependencies) with 2-hour cooldown, ETag caching, version skipping, and prerelease opt-in.
  - Enforces strict HTTPS GitHub host allowlists across every redirect hop, mandatory SHA-256 verification against official release checksums (re-verified pre-install), and detached in-place portable replacement that **preserves `<install_dir>\data\`** with automatic rollback on failure.

---

## Privilege Separation & Security Model

```mermaid
flowchart LR
    User["User / External AI Agent"] --> UI["diskpulse.exe\nNormal Privilege (asInvoker)\nTauri v2 + React/TS"]
    User --> CLI["diskpulse-cli.exe\nNormal Privilege (asInvoker)\nSchema v2 Inspection + Two-Stage plan/apply"]
    UI <-->|"Authenticated Named Pipe"| Helper["diskpulse-helper.exe\nOn-Demand UAC Helper · Auto-Exit on Idle"]
    UI <-->|"ACL-Protected Named Pipe"| Svc["DiskPulseSvc.exe (Optional)\nRead-Only USN Sentinel · <30MB"]
    CLI -.->|"Server-Enforced Read-Only Subset"| Svc
    UI <--> DB[("data/diskpulse.db\nSnapshots / Ledgers / Audit / Playbooks")]
    CLI <--> DB
```

- **Hardcoded Engine Blacklists**: `C:\Windows` (except narrow `children_only` caches), `C:\Windows.old`, `C:\Windows\Installer`, `WindowsApps`, `AppData\Local\Packages`, `System Volume Information`, `$Recycle.Bin`, OneDrive / Google DriveFS / Dropbox / iCloudDrive sync roots, WSL roots, and anti-cheat directories are hardcoded against deletion and Junctions.

---

## Quick Start

### Portable Distribution (Recommended)

Download `DiskPulse-v2.0.0-win64-portable.zip` from [GitHub Releases](https://github.com/weiweimhy/diskpulse/releases) and extract it to any writable folder (e.g. `D:\Tools\DiskPulse\`):

1. Launch `diskpulse.exe` (portable state lives in `.\data\`; future updates can be checked, verified, and applied directly inside the app).
2. Try the Agent-Ready CLI:

```powershell
.\diskpulse-cli.exe summary C: --json --compact-json
.\diskpulse-cli.exe hotspots C: --limit 20 --json --compact-json
.\diskpulse-cli.exe report C: --output .\diskpulse-health-card.md
.\diskpulse-cli.exe report C: --format sarif --output .\diskpulse-audit.sarif
.\diskpulse-cli.exe inspect --path "$env:LOCALAPPDATA\uv\cache" --older-than 15d --include activity,age_buckets --json
.\diskpulse-cli.exe plan --action quarantine --volume C: --target "$env:LOCALAPPDATA\npm-cache" --output .\plan.json --json
.\diskpulse-cli.exe apply --plan-file .\plan.json --confirm-plan-hash "<plan_hash>" --dry-run --json
```

### Build & Release from Source

**Prerequisites**: Windows 10/11 (x64), Rust `>= 1.88`, Node.js `>= 20`, `pnpm >= 9`, PowerShell 7 (`pwsh`), WebView2 Runtime.

```powershell
# Rust formatting, Clippy, Rustdoc, and full workspace tests
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
$env:RUSTDOCFLAGS = "-D warnings"; cargo doc --workspace --no-deps
cargo test --workspace

# Frontend typecheck, unit/component tests, and production build
pnpm --dir apps/desktop install --frozen-lockfile
pnpm --dir apps/desktop typecheck
pnpm --dir apps/desktop test:run
pnpm --dir apps/desktop build

# Open-source hygiene gate & audited portable packaging
pwsh -File scripts/check-oss-hygiene.ps1
pwsh -File scripts/package-portable.ps1
```

To bump versions across all manifests and trigger automated GitHub Releases packaging:

```powershell
pwsh -File scripts/bump-version.ps1 -Version 2.0.1
git tag -a v2.0.1 -m "Release DiskPulse v2.0.1"
git push origin main --follow-tags
```

---

## Integrity & SmartScreen Verification

Community portable releases are currently unsigned (no commercial EV certificate). Always verify SHA-256 hashes against `.zip.sha256` and `SHA256SUMS.txt` before running, or build locally from source:

```powershell
Get-FileHash .\DiskPulse-v2.0.0-win64-portable.zip -Algorithm SHA256
Get-FileHash .\diskpulse.exe, .\diskpulse-helper.exe, .\DiskPulseSvc.exe, .\diskpulse-cli.exe -Algorithm SHA256
```

Please report security vulnerabilities privately via [SECURITY.md](./SECURITY.md).

## Documentation & Community

- **Contributing**: [CONTRIBUTING.md](./CONTRIBUTING.md) ｜ **Rules Authoring**: [docs/rules-guide.md](./docs/rules-guide.md)
- **Security Policy**: [SECURITY.md](./SECURITY.md) ｜ **Code of Conduct**: [CODE_OF_CONDUCT.md](./CODE_OF_CONDUCT.md)
- **Architecture**: [docs/architecture.md](./docs/architecture.md) ｜ **Design System**: [DESIGN.md](./DESIGN.md)
- **CLI Agent Skill**: [docs/skills/diskpulse-cli/SKILL.md](./docs/skills/diskpulse-cli/SKILL.md)
- **Roadmap & Changelog**: [docs/Roadmap.md](./docs/Roadmap.md) ｜ [CHANGELOG.md](./CHANGELOG.md)

## License

Released under the [MIT License](./LICENSE).
