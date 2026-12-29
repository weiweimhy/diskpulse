<#
.SYNOPSIS
    Unified SemVer version manager for DiskPulse across Cargo, Tauri, Frontend, and READMEs.
.DESCRIPTION
    Synchronizes the release version across all authoritative project files:
    - Cargo.toml ([workspace.package].version)
    - apps/desktop/package.json
    - apps/desktop/src-tauri/tauri.conf.json
    - apps/desktop/src/services/previewBridge.ts (app_version + mock update metadata)
    - README.md & README.en.md (portable zip download names)

    Supports optional -Check mode (verify alignment only) and -CreateTag mode (creates an
    annotated v<Version> Git tag after verifying hygiene).
.EXAMPLE
    pwsh -File scripts/bump-version.ps1 -Version 2.0.1
    pwsh -File scripts/bump-version.ps1 -Check
    pwsh -File scripts/bump-version.ps1 -Version 2.1.0 -CreateTag
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $false)]
    [string]$Version,

    [switch]$Check,

    [switch]$CreateTag
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$RepoRoot = [System.IO.Path]::GetFullPath((Join-Path $PSScriptRoot ".."))
$Utf8NoBom = [System.Text.UTF8Encoding]::new($false)
$SemVerRegex = '^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)(?:-((?:0|[1-9]\d*|\d*[a-zA-Z-][0-9a-zA-Z-]*)(?:\.(?:0|[1-9]\d*|\d*[a-zA-Z-][0-9a-zA-Z-]*))*))?(?:\+([0-9a-zA-Z-]+(?:\.[0-9a-zA-Z-]+)*))?$'

function Read-Text {
    param([string]$RelPath)
    return [System.IO.File]::ReadAllText((Join-Path $RepoRoot $RelPath), [System.Text.Encoding]::UTF8)
}

function Write-Text {
    param([string]$RelPath, [string]$Content)
    [System.IO.File]::WriteAllText((Join-Path $RepoRoot $RelPath), $Content, $Utf8NoBom)
}

if ($Check) {
    pwsh -File (Join-Path $PSScriptRoot "check-oss-hygiene.ps1")
    exit $LASTEXITCODE
}

if ([string]::IsNullOrWhiteSpace($Version)) {
    throw "Please specify -Version <SemVer> (e.g. -Version 2.0.1) or use -Check."
}

$Normalized = $Version.Trim().TrimStart('v', 'V')
if ($Normalized -notmatch $SemVerRegex) {
    throw "Invalid SemVer 2.0 version: '$Version'"
}

Write-Host "[bump-version] Synchronizing DiskPulse version -> v$Normalized" -ForegroundColor Cyan

# 1. Cargo.toml
$cargoRaw = Read-Text "Cargo.toml"
$cargoNext = [regex]::Replace(
    $cargoRaw,
    '(?m)(^\[workspace\.package\][\s\S]*?^\s*version\s*=\s*")([^"]+)(")',
    { param($m) $m.Groups[1].Value + $Normalized + $m.Groups[3].Value },
    1
)
if ($cargoNext -eq $cargoRaw -and $cargoRaw -notmatch ('version\s*=\s*"' + [regex]::Escape($Normalized) + '"')) {
    throw "Failed to update [workspace.package].version in Cargo.toml"
}
Write-Text "Cargo.toml" $cargoNext

# 2. apps/desktop/package.json
$pkgRaw = Read-Text "apps/desktop/package.json"
$pkgNext = [regex]::Replace(
    $pkgRaw,
    '(?m)(^\s*"version"\s*:\s*")([^"]+)(")',
    { param($m) $m.Groups[1].Value + $Normalized + $m.Groups[3].Value },
    1
)
Write-Text "apps/desktop/package.json" $pkgNext

# 3. apps/desktop/src-tauri/tauri.conf.json
$tauriRaw = Read-Text "apps/desktop/src-tauri/tauri.conf.json"
$tauriNext = [regex]::Replace(
    $tauriRaw,
    '(?m)(^\s*"version"\s*:\s*")([^"]+)(")',
    { param($m) $m.Groups[1].Value + $Normalized + $m.Groups[3].Value },
    1
)
Write-Text "apps/desktop/src-tauri/tauri.conf.json" $tauriNext

# 4. apps/desktop/src/services/previewBridge.ts
$bridgeRaw = Read-Text "apps/desktop/src/services/previewBridge.ts"
$bridgeNext = [regex]::Replace(
    $bridgeRaw,
    '(app_version:\s*")([^"]+)(")',
    { param($m) $m.Groups[1].Value + $Normalized + $m.Groups[3].Value }
)
$bridgeNext = [regex]::Replace(
    $bridgeNext,
    '(current_version:\s*")([^"]+)(")',
    { param($m) $m.Groups[1].Value + $Normalized + $m.Groups[3].Value }
)
$bridgeNext = [regex]::Replace(
    $bridgeNext,
    '(latest_version:\s*")([^"]+)(")',
    { param($m) $m.Groups[1].Value + $Normalized + $m.Groups[3].Value }
)
$bridgeNext = [regex]::Replace(
    $bridgeNext,
    '(release_tag:\s*"v)([^"]+)(")',
    { param($m) $m.Groups[1].Value + $Normalized + $m.Groups[3].Value }
)
$bridgeNext = [regex]::Replace(
    $bridgeNext,
    '(release_name:\s*"DiskPulse v)([^"]+)(")',
    { param($m) $m.Groups[1].Value + $Normalized + $m.Groups[3].Value }
)
Write-Text "apps/desktop/src/services/previewBridge.ts" $bridgeNext

# 5. Update portable download filenames in README.md and README.en.md
foreach ($readme in @("README.md", "README.en.md")) {
    $full = Join-Path $RepoRoot $readme
    if (Test-Path -LiteralPath $full -PathType Leaf) {
        $raw = Read-Text $readme
        $next = [regex]::Replace(
            $raw,
            'DiskPulse-v[0-9]+\.[0-9]+\.[0-9]+(?:-[0-9A-Za-z.-]+)?-win64-portable\.zip',
            "DiskPulse-v$Normalized-win64-portable.zip"
        )
        Write-Text $readme $next
    }
}

Write-Host "[bump-version] Running OSS hygiene verification..." -ForegroundColor Cyan
pwsh -File (Join-Path $PSScriptRoot "check-oss-hygiene.ps1")
if ($LASTEXITCODE -ne 0) {
    throw "OSS hygiene check failed after bumping version to $Normalized"
}

$notesPath = Join-Path $RepoRoot "docs/RELEASE_NOTES_v$Normalized.md"
if (-not (Test-Path -LiteralPath $notesPath -PathType Leaf)) {
    Write-Host "[bump-version] Reminder: create docs/RELEASE_NOTES_v$Normalized.md and update CHANGELOG.md before tagging." -ForegroundColor Yellow
}

if ($CreateTag) {
    Push-Location $RepoRoot
    try {
        $status = @(git status --porcelain)
        if ($status.Count -gt 0) {
            throw "Working tree is not clean. Commit version changes first before running with -CreateTag."
        }
        $tagName = "v$Normalized"
        git tag -a $tagName -m "Release DiskPulse $tagName"
        if ($LASTEXITCODE -ne 0) {
            throw "Failed to create tag $tagName"
        }
        Write-Host "[bump-version] Created annotated tag $tagName. Push with: git push origin main --follow-tags" -ForegroundColor Green
    }
    finally {
        Pop-Location
    }
} else {
    Write-Host "[bump-version] Done. Next steps:" -ForegroundColor Green
    Write-Host "  1. Update CHANGELOG.md and docs/RELEASE_NOTES_v$Normalized.md"
    Write-Host "  2. Run full tests & commit changes"
    Write-Host "  3. Tag & push: git tag -a v$Normalized -m `"Release DiskPulse v$Normalized`" && git push origin main --follow-tags"
}
