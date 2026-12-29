<#
.SYNOPSIS
    Deterministic open-source repository hygiene and release-readiness gate for DiskPulse.
.DESCRIPTION
    Validates:
    1. Required GitHub open-source community & CI files exist.
    2. Three-way SemVer alignment across Cargo.toml, apps/desktop/package.json, and tauri.conf.json.
    3. Built-in YAML rules directory contains only the 7 expected rule files with unique rule IDs.
    4. Zero leaked personal developer paths (e.g. host username or local workspace paths) in Git-tracked files.
    5. Zero broken relative Markdown file links across key public documentation.
.EXAMPLE
    pwsh -File scripts/check-oss-hygiene.ps1
#>
[CmdletBinding()]
param()

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$RepoRoot = [System.IO.Path]::GetFullPath((Join-Path $PSScriptRoot ".."))
$Errors = New-Object System.Collections.Generic.List[string]

function Add-CheckError {
    param([string]$Message)
    $Errors.Add($Message)
}

# 1. Required open-source repository files
$RequiredFiles = @(
    "LICENSE",
    "README.md",
    "README.en.md",
    "CHANGELOG.md",
    "CONTRIBUTING.md",
    "SECURITY.md",
    "CODE_OF_CONDUCT.md",
    ".editorconfig",
    ".gitattributes",
    "rustfmt.toml",
    ".github/workflows/ci.yml",
    ".github/workflows/release.yml",
    ".github/PULL_REQUEST_TEMPLATE.md",
    ".github/ISSUE_TEMPLATE/bug_report.yml",
    ".github/ISSUE_TEMPLATE/feature_request.yml",
    ".github/ISSUE_TEMPLATE/rule_request.yml",
    ".github/ISSUE_TEMPLATE/config.yml",
    ".github/dependabot.yml",
    "docs/architecture.md",
    "docs/rules-guide.md",
    "docs/skills/diskpulse-cli/SKILL.md",
    "scripts/bump-version.ps1",
    "apps/desktop/src/services/previewBridge.ts"
)
foreach ($rel in $RequiredFiles) {
    $full = Join-Path $RepoRoot $rel
    if (-not (Test-Path -LiteralPath $full -PathType Leaf)) {
        Add-CheckError "Missing required OSS repository file: $rel"
    }
}

# 2. Three-way SemVer 2.0 version alignment
$CargoTomlPath = Join-Path $RepoRoot "Cargo.toml"
$CargoToml = Get-Content -LiteralPath $CargoTomlPath -Raw -Encoding UTF8
$CargoMatch = [regex]::Match($CargoToml, '(?ms)^\[workspace\.package\]\s*(?:(?!^\[).)*?^\s*version\s*=\s*"([^"]+)"')
if (-not $CargoMatch.Success) {
    Add-CheckError "Failed to parse [workspace.package].version from Cargo.toml"
    $CargoVersion = ""
} else {
    $CargoVersion = $CargoMatch.Groups[1].Value.Trim()
}

$PkgJson = Get-Content -LiteralPath (Join-Path $RepoRoot "apps/desktop/package.json") -Raw -Encoding UTF8 | ConvertFrom-Json
$TauriConf = Get-Content -LiteralPath (Join-Path $RepoRoot "apps/desktop/src-tauri/tauri.conf.json") -Raw -Encoding UTF8 | ConvertFrom-Json
$PkgVersion = [string]$PkgJson.version
$TauriVersion = [string]$TauriConf.version

$SemVerRegex = '^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)(?:-((?:0|[1-9]\d*|\d*[a-zA-Z-][0-9a-zA-Z-]*)(?:\.(?:0|[1-9]\d*|\d*[a-zA-Z-][0-9a-zA-Z-]*))*))?(?:\+([0-9a-zA-Z-]+(?:\.[0-9a-zA-Z-]+)*))?$'
if ($CargoVersion -notmatch $SemVerRegex) {
    Add-CheckError "Workspace version '$CargoVersion' is not valid SemVer 2.0"
}
if ($CargoVersion -ne $PkgVersion -or $CargoVersion -ne $TauriVersion) {
    Add-CheckError "Version mismatch: Cargo.toml='$CargoVersion', package.json='$PkgVersion', tauri.conf.json='$TauriVersion'"
}

$PreviewBridgePath = Join-Path $RepoRoot "apps/desktop/src/services/previewBridge.ts"
$PreviewBridgeContent = $null
if (-not (Test-Path -LiteralPath $PreviewBridgePath -PathType Leaf)) {
    Add-CheckError "Missing required preview bridge file: apps/desktop/src/services/previewBridge.ts"
} else {
    $PreviewBridgeContent = Get-Content -LiteralPath $PreviewBridgePath -Raw -Encoding UTF8
    $PreviewVerMatch = [regex]::Match($PreviewBridgeContent, 'app_version:\s*"([^"]+)"')
    if (-not $PreviewVerMatch.Success) {
        Add-CheckError "Failed to parse app_version from apps/desktop/src/services/previewBridge.ts"
    } elseif ($PreviewVerMatch.Groups[1].Value.Trim() -ne $CargoVersion) {
        Add-CheckError "Version mismatch in previewBridge.ts: app_version='$($PreviewVerMatch.Groups[1].Value.Trim())', expected '$CargoVersion'"
    }
}

# 3. Built-in YAML rules inventory & duplicate ID check
$RulesDir = Join-Path $RepoRoot "rules"
$ExpectedRuleFiles = @("ai.yaml", "browsers.yaml", "dev.yaml", "entertainment.yaml", "office.yaml", "social.yaml", "windows.yaml")
$ActualRuleFiles = @(Get-ChildItem -LiteralPath $RulesDir -File | Where-Object { $_.Extension -in @(".yaml", ".yml") } | Sort-Object Name)
foreach ($req in $ExpectedRuleFiles) {
    if ($ActualRuleFiles.Name -notcontains $req) {
        Add-CheckError "Missing built-in rule file in rules/: $req"
    }
}
foreach ($extra in @($ActualRuleFiles | Where-Object { $ExpectedRuleFiles -notcontains $_.Name })) {
    Add-CheckError "Unexpected extra YAML file in rules/: $($extra.Name)"
}

$SeenRuleIds = @{}
$TotalRules = 0
foreach ($rf in $ActualRuleFiles) {
    $lines = Get-Content -LiteralPath $rf.FullName -Encoding UTF8
    for ($i = 0; $i -lt $lines.Count; $i++) {
        $m = [regex]::Match($lines[$i], '^\s*-\s+id:\s*["'']?([^"''\s#]+)["'']?')
        if ($m.Success) {
            $TotalRules++
            $id = $m.Groups[1].Value
            if ($SeenRuleIds.ContainsKey($id)) {
                Add-CheckError "Duplicate YAML rule id '$id' in rules/$($rf.Name):$($i + 1) (already defined in $($SeenRuleIds[$id]))"
            } else {
                $SeenRuleIds[$id] = "rules/$($rf.Name):$($i + 1)"
            }
        }
    }
}
if ($TotalRules -lt 200) {
    Add-CheckError "Unexpectedly low built-in rule count: $TotalRules (expected >= 200)"
}
if ($null -ne $PreviewBridgeContent) {
    $PreviewRuleMatch = [regex]::Match($PreviewBridgeContent, 'builtin_rule_count:\s*(\d+)')
    if (-not $PreviewRuleMatch.Success) {
        Add-CheckError "Failed to parse builtin_rule_count from apps/desktop/src/services/previewBridge.ts"
    } else {
        $PreviewRuleCount = [int]$PreviewRuleMatch.Groups[1].Value
        if ($PreviewRuleCount -ne $TotalRules) {
            Add-CheckError "Rule count drift detected: rules/*.yaml has $TotalRules rules, but previewBridge.ts declares builtin_rule_count=$PreviewRuleCount"
        }
    }
}

# 4. Personal host path & placeholder repo leak scan across Git-tracked files
Push-Location $RepoRoot
try {
    $TrackedFiles = @(git ls-files)
    if ($LASTEXITCODE -ne 0) {
        Add-CheckError "git ls-files failed with exit code $LASTEXITCODE"
    }
    # Generic personal Windows user-profile detector (allowlists well-known synthetic test/doc names)
    $AllowedUserSegments = @(
        "Public", "Default", "Default User", "All Users", "Admin", "Administrator",
        "User", "Developer", "Dev", "DevAlice", "Alice", "Alice2", "Bob", "VictimBob",
        "RealAlice", "SecretAlice", "StandardAlice", "StandardUser", "RealSecretUser",
        "OtherUserSvc", "OtherUserXyz", "Test", "TestDev", "Tester", "TestUser",
        "YourName", "Foo", "A", "..", "...", "*", "%E5%BC%A0%E4%B8%89", "张三", "üser"
    )
    $AllowedSet = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    foreach ($seg in $AllowedUserSegments) { [void]$AllowedSet.Add($seg) }

    $UserPathExtractRegex = [regex]'(?i)[A-Za-z]:[\\/]Users[\\/]([^\\/\s"''`<>|)]+)[\\/]'
    $HostUserRegex = if (-not [string]::IsNullOrWhiteSpace($env:USERNAME) -and -not $AllowedSet.Contains($env:USERNAME) -and $env:USERNAME -ne "runneradmin") {
        '(?i)[A-Za-z]:[\\/]Users[\\/]' + [regex]::Escape($env:USERNAME) + '(?:[\\/]|$|[^a-zA-Z0-9_])'
    } else {
        $null
    }
    foreach ($rel in $TrackedFiles) {
        if ($rel -eq "scripts/check-oss-hygiene.ps1") { continue }
        $ext = [System.IO.Path]::GetExtension($rel).ToLowerInvariant()
        if ($ext -in @(".png", ".ico", ".icns", ".jpg", ".jpeg", ".webp", ".zip", ".exe", ".dll")) {
            continue
        }
        $full = Join-Path $RepoRoot $rel
        if (-not (Test-Path -LiteralPath $full -PathType Leaf)) { continue }
        $content = Get-Content -LiteralPath $full -Raw -Encoding UTF8 -ErrorAction SilentlyContinue
        if ([string]::IsNullOrEmpty($content)) { continue }
        if ($null -ne $HostUserRegex -and [regex]::IsMatch($content, $HostUserRegex)) {
            Add-CheckError "Host user profile path leak detected in tracked file: $rel"
            continue
        }
        if ($rel -notmatch '^docs/specs/') {
            foreach ($m in $UserPathExtractRegex.Matches($content)) {
                $seg = $m.Groups[1].Value
                if ($seg.StartsWith("<") -or $seg.StartsWith("%") -or $seg.StartsWith("$")) { continue }
                if (-not $AllowedSet.Contains($seg)) {
                    Add-CheckError "Unexpected personal Windows user path segment '$seg' in tracked file: $rel"
                    break
                }
            }
        }
    }
}
finally {
    Pop-Location
}

# 5. Relative Markdown & HTML anchor link check across public docs
$ReleaseNotesDocs = @(Get-ChildItem -LiteralPath (Join-Path $RepoRoot "docs") -Filter "RELEASE_NOTES_*.md" -File -ErrorAction SilentlyContinue | ForEach-Object { "docs/$($_.Name)" })
$MarkdownFiles = @(
    "README.md",
    "README.en.md",
    "CONTRIBUTING.md",
    "SECURITY.md",
    "CODE_OF_CONDUCT.md",
    "CHANGELOG.md",
    "AGENTS.md",
    "DESIGN.md",
    "docs/Roadmap.md",
    "docs/architecture.md",
    "docs/rules-guide.md",
    "docs/skills/diskpulse-cli/SKILL.md"
) + $ReleaseNotesDocs
$MarkdownFiles = @($MarkdownFiles | Sort-Object -Unique | Where-Object { Test-Path -LiteralPath (Join-Path $RepoRoot $_) -PathType Leaf })

$LinkRegex = [regex]'\[[^\]]+\]\(([^)\s]+)(?:\s+"[^"]*")?\)'
$HtmlHrefRegex = [regex]'<a\s+[^>]*href="([^"]+)"'
foreach ($mdRel in $MarkdownFiles) {
    $mdFull = Join-Path $RepoRoot $mdRel
    $mdDir = [System.IO.Path]::GetDirectoryName($mdFull)
    $lines = Get-Content -LiteralPath $mdFull -Encoding UTF8
    $inFence = $false
    for ($i = 0; $i -lt $lines.Count; $i++) {
        $line = $lines[$i]
        if ($line -match '^\s*(`{3,}|~{3,})') {
            $inFence = -not $inFence
            continue
        }
        if ($inFence) { continue }
        # Strip inline code spans before scanning links
        $stripped = [regex]::Replace($line, '`[^`]*`', '')
        $targets = New-Object System.Collections.Generic.List[string]
        foreach ($m in $LinkRegex.Matches($stripped)) {
            $targets.Add($m.Groups[1].Value.Trim())
        }
        foreach ($m in $HtmlHrefRegex.Matches($stripped)) {
            $targets.Add($m.Groups[1].Value.Trim())
        }
        foreach ($rawTarget in $targets) {
            if ($rawTarget -match '^(https?://|mailto:|#|file://)') { continue }
            $pathPart = ($rawTarget -split '#')[0]
            if ([string]::IsNullOrWhiteSpace($pathPart)) { continue }
            $decoded = [System.Uri]::UnescapeDataString($pathPart)
            $resolved = [System.IO.Path]::GetFullPath((Join-Path $mdDir $decoded))
            if (-not (Test-Path -LiteralPath $resolved)) {
                Add-CheckError "Broken relative link in ${mdRel}:$($i + 1) -> '$rawTarget'"
            }
        }
    }
}

if ($Errors.Count -gt 0) {
    Write-Host "[OSS-HYGIENE FAIL] $($Errors.Count) issue(s) found:" -ForegroundColor Red
    foreach ($e in $Errors) {
        Write-Host "  - $e" -ForegroundColor Red
    }
    exit 1
}

Write-Host "[OSS-HYGIENE PASS] Version v$CargoVersion aligned | $TotalRules unique built-in YAML rules | $($MarkdownFiles.Count) public docs link-checked | 0 host path leaks." -ForegroundColor Green
exit 0
