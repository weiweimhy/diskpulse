<#
.SYNOPSIS
    DiskPulse V1.0 发布前代码审查台账与闭环状态机确定性校验脚本。

.DESCRIPTION
    供 roadmap-runner 阶段验收命令（review / fix / re-review / release-gate）调用：
    - review       : 校验台账格式、目标审查域已完成标记，以及审查阶段未越界改动 docs/ 之外的业务源码。
    - fix          : 校验台账格式与严重度/状态合法性（禁止将 P0 / P1-核心 标为 WONTFIX 或 DEFERRED）。
    - re-review    : 校验不存在未复验的 FIXED 条目；若仍有 OPEN 的 P0 / P1-核心，校验 Roadmap.md 已在 R1.GATE 前插入下一轮修复与复审阶段（或触发最大轮次阻塞）。
    - release-gate : 校验全部 5 域已完成、OPEN/FIXED 的 P0=0 且 P1-核心=0、无未复验 FIXED 项，且台账总判定为 RELEASE_READY。
#>

[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [ValidateSet('review', 'fix', 're-review', 'release-gate')]
    [string]$Mode,

    [string]$Domain = '',

    [string]$LedgerPath = 'docs/V1.0-发布审查台账.md',

    [string]$RoadmapPath = 'docs/Roadmap.md',

    [switch]$SkipGitScopeCheck
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$repoRoot = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path

function Resolve-RepoFile {
    param([string]$InputPath)
    if ([System.IO.Path]::IsPathRooted($InputPath)) {
        return $InputPath
    }
    return (Join-Path $repoRoot $InputPath)
}

function Clean-Cell {
    param([string]$Value)
    $trimmed = $Value.Trim()
    if ($trimmed.Length -ge 2 -and $trimmed.StartsWith('`') -and $trimmed.EndsWith('`')) {
        $trimmed = $trimmed.Substring(1, $trimmed.Length - 2).Trim()
    }
    return $trimmed
}

function Split-MarkdownRow {
    param([string]$Line)
    $trimmed = $Line.Trim()
    if (-not ($trimmed.StartsWith('|') -and $trimmed.EndsWith('|'))) {
        return $null
    }
    $inner = $trimmed.Substring(1, $trimmed.Length - 2)
    $cells = [System.Collections.Generic.List[string]]::new()
    $sb = [System.Text.StringBuilder]::new()
    $escaped = $false
    for ($i = 0; $i -lt $inner.Length; $i++) {
        $ch = $inner[$i]
        if ($escaped) {
            [void]$sb.Append($ch)
            $escaped = $false
            continue
        }
        if ($ch -eq '\' -and ($i + 1) -lt $inner.Length -and $inner[$i + 1] -eq '|') {
            $escaped = $true
            continue
        }
        if ($ch -eq '|') {
            $cells.Add($sb.ToString())
            [void]$sb.Clear()
            continue
        }
        [void]$sb.Append($ch)
    }
    $cells.Add($sb.ToString())
    return $cells.ToArray()
}

function Is-SeparatorRow {
    param([string[]]$Cells)
    if ($null -eq $Cells -or $Cells.Count -eq 0) { return $false }
    foreach ($cell in $Cells) {
        if ($cell.Trim() -notmatch '^:?-{3,}:?$') {
            return $false
        }
    }
    return $true
}

$errors = [System.Collections.Generic.List[string]]::new()
$resolvedLedger = Resolve-RepoFile $LedgerPath
$resolvedRoadmap = Resolve-RepoFile $RoadmapPath

if (-not (Test-Path -LiteralPath $resolvedLedger -PathType Leaf)) {
    Write-Error "[REVIEW-GATE FAIL] 审查台账文件不存在：$resolvedLedger"
    exit 1
}

$ledgerLines = [System.IO.File]::ReadAllLines($resolvedLedger, [System.Text.UTF8Encoding]::new($false))
$ledgerText = $ledgerLines -join "`n"

# 1. 解析头部总判定
$validVerdicts = @('IN_PROGRESS', 'NEEDS_NEXT_ROUND', 'PENDING_RELEASE_GATE', 'RELEASE_READY', 'ESCALATED_TO_HUMAN')
$verdict = ''
$verdictMatch = [regex]::Match($ledgerText, '(?m)^>\s*\*\*总判定\*\*[：:]\s*`?([A-Z_]+)`?')
if (-not $verdictMatch.Success) {
    $errors.Add("台账头部缺少 `> **总判定**：\`...\`` 声明。")
} else {
    $verdict = $verdictMatch.Groups[1].Value.Trim()
    if ($verdict -notin $validVerdicts) {
        $errors.Add("台账头部总判定值无效：'$verdict'（合法值：$($validVerdicts -join ', ')）。")
    }
}

# 2. 解析 Section 二（Round 1 分域审查进度）与 Section 四（缺陷明细台账）
$expectedDomains = @('R1.1', 'R1.2', 'R1.3', 'R1.4', 'R1.5')
$domainStatuses = @{}
$findings = [System.Collections.Generic.List[pscustomobject]]::new()
$seenIds = @{}

$validSeverities = @('P0', 'P1-核心', 'P1-边缘', 'P2', 'P3')
$validStatuses = @('OPEN', 'FIXED', 'VERIFIED', 'WONTFIX', 'DEFERRED')

$section = ''
$inTableHeaderPassed = $false

for ($idx = 0; $idx -lt $ledgerLines.Length; $idx++) {
    $lineNo = $idx + 1
    $line = $ledgerLines[$idx]

    if ($line -match '^##\s+二、') {
        $section = 'domains'
        $inTableHeaderPassed = $false
        continue
    } elseif ($line -match '^##\s+四、') {
        $section = 'findings'
        $inTableHeaderPassed = $false
        continue
    } elseif ($line -match '^##\s+') {
        $section = ''
        $inTableHeaderPassed = $false
        continue
    }

    if ($section -eq '') { continue }
    $trimmed = $line.Trim()
    if (-not $trimmed.StartsWith('|')) { continue }

    $cells = Split-MarkdownRow $trimmed
    if ($null -eq $cells) {
        $errors.Add("第 $lineNo 行 Markdown 表格格式不完整（未以 `|` 闭合）。")
        continue
    }

    if (-not $inTableHeaderPassed) {
        if (Is-SeparatorRow $cells) {
            $inTableHeaderPassed = $true
        }
        continue
    }

    if (Is-SeparatorRow $cells) { continue }

    if ($section -eq 'domains') {
        if ($cells.Count -lt 4) {
            $errors.Add("第 $lineNo 行分域进度表列数不足（期望 ≥ 4 列，实际 $($cells.Count) 列）。")
            continue
        }
        $domId = Clean-Cell $cells[0]
        $domStatus = Clean-Cell $cells[3]
        if ($domId -in $expectedDomains) {
            $domainStatuses[$domId] = $domStatus
        }
    } elseif ($section -eq 'findings') {
        if ($cells.Count -ne 9) {
            $errors.Add("第 $lineNo 行缺陷明细表列数必须为 9 列（实际 $($cells.Count) 列）：$trimmed")
            continue
        }
        $id = Clean-Cell $cells[0]
        $round = Clean-Cell $cells[1]
        $dom = Clean-Cell $cells[2]
        $dim = Clean-Cell $cells[3]
        $sev = Clean-Cell $cells[4]
        $st = Clean-Cell $cells[5]
        $loc = Clean-Cell $cells[6]
        $summary = Clean-Cell $cells[7]
        $fixNote = Clean-Cell $cells[8]

        if ($id -notmatch '^REV-R\d+-\d{3}$') {
            $errors.Add("第 $lineNo 行缺陷 ID '$id' 不符合格式 `REV-R<轮次>-<3位序号>`（如 REV-R1-001）。")
        } elseif ($seenIds.ContainsKey($id)) {
            $errors.Add("第 $lineNo 行缺陷 ID '$id' 与第 $($seenIds[$id]) 行重复。")
        } else {
            $seenIds[$id] = $lineNo
        }

        if ($round -notmatch '^R\d+$') {
            $errors.Add("第 $lineNo 行轮次 '$round' 无效（应如 R1、R2）。")
        }
        if ($dom -notmatch '^(R1\.[1-5]|跨端|全局)$') {
            $errors.Add("第 $lineNo 行域 '$dom' 无效（应为 R1.1–R1.5、跨端 或 全局）。")
        }
        if ($dim -notmatch 'D[1-8]') {
            $errors.Add("第 $lineNo 行审查维度 '$dim' 至少需包含一个有效维度编号 D1–D8。")
        }
        if ($sev -notin $validSeverities) {
            $errors.Add("第 $lineNo 行严重度 '$sev' 无效（仅允许：$($validSeverities -join ', ')）。")
        }
        if ($st -notin $validStatuses) {
            $errors.Add("第 $lineNo 行状态 '$st' 无效（仅允许：$($validStatuses -join ', ')）。")
        }
        if ([string]::IsNullOrWhiteSpace($loc)) {
            $errors.Add("第 $lineNo 行缺少文件与行号证据。")
        }
        if ([string]::IsNullOrWhiteSpace($summary)) {
            $errors.Add("第 $lineNo 行缺少问题摘要。")
        }
        if (($sev -eq 'P0' -or $sev -eq 'P1-核心') -and ($st -eq 'WONTFIX' -or $st -eq 'DEFERRED')) {
            $errors.Add("第 $lineNo 行违规：$id 为 '$sev' 阻断级缺陷，严禁设为 '$st'。")
        }

        $findings.Add([pscustomobject]@{
            Line     = $lineNo
            Id       = $id
            Round    = $round
            Domain   = $dom
            Dim      = $dim
            Severity = $sev
            Status   = $st
            Location = $loc
            Summary  = $summary
            FixNote  = $fixNote
        })
    }
}

foreach ($d in $expectedDomains) {
    if (-not $domainStatuses.ContainsKey($d)) {
        $errors.Add("台账「二、Round 1 分域审查进度」缺少阶段行：$d。")
    }
}

# 3. 统计各状态计数
$openP0 = @($findings | Where-Object { $_.Severity -eq 'P0' -and $_.Status -eq 'OPEN' }).Count
$openP1Core = @($findings | Where-Object { $_.Severity -eq 'P1-核心' -and $_.Status -eq 'OPEN' }).Count
$fixedP0 = @($findings | Where-Object { $_.Severity -eq 'P0' -and $_.Status -eq 'FIXED' }).Count
$fixedP1Core = @($findings | Where-Object { $_.Severity -eq 'P1-核心' -and $_.Status -eq 'FIXED' }).Count
$fixedAll = @($findings | Where-Object { $_.Status -eq 'FIXED' }).Count
$verifiedAll = @($findings | Where-Object { $_.Status -eq 'VERIFIED' }).Count
$totalFindings = $findings.Count

# 4. 按模式执行专项门禁
switch ($Mode) {
    'review' {
        if ($Domain -notin $expectedDomains) {
            $errors.Add("-Mode review 必须传入合法的 -Domain（$($expectedDomains -join ', ')），实际传入：'$Domain'。")
        } else {
            if ($domainStatuses.ContainsKey($Domain) -and $domainStatuses[$Domain] -ne '已完成') {
                $errors.Add("审查域 '$Domain' 在台账中的状态仍为 '$($domainStatuses[$Domain])'，完成审查后必须更新为 '已完成'。")
            }
        }

        if (-not $SkipGitScopeCheck) {
            $gitOut = & git -C $repoRoot status --porcelain --untracked-files=all 2>&1
            if ($LASTEXITCODE -ne 0) {
                $errors.Add("无法执行 git status 校验审查阶段只读边界：$gitOut")
            } else {
                foreach ($entry in $gitOut) {
                    if ([string]::IsNullOrWhiteSpace($entry)) { continue }
                    $pathPart = $entry.Substring(3).Trim()
                    if ($pathPart -match ' -> ') {
                        $pathPart = ($pathPart -split ' -> ')[-1].Trim()
                    }
                    $pathPart = $pathPart.Trim('"').Replace('\', '/')
                    if (-not $pathPart.StartsWith('docs/')) {
                        $errors.Add("审查阶段（-Mode review）严禁修改业务源码，检测到越界改动：$pathPart")
                    }
                }
            }
        }
    }

    'fix' {
        # 已完成基础 Schema 与违规豁免校验；无额外阻断
    }

    're-review' {
        foreach ($d in $expectedDomains) {
            if ($domainStatuses.ContainsKey($d) -and $domainStatuses[$d] -ne '已完成') {
                $errors.Add("进入复审前，Round 1 分域 '$d' 必须为 '已完成'（当前：'$($domainStatuses[$d])'）。")
            }
        }
        if ($fixedAll -gt 0) {
            $unverifiedIds = ($findings | Where-Object { $_.Status -eq 'FIXED' } | ForEach-Object { $_.Id }) -join ', '
            $errors.Add("复审阶段必须将所有 FIXED 项独立核验为 VERIFIED 或打回 OPEN，当前仍有 $fixedAll 项未核验：$unverifiedIds")
        }

        if (-not (Test-Path -LiteralPath $resolvedRoadmap -PathType Leaf)) {
            $errors.Add("未找到 Roadmap 文件以校验闭环队列：$resolvedRoadmap")
        } else {
            $rmLines = [System.IO.File]::ReadAllLines($resolvedRoadmap, [System.Text.UTF8Encoding]::new($false))
            $pendingR1BeforeGate = [System.Collections.Generic.List[string]]::new()
            $blockedR1 = [System.Collections.Generic.List[string]]::new()
            $seenGate = $false
            foreach ($rmLine in $rmLines) {
                if ($rmLine -match '^\s*-\s+\[ \]\s+\*\*R1\.GATE\*\*') {
                    $seenGate = $true
                    continue
                }
                if ($rmLine -match '^\s*-\s+\[!\]\s+\*\*(R1\.[A-Za-z0-9_.-]+)\*\*') {
                    $blockedR1.Add($Matches[1])
                    continue
                }
                if (-not $seenGate -and $rmLine -match '^\s*-\s+\[ \]\s+\*\*(R1\.[A-Za-z0-9_.-]+)\*\*') {
                    $pendingR1BeforeGate.Add($Matches[1])
                }
            }

            $openBlockers = $openP0 + $openP1Core
            if ($openBlockers -gt 0) {
                if ($blockedR1.Count -eq 0 -and $pendingR1BeforeGate.Count -eq 0) {
                    $errors.Add("台账仍有未清零阻断项（OPEN P0=$openP0, P1-核心=$openP1Core），但 Roadmap.md 的 R1.GATE 之前未插入下一轮修复与复审阶段，也未触发阻塞停机。")
                }
                if ($verdict -notin @('NEEDS_NEXT_ROUND', 'ESCALATED_TO_HUMAN')) {
                    $errors.Add("台账仍有未清零阻断项，总判定应为 'NEEDS_NEXT_ROUND' 或 'ESCALATED_TO_HUMAN'（当前：'$verdict'）。")
                }
            } else {
                if ($verdict -notin @('PENDING_RELEASE_GATE', 'RELEASE_READY')) {
                    $errors.Add("OPEN P0 与 P1-核心均已清零，复审后总判定应更新为 'PENDING_RELEASE_GATE'（或 'RELEASE_READY'），当前：'$verdict'。")
                }
            }
        }
    }

    'release-gate' {
        foreach ($d in $expectedDomains) {
            if ($domainStatuses.ContainsKey($d) -and $domainStatuses[$d] -ne '已完成') {
                $errors.Add("发布门禁不通过：Round 1 分域 '$d' 尚未完成（当前：'$($domainStatuses[$d])'）。")
            }
        }
        if ($openP0 -gt 0 -or $fixedP0 -gt 0) {
            $errors.Add("发布门禁不通过：P0 缺陷未清零（OPEN=$openP0, FIXED未复验=$fixedP0）。")
        }
        if ($openP1Core -gt 0 -or $fixedP1Core -gt 0) {
            $errors.Add("发布门禁不通过：P1-核心 缺陷未清零（OPEN=$openP1Core, FIXED未复验=$fixedP1Core）。")
        }
        if ($fixedAll -gt 0) {
            $errors.Add("发布门禁不通过：仍有 $fixedAll 项 FIXED 状态缺陷未经独立复审关闭。")
        }
        if ($verdict -ne 'RELEASE_READY') {
            $errors.Add("发布门禁不通过：台账总判定必须为 'RELEASE_READY'（当前：'$verdict'）。")
        }
    }
}

if ($errors.Count -gt 0) {
    Write-Host "[REVIEW-GATE FAIL] Mode=$Mode | Verdict=$verdict | Total=$totalFindings | OPEN(P0=$openP0, P1-核心=$openP1Core) | FIXED=$fixedAll" -ForegroundColor Red
    foreach ($err in $errors) {
        Write-Host "  - $err" -ForegroundColor Red
    }
    exit 1
}

Write-Host "[REVIEW-GATE PASS] Mode=$Mode | Verdict=$verdict | Total=$totalFindings | OPEN(P0=$openP0, P1-核心=$openP1Core) | FIXED=$fixedAll | VERIFIED=$verifiedAll" -ForegroundColor Green
exit 0
