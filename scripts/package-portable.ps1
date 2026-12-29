<#
.SYNOPSIS
    Build and package the DiskPulse Windows x64 green portable distribution.
.DESCRIPTION
    1. Verifies version consistency across Cargo.toml, apps/desktop/package.json, and tauri.conf.json.
    2. Builds the frontend (Vite), desktop shell (Tauri v2 --no-bundle), on-demand Helper, optional Sentinel Service, and headless CLI (Cargo release).
    3. Audits diskpulse.exe, diskpulse-cli.exe, and DiskPulseSvc.exe embedded PE RT_MANIFEST resources to enforce normal-privilege asInvoker + uiAccess="false" (never requireAdministrator or highestAvailable).
    4. Enforces ReparsePoint (symlink/junction) rejection and root-containment checks across all source inputs, staging cleanup, and SHA256SUMS.txt generation.
    5. Assembles dist/portable/DiskPulse-v<Version>-win64-portable/ with binaries, rules/, data/, docs, and SHA256SUMS.txt.
    6. Compresses the portable ZIP archive and generates its .sha256 sidecar.
.EXAMPLE
    pwsh -File scripts/package-portable.ps1
.EXAMPLE
    pwsh -File scripts/package-portable.ps1 -SkipBuild
#>
[CmdletBinding()]
param(
    [string]$Version = "",
    [string]$OutputDir = "dist\portable",
    [switch]$SkipBuild,
    [switch]$CleanStaging,
    [switch]$LoadFunctionsOnly
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$RepoRoot = [System.IO.Path]::GetFullPath((Join-Path $PSScriptRoot ".."))
$Utf8NoBom = [System.Text.UTF8Encoding]::new($false)

function Invoke-Checked {
    param(
        [Parameter(Mandatory = $true)][string]$FilePath,
        [Parameter(Mandatory = $true)][string[]]$Arguments,
        [string]$WorkingDirectory = $RepoRoot
    )
    Write-Host ">> $FilePath $($Arguments -join ' ')" -ForegroundColor Cyan
    Push-Location $WorkingDirectory
    try {
        & $FilePath @Arguments
        if ($LASTEXITCODE -ne 0) {
            throw "Command failed with exit code ${LASTEXITCODE}: $FilePath $($Arguments -join ' ')"
        }
    }
    finally {
        Pop-Location
    }
}

function Get-WorkspaceVersion {
    $cargoToml = Get-Content -LiteralPath (Join-Path $RepoRoot "Cargo.toml") -Raw -Encoding UTF8
    $match = [regex]::Match($cargoToml, '(?ms)^\[workspace\.package\]\s*(?:(?!^\[).)*?^\s*version\s*=\s*"([^"]+)"')
    if (-not $match.Success) {
        throw "Failed to parse [workspace.package].version from Cargo.toml"
    }
    return $match.Groups[1].Value.Trim()
}

function Assert-VersionsAligned {
    param([string]$RequestedVersion)

    $cargoVersion = Get-WorkspaceVersion
    $pkgJson = Get-Content -LiteralPath (Join-Path $RepoRoot "apps\desktop\package.json") -Raw -Encoding UTF8 | ConvertFrom-Json
    $tauriConf = Get-Content -LiteralPath (Join-Path $RepoRoot "apps\desktop\src-tauri\tauri.conf.json") -Raw -Encoding UTF8 | ConvertFrom-Json

    $pkgVersion = [string]$pkgJson.version
    $tauriVersion = [string]$tauriConf.version

    if ($cargoVersion -ne $pkgVersion -or $cargoVersion -ne $tauriVersion) {
        throw "Version mismatch detected: Cargo.toml=$cargoVersion, package.json=$pkgVersion, tauri.conf.json=$tauriVersion"
    }
    if (-not [string]::IsNullOrWhiteSpace($RequestedVersion) -and $RequestedVersion -ne $cargoVersion) {
        throw "Requested -Version '$RequestedVersion' does not match workspace version '$cargoVersion'"
    }

    return $cargoVersion
}

function Ensure-PeManifestReaderType {
    if ("DiskPulse.PeManifestReader" -as [type]) {
        return
    }
    Add-Type -TypeDefinition @'
using System;
using System.Collections.Generic;
using System.Runtime.InteropServices;

namespace DiskPulse
{
    public sealed class PeManifestEntry
    {
        public string ResourceId { get; set; }
        public bool IsCreateProcessManifest { get; set; }
        public byte[] RawBytes { get; set; }
    }

    public static class PeManifestReader
    {
        private const uint LOAD_LIBRARY_AS_DATAFILE = 0x00000002;
        private const uint LOAD_LIBRARY_AS_IMAGE_RESOURCE = 0x00000020;
        private const int ERROR_RESOURCE_TYPE_NOT_FOUND = 1813;
        private const int ERROR_RESOURCE_NAME_NOT_FOUND = 1814;
        private static readonly IntPtr RT_MANIFEST = new IntPtr(24);

        private delegate bool EnumResNameProc(IntPtr hModule, IntPtr lpszType, IntPtr lpszName, IntPtr lParam);

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern IntPtr LoadLibraryExW(string lpLibFileName, IntPtr hFile, uint dwFlags);

        [DllImport("kernel32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool FreeLibrary(IntPtr hModule);

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool EnumResourceNamesW(IntPtr hModule, IntPtr lpszType, EnumResNameProc lpEnumFunc, IntPtr lParam);

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern IntPtr FindResourceW(IntPtr hModule, IntPtr lpName, IntPtr lpType);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern IntPtr LoadResource(IntPtr hModule, IntPtr hResInfo);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern uint SizeofResource(IntPtr hModule, IntPtr hResInfo);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern IntPtr LockResource(IntPtr hResData);

        private static bool IsIntResource(IntPtr ptr)
        {
            return ((ulong)ptr.ToInt64() >> 16) == 0;
        }

        public static PeManifestEntry[] ReadEmbeddedManifests(string exePath)
        {
            IntPtr hModule = LoadLibraryExW(
                exePath,
                IntPtr.Zero,
                LOAD_LIBRARY_AS_DATAFILE | LOAD_LIBRARY_AS_IMAGE_RESOURCE
            );
            if (hModule == IntPtr.Zero)
            {
                int err = Marshal.GetLastWin32Error();
                throw new InvalidOperationException(
                    "LoadLibraryExW failed for '" + exePath + "' (Win32 error " + err + ")"
                );
            }

            try
            {
                var results = new List<PeManifestEntry>();
                Exception callbackError = null;

                EnumResNameProc cb = (IntPtr mod, IntPtr type, IntPtr name, IntPtr lParam) =>
                {
                    try
                    {
                        IntPtr hRes = FindResourceW(mod, name, RT_MANIFEST);
                        if (hRes == IntPtr.Zero)
                        {
                            throw new InvalidOperationException(
                                "FindResourceW failed while reading RT_MANIFEST (Win32 error " + Marshal.GetLastWin32Error() + ")"
                            );
                        }
                        uint size = SizeofResource(mod, hRes);
                        if (size == 0)
                        {
                            throw new InvalidOperationException("Embedded RT_MANIFEST resource is empty (0 bytes)");
                        }
                        IntPtr hData = LoadResource(mod, hRes);
                        if (hData == IntPtr.Zero)
                        {
                            throw new InvalidOperationException(
                                "LoadResource failed for RT_MANIFEST (Win32 error " + Marshal.GetLastWin32Error() + ")"
                            );
                        }
                        IntPtr pBytes = LockResource(hData);
                        if (pBytes == IntPtr.Zero)
                        {
                            throw new InvalidOperationException("LockResource returned null for RT_MANIFEST");
                        }
                        byte[] buf = new byte[size];
                        Marshal.Copy(pBytes, buf, 0, (int)size);

                        bool isInt = IsIntResource(name);
                        string idLabel = isInt
                            ? ("#" + ((uint)name.ToInt64()).ToString())
                            : (Marshal.PtrToStringUni(name) ?? "");
                        bool isCreateProcess = isInt && ((uint)name.ToInt64() == 1U);

                        results.Add(new PeManifestEntry
                        {
                            ResourceId = idLabel,
                            IsCreateProcessManifest = isCreateProcess,
                            RawBytes = buf
                        });
                        return true;
                    }
                    catch (Exception ex)
                    {
                        callbackError = ex;
                        return false;
                    }
                };

                bool ok = EnumResourceNamesW(hModule, RT_MANIFEST, cb, IntPtr.Zero);
                if (callbackError != null)
                {
                    throw callbackError;
                }
                if (!ok)
                {
                    int err = Marshal.GetLastWin32Error();
                    if (err != ERROR_RESOURCE_TYPE_NOT_FOUND && err != ERROR_RESOURCE_NAME_NOT_FOUND)
                    {
                        throw new InvalidOperationException(
                            "EnumResourceNamesW(RT_MANIFEST) failed for '" + exePath + "' (Win32 error " + err + ")"
                        );
                    }
                }

                return results.ToArray();
            }
            finally
            {
                FreeLibrary(hModule);
            }
        }
    }
}
'@
}

function Assert-NotReparsePoint {
    param(
        [Parameter(Mandatory = $true)][string]$Path
    )
    $item = Get-Item -LiteralPath $Path -Force -ErrorAction SilentlyContinue
    if ($null -eq $item) {
        return
    }
    $isReparse = (($item.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0)
    $linkTypeProp = $item.PSObject.Properties["LinkType"]
    $linkTypeVal = if ($null -ne $linkTypeProp) { [string]$linkTypeProp.Value } else { "" }
    # Note: Cargo on Windows creates NTFS HardLinks between target/release/deps/*.exe and
    # target/release/*.exe; HardLinks are NOT ReparsePoints. Reject all ReparsePoints
    # (SymbolicLink, Junction, mount points, etc.).
    $isSymbolicOrJunction = ($linkTypeVal -in @("SymbolicLink", "Junction"))
    if ($isReparse -or $isSymbolicOrJunction) {
        $kind = if (-not [string]::IsNullOrWhiteSpace($linkTypeVal)) { $linkTypeVal } else { "ReparsePoint" }
        throw "SECURITY VIOLATION: ReparsePoint ($kind) detected and rejected: $Path"
    }
}

function Assert-PathInsideRoot {
    param(
        [Parameter(Mandatory = $true)][string]$Path,
        [Parameter(Mandatory = $true)][string]$AllowedRoot
    )
    $rootFull = [System.IO.Path]::GetFullPath($AllowedRoot).TrimEnd('\', '/')
    $targetFull = [System.IO.Path]::GetFullPath($Path).TrimEnd('\', '/')
    $isEqual = $targetFull.Equals($rootFull, [System.StringComparison]::OrdinalIgnoreCase)
    $isChild = $targetFull.StartsWith($rootFull + "\", [System.StringComparison]::OrdinalIgnoreCase)
    if (-not $isEqual -and -not $isChild) {
        throw "SECURITY VIOLATION: path '$targetFull' escapes allowed root '$rootFull'!"
    }
}

function Assert-SafeSourcePath {
    param(
        [Parameter(Mandatory = $true)][string]$Path,
        [Parameter(Mandatory = $true)][string]$AllowedRoot,
        [switch]$AllowDirectory
    )
    Assert-PathInsideRoot -Path $Path -AllowedRoot $AllowedRoot

    $rootFull = [System.IO.Path]::GetFullPath($AllowedRoot).TrimEnd('\', '/')
    $targetFull = [System.IO.Path]::GetFullPath($Path).TrimEnd('\', '/')

    Assert-NotReparsePoint -Path $rootFull
    if (-not $targetFull.Equals($rootFull, [System.StringComparison]::OrdinalIgnoreCase)) {
        $rel = $targetFull.Substring($rootFull.Length + 1)
        $cursor = $rootFull
        foreach ($segment in ($rel -split '[\\/]+')) {
            if ([string]::IsNullOrEmpty($segment)) { continue }
            $cursor = Join-Path $cursor $segment
            Assert-NotReparsePoint -Path $cursor
        }
    }

    Assert-NotReparsePoint -Path $targetFull
    if (-not (Test-Path -LiteralPath $targetFull)) {
        throw "Required path not found: $targetFull"
    }

    if ($AllowDirectory) {
        if (-not (Test-Path -LiteralPath $targetFull -PathType Container)) {
            throw "Expected directory but found non-directory: $targetFull"
        }
    } else {
        if (-not (Test-Path -LiteralPath $targetFull -PathType Leaf)) {
            throw "Expected regular file but found non-file: $targetFull"
        }
    }
}

function Assert-TreeNoReparsePoints {
    param(
        [Parameter(Mandatory = $true)][string]$RootPath
    )
    $rootItem = Get-Item -LiteralPath $RootPath -Force -ErrorAction SilentlyContinue
    if ($null -eq $rootItem) {
        return
    }
    Assert-NotReparsePoint -Path $RootPath
    if (-not $rootItem.PSIsContainer) {
        return
    }

    $queue = New-Object 'System.Collections.Generic.Queue[string]'
    $queue.Enqueue($rootItem.FullName)
    while ($queue.Count -gt 0) {
        $currentDir = $queue.Dequeue()
        # Non-recursive enumeration guarantees we inspect & reject any ReparsePoint directory
        # BEFORE ever descending into its target.
        $children = @(Get-ChildItem -LiteralPath $currentDir -Force)
        foreach ($child in $children) {
            Assert-NotReparsePoint -Path $child.FullName
            if ($child.PSIsContainer) {
                $queue.Enqueue($child.FullName)
            }
        }
    }
}

function Assert-PeEmbeddedAsInvokerManifest {
    param(
        [Parameter(Mandatory = $true)][string]$ExePath
    )
    Assert-NotReparsePoint -Path $ExePath
    if (-not (Test-Path -LiteralPath $ExePath -PathType Leaf)) {
        throw "Expected PE executable not found for manifest audit: $ExePath"
    }
    Ensure-PeManifestReaderType

    $exeName = [System.IO.Path]::GetFileName($ExePath)
    $entries = [DiskPulse.PeManifestReader]::ReadEmbeddedManifests($ExePath)
    if ($null -eq $entries -or $entries.Length -eq 0) {
        throw "SECURITY VIOLATION: $exeName has no embedded PE RT_MANIFEST (Type 24) resource! Raw .rdata strings are NOT accepted."
    }

    $hasValidCreateProcessAsInvoker = $false
    foreach ($entry in $entries) {
        $xmlDoc = New-Object System.Xml.XmlDocument
        $xmlDoc.XmlResolver = $null
        $readerSettings = New-Object System.Xml.XmlReaderSettings
        $readerSettings.DtdProcessing = [System.Xml.DtdProcessing]::Prohibit
        $readerSettings.XmlResolver = $null
        $ms = New-Object System.IO.MemoryStream(,$entry.RawBytes)
        try {
            $reader = [System.Xml.XmlReader]::Create($ms, $readerSettings)
            try {
                $xmlDoc.Load($reader)
            }
            finally {
                $reader.Dispose()
            }
        }
        catch {
            throw "SECURITY VIOLATION: $exeName embedded PE RT_MANIFEST ($($entry.ResourceId)) failed strict XML parsing: $($_.Exception.Message)"
        }
        finally {
            $ms.Dispose()
        }

        $rootNode = $xmlDoc.DocumentElement
        if ($null -eq $rootNode -or $rootNode.LocalName -cne "assembly" -or $rootNode.NamespaceURI -cnotmatch '^urn:schemas-microsoft-com:asm\.v1$') {
            throw "SECURITY VIOLATION: $exeName embedded PE RT_MANIFEST ($($entry.ResourceId)) has invalid root element (expected urn:schemas-microsoft-com:asm.v1 <assembly>)."
        }

        $allLevelNodes = $xmlDoc.SelectNodes("//*[local-name()='requestedExecutionLevel']")
        $trustLevelNodes = $xmlDoc.SelectNodes("/*[local-name()='assembly']/*[local-name()='trustInfo']/*[local-name()='security']/*[local-name()='requestedPrivileges']/*[local-name()='requestedExecutionLevel']")

        if ($null -eq $allLevelNodes -or $allLevelNodes.Count -ne 1 -or $null -eq $trustLevelNodes -or $trustLevelNodes.Count -ne 1) {
            $foundCount = if ($null -eq $allLevelNodes) { 0 } else { $allLevelNodes.Count }
            throw "SECURITY VIOLATION: $exeName embedded PE RT_MANIFEST ($($entry.ResourceId)) must declare exactly one <requestedExecutionLevel> under <trustInfo>/<security>/<requestedPrivileges> (found $foundCount)."
        }

        $levelNode = $trustLevelNodes.Item(0)
        $levelAttr = $levelNode.Attributes["level"]
        $uiAccessAttr = $levelNode.Attributes["uiAccess"]

        $levelVal = if ($null -ne $levelAttr) { [string]$levelAttr.Value } else { "" }
        $uiAccessVal = if ($null -ne $uiAccessAttr) { [string]$uiAccessAttr.Value } else { "" }

        if ($levelVal -cne "asInvoker") {
            throw "SECURITY VIOLATION: $exeName embedded PE RT_MANIFEST ($($entry.ResourceId)) declares requestedExecutionLevel level='$levelVal' (must strictly be 'asInvoker')!"
        }
        if ($uiAccessVal -cne "false") {
            throw "SECURITY VIOLATION: $exeName embedded PE RT_MANIFEST ($($entry.ResourceId)) declares requestedExecutionLevel uiAccess='$uiAccessVal' (must strictly be 'false')!"
        }

        if ($entry.IsCreateProcessManifest) {
            $hasValidCreateProcessAsInvoker = $true
        }
    }

    if (-not $hasValidCreateProcessAsInvoker) {
        throw "SECURITY VIOLATION: $exeName does not contain a valid CREATEPROCESS_MANIFEST_RESOURCE_ID (#1) RT_MANIFEST resource declaring level='asInvoker' uiAccess='false'!"
    }
}

function Assert-BinarySecurityInvariants {
    param(
        [Parameter(Mandatory = $true)][string]$DesktopExe,
        [Parameter(Mandatory = $true)][string]$HelperExe,
        [Parameter(Mandatory = $true)][string]$ServiceExe,
        [Parameter(Mandatory = $true)][string]$CliExe,
        [Parameter(Mandatory = $true)][string]$ExpectedVersion
    )

    $repoRootBackslash = $RepoRoot.TrimEnd('\', '/')
    $repoRootSlash = $repoRootBackslash.Replace('\', '/')
    $userProfileBackslash = if (-not [string]::IsNullOrWhiteSpace($env:USERPROFILE)) {
        $env:USERPROFILE.TrimEnd('\', '/')
    } else {
        ""
    }
    $userProfileSlash = $userProfileBackslash.Replace('\', '/')
    $devUserPathRegex = '(?i)[A-Za-z]:[\\/]Users[\\/](?!(?:Public|Default|Default User|All Users)[\\/])[^\\/:*?"<>|\r\n\x00-\x1f]+[\\/]'

    foreach ($exePath in @($DesktopExe, $HelperExe, $ServiceExe, $CliExe)) {
        Assert-NotReparsePoint -Path $exePath
        if (-not (Test-Path -LiteralPath $exePath -PathType Leaf)) {
            throw "Expected release binary not found: $exePath"
        }
        $bytes = [System.IO.File]::ReadAllBytes($exePath)
        if ($bytes.Length -lt 65536 -or $bytes[0] -ne 0x4D -or $bytes[1] -ne 0x5A) {
            throw "Invalid PE executable header or unexpectedly small binary: $exePath ($($bytes.Length) bytes)"
        }
        # Verify PE\0\0 signature and COFF Machine == AMD64 (0x8664).
        $peOffset = [System.BitConverter]::ToInt32($bytes, 0x3C)
        if ($peOffset -le 0 -or ($peOffset + 6) -gt $bytes.Length) {
            throw "Invalid PE e_lfanew header offset ($peOffset) in binary: $exePath"
        }
        if ($bytes[$peOffset] -ne 0x50 -or $bytes[$peOffset + 1] -ne 0x45 -or $bytes[$peOffset + 2] -ne 0x00 -or $bytes[$peOffset + 3] -ne 0x00) {
            throw "Invalid PE\\0\\0 signature in binary: $exePath"
        }
        $machine = [System.BitConverter]::ToUInt16($bytes, $peOffset + 4)
        if ($machine -ne 0x8664) {
            throw ("Unexpected COFF machine architecture 0x{0:X4} (expected 0x8664 AMD64) in binary: {1}" -f $machine, $exePath)
        }

        # P2-06: Verify each actual release PE binary embeds the exact aligned build version stamp
        # (prevents stale binaries from being silently packaged under `-SkipBuild`).
        $expectedStamp = "DISKPULSE_BUILD_VERSION=$ExpectedVersion"
        $utf8View = [System.Text.Encoding]::UTF8.GetString($bytes)
        if ($utf8View.IndexOf($expectedStamp, [System.StringComparison]::Ordinal) -lt 0) {
            throw "VERSION MISMATCH: release binary '$exePath' does not embed expected stamp '$expectedStamp' (rebuild required; do not mix stale binaries with -SkipBuild)!"
        }

        # Hygiene gate (REV-R1-047): ensure no local developer repo root or personal user paths
        # leaked into either UTF-8/ASCII or UTF-16LE views of release binaries.
        $views = @(
            $utf8View,
            [System.Text.Encoding]::Unicode.GetString($bytes)
        )
        foreach ($view in $views) {
            if ($view.IndexOf($repoRootBackslash, [System.StringComparison]::OrdinalIgnoreCase) -ge 0 -or
                $view.IndexOf($repoRootSlash, [System.StringComparison]::OrdinalIgnoreCase) -ge 0) {
                throw "HYGIENE VIOLATION: release binary '$exePath' embeds local repository path '$repoRootBackslash'!"
            }
            if (-not [string]::IsNullOrWhiteSpace($userProfileBackslash) -and (
                $view.IndexOf($userProfileBackslash, [System.StringComparison]::OrdinalIgnoreCase) -ge 0 -or
                $view.IndexOf($userProfileSlash, [System.StringComparison]::OrdinalIgnoreCase) -ge 0)) {
                throw "HYGIENE VIOLATION: release binary '$exePath' embeds developer USERPROFILE path!"
            }
            $userMatch = [regex]::Match($view, $devUserPathRegex)
            if ($userMatch.Success) {
                throw "HYGIENE VIOLATION: release binary '$exePath' embeds host personal path literal: $($userMatch.Value)"
            }
        }
    }

    # P1-5: Strictly parse real embedded PE RT_MANIFEST (Type 24 / Resource #1) XML via Win32
    # LoadLibraryExW(LOAD_LIBRARY_AS_DATAFILE) + EnumResourceNamesW for all three non-helper
    # executables: diskpulse.exe, diskpulse-cli.exe, and DiskPulseSvc.exe.
    foreach ($asInvokerExe in @($DesktopExe, $CliExe, $ServiceExe)) {
        Assert-PeEmbeddedAsInvokerManifest -ExePath $asInvokerExe
    }
}

if ($LoadFunctionsOnly) {
    return
}

$ResolvedVersion = Assert-VersionsAligned -RequestedVersion $Version
Write-Host "[DiskPulse] Verified aligned release version: v$ResolvedVersion" -ForegroundColor Green

if (-not $SkipBuild) {
    # Remap host-specific source/registry/profile prefixes out of release binaries so builds on
    # GitHub Actions (where CARGO_HOME defaults under %USERPROFILE%\.cargo) and contributor
    # machines never leak host paths into panic locations and always pass the hygiene audit.
    $sep = [string][char]0x1f
    $savedEncodedRustflags = $env:CARGO_ENCODED_RUSTFLAGS
    $savedRustflags = $env:RUSTFLAGS
    $hadEncodedRustflags = Test-Path Env:CARGO_ENCODED_RUSTFLAGS
    $hadRustflags = Test-Path Env:RUSTFLAGS
    $rustflagsList = New-Object System.Collections.Generic.List[string]
    if (-not [string]::IsNullOrEmpty($savedEncodedRustflags)) {
        foreach ($tok in $savedEncodedRustflags.Split([char]0x1f)) {
            if (-not [string]::IsNullOrEmpty($tok)) { $rustflagsList.Add($tok) }
        }
    } elseif (-not [string]::IsNullOrWhiteSpace($savedRustflags)) {
        foreach ($tok in ($savedRustflags -split '\s+')) {
            if (-not [string]::IsNullOrWhiteSpace($tok)) { $rustflagsList.Add($tok) }
        }
    }

    $cargoHomePath = if (-not [string]::IsNullOrWhiteSpace($env:CARGO_HOME)) {
        $env:CARGO_HOME.TrimEnd('\', '/')
    } elseif (-not [string]::IsNullOrWhiteSpace($env:USERPROFILE)) {
        (Join-Path $env:USERPROFILE ".cargo").TrimEnd('\', '/')
    } else {
        ""
    }
    $rustupHomePath = if (-not [string]::IsNullOrWhiteSpace($env:RUSTUP_HOME)) {
        $env:RUSTUP_HOME.TrimEnd('\', '/')
    } elseif (-not [string]::IsNullOrWhiteSpace($env:USERPROFILE)) {
        (Join-Path $env:USERPROFILE ".rustup").TrimEnd('\', '/')
    } else {
        ""
    }
    $remapPairs = @(
        @{ From = $(if (-not [string]::IsNullOrWhiteSpace($env:USERPROFILE)) { $env:USERPROFILE.TrimEnd('\', '/') } else { "" }); To = "/user" },
        @{ From = $cargoHomePath; To = "/cargo" },
        @{ From = $rustupHomePath; To = "/rustup" },
        @{ From = $RepoRoot.TrimEnd('\', '/'); To = "/diskpulse" }
    )
    foreach ($pair in $remapPairs) {
        if (-not [string]::IsNullOrWhiteSpace($pair.From)) {
            $rustflagsList.Add("--remap-path-prefix=$($pair.From)=$($pair.To)")
        }
    }

    try {
        Remove-Item Env:RUSTFLAGS -ErrorAction SilentlyContinue
        $env:CARGO_ENCODED_RUSTFLAGS = ($rustflagsList -join $sep)
        Invoke-Checked -FilePath "pnpm" -Arguments @("--dir", "apps/desktop", "tauri:build")
        Invoke-Checked -FilePath "cargo" -Arguments @("build", "--release", "-p", "diskpulse-helper", "--bin", "diskpulse-helper")
        Invoke-Checked -FilePath "cargo" -Arguments @("build", "--release", "-p", "diskpulse-service", "--bin", "DiskPulseSvc")
        Invoke-Checked -FilePath "cargo" -Arguments @("build", "--release", "-p", "diskpulse-cli", "--bin", "diskpulse-cli")
    }
    finally {
        if ($hadEncodedRustflags) {
            $env:CARGO_ENCODED_RUSTFLAGS = $savedEncodedRustflags
        } else {
            Remove-Item Env:CARGO_ENCODED_RUSTFLAGS -ErrorAction SilentlyContinue
        }
        if ($hadRustflags) {
            $env:RUSTFLAGS = $savedRustflags
        } else {
            Remove-Item Env:RUSTFLAGS -ErrorAction SilentlyContinue
        }
    }
}

$CargoTargetRoot = if (-not [string]::IsNullOrWhiteSpace($env:CARGO_TARGET_DIR)) {
    if ([System.IO.Path]::IsPathRooted($env:CARGO_TARGET_DIR)) {
        $env:CARGO_TARGET_DIR
    } else {
        Join-Path $RepoRoot $env:CARGO_TARGET_DIR
    }
} else {
    Join-Path $RepoRoot "target"
}
$ReleaseDir = Join-Path $CargoTargetRoot "release"
$DesktopExe = Join-Path $ReleaseDir "diskpulse.exe"
$HelperExe = Join-Path $ReleaseDir "diskpulse-helper.exe"
$ServiceExe = Join-Path $ReleaseDir "DiskPulseSvc.exe"
$CliExe = Join-Path $ReleaseDir "diskpulse-cli.exe"
foreach ($binPath in @($DesktopExe, $HelperExe, $ServiceExe, $CliExe)) {
    Assert-SafeSourcePath -Path $binPath -AllowedRoot $CargoTargetRoot
}
Assert-BinarySecurityInvariants -DesktopExe $DesktopExe -HelperExe $HelperExe -ServiceExe $ServiceExe -CliExe $CliExe -ExpectedVersion $ResolvedVersion
Write-Host "[DiskPulse] Binary PE (x64), embedded v$ResolvedVersion stamps, host-path hygiene & PE RT_MANIFEST asInvoker+uiAccess='false' audit (diskpulse.exe + diskpulse-cli.exe + DiskPulseSvc.exe) passed." -ForegroundColor Green

$ResolvedOutputDir = if ([System.IO.Path]::IsPathRooted($OutputDir)) {
    $OutputDir
} else {
    Join-Path $RepoRoot $OutputDir
}
if ($null -ne (Get-Item -LiteralPath $ResolvedOutputDir -Force -ErrorAction SilentlyContinue)) {
    Assert-NotReparsePoint -Path $ResolvedOutputDir
}

$PackageName = "DiskPulse-v$ResolvedVersion-win64-portable"
$StagingDir = Join-Path $ResolvedOutputDir $PackageName
$ZipPath = Join-Path $ResolvedOutputDir "$PackageName.zip"
$ZipShaPath = "$ZipPath.sha256"

# P1-6: Reject any symlink/junction inside staging or output artifacts BEFORE recursive deletion.
if ($null -ne (Get-Item -LiteralPath $StagingDir -Force -ErrorAction SilentlyContinue)) {
    Assert-TreeNoReparsePoints -RootPath $StagingDir
    Remove-Item -LiteralPath $StagingDir -Recurse -Force
}
if ($null -ne (Get-Item -LiteralPath $ZipPath -Force -ErrorAction SilentlyContinue)) {
    Assert-NotReparsePoint -Path $ZipPath
    Remove-Item -LiteralPath $ZipPath -Force
}
if ($null -ne (Get-Item -LiteralPath $ZipShaPath -Force -ErrorAction SilentlyContinue)) {
    Assert-NotReparsePoint -Path $ZipShaPath
    Remove-Item -LiteralPath $ZipShaPath -Force
}

New-Item -ItemType Directory -Path $StagingDir -Force | Out-Null
New-Item -ItemType Directory -Path (Join-Path $StagingDir "rules") -Force | Out-Null
New-Item -ItemType Directory -Path (Join-Path $StagingDir "data") -Force | Out-Null
New-Item -ItemType Directory -Path (Join-Path $StagingDir "skills\diskpulse-cli") -Force | Out-Null
Assert-TreeNoReparsePoints -RootPath $StagingDir

foreach ($pair in @(
    @{ Src = $DesktopExe; Dst = "diskpulse.exe" },
    @{ Src = $HelperExe; Dst = "diskpulse-helper.exe" },
    @{ Src = $ServiceExe; Dst = "DiskPulseSvc.exe" },
    @{ Src = $CliExe; Dst = "diskpulse-cli.exe" }
)) {
    Assert-SafeSourcePath -Path $pair.Src -AllowedRoot $CargoTargetRoot
    Copy-Item -LiteralPath $pair.Src -Destination (Join-Path $StagingDir $pair.Dst)
}

$RulesSrcDir = Join-Path $RepoRoot "rules"
Assert-SafeSourcePath -Path $RulesSrcDir -AllowedRoot $RepoRoot -AllowDirectory
Assert-TreeNoReparsePoints -RootPath $RulesSrcDir
$RuleFiles = @(Get-ChildItem -LiteralPath $RulesSrcDir -File -Force | Where-Object { $_.Extension -in @(".yaml", ".yml") } | Sort-Object Name)
$RequiredRules = @("ai.yaml", "browsers.yaml", "dev.yaml", "entertainment.yaml", "office.yaml", "social.yaml", "windows.yaml")
foreach ($req in $RequiredRules) {
    if (-not ($RuleFiles.Name -contains $req)) {
        throw "Required built-in rule file missing from rules/: $req"
    }
}
$UnexpectedRules = @($RuleFiles | Where-Object { $RequiredRules -notcontains $_.Name })
if ($UnexpectedRules.Count -gt 0) {
    $extraList = ($UnexpectedRules | ForEach-Object { $_.Name }) -join ", "
    throw "HYGIENE VIOLATION: unexpected non-builtin rule file(s) in rules/: $extraList"
}
$TotalBuiltinRuleCount = 0
foreach ($rf in $RuleFiles) {
    Assert-SafeSourcePath -Path $rf.FullName -AllowedRoot $RulesSrcDir
    $ruleLines = Get-Content -LiteralPath $rf.FullName -Encoding UTF8
    $TotalBuiltinRuleCount += @($ruleLines | Where-Object { $_ -match '^\s*-\s+id:\s*' }).Count
    Copy-Item -LiteralPath $rf.FullName -Destination (Join-Path $StagingDir "rules\$($rf.Name)")
}

foreach ($docName in @("LICENSE", "CHANGELOG.md")) {
    $docSrc = Join-Path $RepoRoot $docName
    Assert-SafeSourcePath -Path $docSrc -AllowedRoot $RepoRoot
    Copy-Item -LiteralPath $docSrc -Destination (Join-Path $StagingDir $docName)
}

$CliSkillSrc = Join-Path $RepoRoot "docs\skills\diskpulse-cli\SKILL.md"
Assert-SafeSourcePath -Path $CliSkillSrc -AllowedRoot $RepoRoot
Copy-Item -LiteralPath $CliSkillSrc -Destination (Join-Path $StagingDir "skills\diskpulse-cli\SKILL.md")

$PortableReadme = @"
DiskPulse v$ResolvedVersion (Windows x64 绿色便携版)
=====================================================

1. 快速启动
   - 将整个文件夹解压至任意可写目录（例如 D:\Tools\DiskPulse\）。
   - 双击运行 diskpulse.exe。主界面永远以普通用户权限（asInvoker）运行，默认不自动安装后台服务。

2. 权限分离、按需提权、可选哨兵与 Agent-Ready 无头 CLI
   - 按需模式（默认）：仅当点击「极速扫描」（读取 NTFS `$MFT 与 VSS 配额）或执行特权瘦身/搬家时，按需通过 UAC 拉起同级目录的 diskpulse-helper.exe；空闲 5 分钟自动退出。若取消 UAC，可切换为「普通模式扫描（免管理员权限）」。
   - V1.5 常驻哨兵（可选）：可在「设置 → 高级与自动化 → 后台监控」一键安装同级目录的 DiskPulseSvc.exe（仅安装/卸载触发单次 UAC）。启用后，UI 免 UAC 0 秒直连内存目录树、通过 NTFS USN Change Journal 实时追踪 10 分钟/1 小时净增长与暴涨联动治理建议（含 6h/24h/7d 冷却与路径静音），并支持最小化到系统托盘与每日静默基线快照；卸载时可选 --purge-config 彻底清理配置与运行态。哨兵服务永不自动删文件或运行定时清理。
   - Agent-Ready 无头命令行工具（diskpulse-cli.exe，Schema v2）：同级普通权限（asInvoker）可执行文件，专为外部 AI Agent（Claude Code / Codex / Antigravity / Cursor 等）与脚本自动化设计（配套 Skill 见 skills\diskpulse-cli\SKILL.md）：
     * 只读勘察与报告导出：summary / hotspots / tree / inspect（支持 64 路径批量取证与进程/服务/环境变量活跃锚点）/ large-files / software（含 Win32/Appx/Scoop/外置数据目录）/ snapshots（含 snapshots create）/ diff / quarantine list / preflight / report（支持 --format markdown|json|sarif|table 导出默认脱敏的“磁盘体检摘要卡”与 SARIF 2.1.0 报告；其余勘察命令均支持 --json / --compact-json / --format markdown|table / --redact-paths，连接哨兵时服务端硬锁定只读命令子集）。
     * 受控两阶段处置：plan（生成带黑名单/占用预检与 SHA-256 plan_hash 的标准计划，支持 --target-file 与 --older-than，仅开放可逆 quarantine / dehydrate，严禁直删） → 人工确认 → apply（默认 --dry-run，显式 --execute 必带 --confirm-plan-hash 并受 autopilot.lock 保护）；支持两阶段 Hash 确认的 quarantine purge / quarantine gc。
     * 定时与剧本：schedule list|show|validate|run 与 playbook list|validate|preview；可选普通权限用户级计划任务（\DiskPulse\Schedule-<id>）均为 Opt-in，未开启时零系统残留。

3. 内置规则库与工作台能力（v$ResolvedVersion CLI-First 与空间治理闭环）
   - rules\ 目录内置 7 份声明式 YAML 规则文件（ai / dev / office / social / entertainment / browsers / windows），覆盖 8 大正交场景域与 $TotalBuiltinRuleCount 条高价值规则，旧个人规则中的 ai_dev / im 分类平滑兼容。
   - 桌面端零内置 AI 客户端、零 API Key 托管，专注极速扫描、确定性规则定性与安全处置；右侧处置抽屉提供一键「复制脱敏诊断摘要」按钮，可直接将 %USERPROFILE% 脱敏结构信息与 diskpulse-cli inspect 命令交给任意外部 AI Agent 辅助诊断。
   - 「空间清理」首页提供空间健康条、会话诚实释放战果条、专项工具菜单以及哨兵态 USN 暴涨联动治理建议卡（含冷却/永久静音与自身操作自抑制）；「空间探索」支持「文件夹 / 按软件 / 大文件 / 重复文件 / 增长对比 / 休眠项目」六态切换：「按软件」支持「官方卸载并追踪残留」（卸载确认硬门禁 + 同厂商共享目录保护 + 仅走诚实隔离区）；「重复文件」通过 3 阶段流水线（0ms 体积分桶 + 同 FRN 硬链接跳过 → xxh3_64 局部哈希 → SHA-256 精确校验）发现副本，后端强制每组保留 >= 1 份验活主本且默认绝不自动硬链接合并。
   - 「安全箱与记录」保持 5 枚 KPI 一级导航（保护隔离区 / 目录搬家记录含白名单提权恢复迁回 / 迁移与默认位置 3 子视图 / 系统压缩记录一键幂等撤销 / 操作记录含「自治执行记录」子视图）；「设置」分为「基础设置」（外观与常规含桌面通知、清理与隔离、忽略列表）与「高级与自动化」（后台监控、定时与 CLI、个人规则、自定义剧本 <data_dir>\playbooks\*.yaml 封闭枚举零 Shell）共 7 分区。

4. 数据存储与换机说明
   - 默认优先写入本目录 .\data\（存放 diskpulse.db、config.json、个人规则 rules\ 与自定义剧本 playbooks\）。
   - 若解压在只读目录（如 Program Files），将静默回退至 %LOCALAPPDATA%\DiskPulse。
   - 不存储任何第三方 AI API Key，整个便携包可直接绿色拷贝换机。

5. SmartScreen / 杀毒软件误报说明与完整性自查
   - 诚实声明：当前免费开源绿色便携版尚未购买商业 EV 代码签名证书，且因按需助手（diskpulse-helper.exe）调用标准 Win32 API 读取 NTFS `$MFT 底层索引，Windows SmartScreen 或部分杀毒软件可能触发未签名/启发式拦截，属正常现象。
   - 推荐 3 步安全自查流程：
     (a) 校验文件哈希（在解压目录打开 PowerShell）：
         Get-FileHash .\diskpulse.exe, .\diskpulse-helper.exe, .\DiskPulseSvc.exe, .\diskpulse-cli.exe -Algorithm SHA256
         逐字对照同目录 SHA256SUMS.txt（及压缩包旁 .zip.sha256）中的 SHA-256 摘要，确认文件未经篡改。
     (b) 核验权限与透明性：
         主程序 diskpulse.exe、无头命令行 diskpulse-cli.exe 与哨兵可执行文件 DiskPulseSvc.exe 内嵌 PE RT_MANIFEST 均严格声明 level="asInvoker" 且 uiAccess="false"，全仓开源、无加壳、无混淆、零遥测静默外传。
     (c) 放行或源码自编译：
         核对哈希无误后，可在 Windows SmartScreen 弹窗点击「更多信息」→「仍要运行」；如对未签名二进制仍有顾虑，可直接拉取开源仓库按 README.md 运行 pwsh -File scripts/package-portable.ps1 本地从源码自编译。

6. 运行前提
   - Windows 10 / 11 (x64)
   - Microsoft Edge WebView2 Runtime（Windows 11 默认内置）
"@
[System.IO.File]::WriteAllText((Join-Path $StagingDir "PORTABLE-README.txt"), $PortableReadme, $Utf8NoBom)

# P1-6: Re-verify zero ReparsePoints inside staging before hygiene audit and SHA256SUMS.txt generation.
Assert-TreeNoReparsePoints -RootPath $StagingDir

# Hygiene gate: ensure no runtime databases, debug symbols, configs, or secret files leaked in
# (-Force ensures hidden dotfiles such as .env are also audited).
$ForbiddenPatterns = @("*.db", "*.db-wal", "*.db-shm", "*.sqlite*", "*.pdb", "*.env", "*.env.*", "config.json", "*.log")
$Leaked = Get-ChildItem -LiteralPath $StagingDir -Recurse -File -Force -Include $ForbiddenPatterns
if ($Leaked) {
    $leakedList = ($Leaked | ForEach-Object { $_.FullName }) -join ", "
    throw "HYGIENE VIOLATION: forbidden runtime/secret files detected in portable staging directory: $leakedList"
}

# Generate SHA256SUMS.txt for all packaged files (including dotfiles via -Force).
$PackagedFiles = Get-ChildItem -LiteralPath $StagingDir -Recurse -File -Force | Sort-Object FullName
$ChecksumLines = New-Object System.Collections.Generic.List[string]
foreach ($file in $PackagedFiles) {
    Assert-NotReparsePoint -Path $file.FullName
    Assert-PathInsideRoot -Path $file.FullName -AllowedRoot $StagingDir
    $hash = (Get-FileHash -LiteralPath $file.FullName -Algorithm SHA256).Hash.ToLowerInvariant()
    $rel = $file.FullName.Substring($StagingDir.Length + 1).Replace('\', '/')
    $ChecksumLines.Add("$hash  $rel")
}
[System.IO.File]::WriteAllText(
    (Join-Path $StagingDir "SHA256SUMS.txt"),
    (($ChecksumLines -join "`n") + "`n"),
    $Utf8NoBom
)

Assert-TreeNoReparsePoints -RootPath $StagingDir

# Compress portable ZIP archive.
Compress-Archive -Path $StagingDir -DestinationPath $ZipPath -CompressionLevel Optimal -Force
$ZipHash = (Get-FileHash -LiteralPath $ZipPath -Algorithm SHA256).Hash.ToLowerInvariant()
[System.IO.File]::WriteAllText($ZipShaPath, "$ZipHash  $PackageName.zip`n", $Utf8NoBom)

$DesktopMb = [Math]::Round((Get-Item -LiteralPath (Join-Path $StagingDir "diskpulse.exe")).Length / 1MB, 2)
$HelperMb = [Math]::Round((Get-Item -LiteralPath (Join-Path $StagingDir "diskpulse-helper.exe")).Length / 1MB, 2)
$ServiceMb = [Math]::Round((Get-Item -LiteralPath (Join-Path $StagingDir "DiskPulseSvc.exe")).Length / 1MB, 2)
$CliMb = [Math]::Round((Get-Item -LiteralPath (Join-Path $StagingDir "diskpulse-cli.exe")).Length / 1MB, 2)
$TotalUnpackedMb = [Math]::Round(((Get-ChildItem -LiteralPath $StagingDir -Recurse -File -Force | Measure-Object Length -Sum).Sum) / 1MB, 2)
$ZipMb = [Math]::Round((Get-Item -LiteralPath $ZipPath).Length / 1MB, 2)

if ($CleanStaging) {
    Assert-TreeNoReparsePoints -RootPath $StagingDir
    Remove-Item -LiteralPath $StagingDir -Recurse -Force
}

Write-Host ""
Write-Host "=== DiskPulse v$ResolvedVersion Portable Package Summary ===" -ForegroundColor Green
Write-Host ("  diskpulse.exe        : {0:N2} MB" -f $DesktopMb)
Write-Host ("  diskpulse-helper.exe : {0:N2} MB" -f $HelperMb)
Write-Host ("  DiskPulseSvc.exe     : {0:N2} MB" -f $ServiceMb)
Write-Host ("  diskpulse-cli.exe    : {0:N2} MB" -f $CliMb)
Write-Host ("  rules/*.yaml         : {0} files" -f $RuleFiles.Count)
Write-Host ("  Unpacked total       : {0:N2} MB" -f $TotalUnpackedMb)
Write-Host ("  Portable ZIP         : {0} ({1:N2} MB)" -f $ZipPath, $ZipMb)
Write-Host ("  ZIP SHA-256          : {0}" -f $ZipHash)
if (-not $CleanStaging) {
    Write-Host ("  Staging directory    : {0}" -f $StagingDir)
}
