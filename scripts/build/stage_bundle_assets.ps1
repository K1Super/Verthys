# scripts/build/stage_bundle_assets.ps1 - single producer for packaging assets
#
# Encoding: UTF-8 with BOM. Windows PowerShell 5.1 decodes BOM-less files with
# the ANSI code page, so localized comments can break parsing.
#
# P1-7 起发布包不再交付 verthys.dll：worker 静态链接核心，打包路径只有
# src-tauri\binaries\verthys-worker-x86_64-pc-windows-msvc.exe。
# 本脚本复制 worker、可选同步 Tauri target 目录、校验字节一致并写入
# bundle-assets.json（schema 2，worker-only），供 Rust build gate 消费。
#
# Channel semantics:
#   dev        - dev worker, manifest under build_dev/
#   production - release worker, manifest under build/
#
# Exit code is non-zero on any verification failure.

param(
    [Parameter(Mandatory = $true)][ValidateSet("dev", "production")][string]$Channel,
    [Parameter(Mandatory = $true)][string]$WorkerSource,
    [Parameter(Mandatory = $true)][string]$Producer,
    [ValidateSet("none", "dev", "production")][string]$SyncTargets = "none",
    [string]$WorkerDebugSource = "",
    [string]$RepoRoot = ""
)

$ErrorActionPreference = "Stop"

if ([string]::IsNullOrEmpty($RepoRoot)) {
    $RepoRoot = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
}
$repoFull = [System.IO.Path]::GetFullPath($RepoRoot).TrimEnd('\')

. (Join-Path $repoFull "scripts\lib\artifacts.ps1")

$srcTauri = Join-Path $repoFull "verthys-tauri\src-tauri"
$binariesDir = Join-Path $srcTauri "binaries"
$stagedWorker = Join-Path $binariesDir "verthys-worker-x86_64-pc-windows-msvc.exe"

if (-not (Test-Path -LiteralPath $WorkerSource -PathType Leaf)) {
    throw "staging source missing: $WorkerSource"
}
foreach ($dir in @($srcTauri, $binariesDir)) {
    if (-not (Test-Path -LiteralPath $dir)) {
        New-Item -ItemType Directory -Path $dir -Force | Out-Null
    }
}

function Get-Sha256([string]$Path) {
    return (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash.ToLowerInvariant()
}

function Copy-VerifiedFile {
    param([string]$Source, [string]$Destination)

    $sourceHash = Get-Sha256 $Source
    if (Test-Path -LiteralPath $Destination -PathType Leaf) {
        if ((Get-Sha256 $Destination) -eq $sourceHash) {
            return $sourceHash
        }
    }

    for ($attempt = 0; $attempt -lt 10; $attempt++) {
        try {
            Copy-Item -LiteralPath $Source -Destination $Destination -Force -ErrorAction Stop
            break
        } catch {
            if ($attempt -eq 9) {
                throw ("failed to stage {0} -> {1}: {2}" -f $Source, $Destination, $_.Exception.Message)
            }
            Start-Sleep -Milliseconds 300
        }
    }

    if ((Get-Sha256 $Destination) -ne $sourceHash) {
        throw ("staged file hash mismatch: {0}" -f $Destination)
    }
    return $sourceHash
}

$workerHash = Copy-VerifiedFile -Source $WorkerSource -Destination $stagedWorker

# P1-7 清理：历史版本曾在 src-tauri 与 Tauri target 部署 DLL。发布包已不再
# 交付该文件，残留副本会误导门禁/离线审计，部署时一并删除。
$legacyDllPaths = @(
    (Join-Path $srcTauri "verthys.dll"),
    (Join-Path $srcTauri "target\debug\verthys.dll"),
    (Join-Path $srcTauri "target\release\verthys.dll")
)
foreach ($legacy in $legacyDllPaths) {
    if (Test-Path -LiteralPath $legacy -PathType Leaf) {
        Remove-Item -LiteralPath $legacy -Force
    }
}

if ($SyncTargets -eq "dev") {
    $debugDir = Join-Path $srcTauri "target\debug"
    if (-not (Test-Path -LiteralPath $debugDir)) {
        New-Item -ItemType Directory -Path $debugDir -Force | Out-Null
    }
    $null = Copy-VerifiedFile -Source $WorkerSource -Destination (Join-Path $debugDir "verthys-worker.exe")
} elseif ($SyncTargets -eq "production") {
    $releaseDir = Join-Path $srcTauri "target\release"
    $debugDir = Join-Path $srcTauri "target\debug"
    if (Test-Path -LiteralPath $releaseDir) {
        $null = Copy-VerifiedFile -Source $WorkerSource -Destination (Join-Path $releaseDir "verthys-worker.exe")
    }
    if (Test-Path -LiteralPath $debugDir) {
        $debugSource = $WorkerSource
        if (-not [string]::IsNullOrEmpty($WorkerDebugSource) -and
            (Test-Path -LiteralPath $WorkerDebugSource -PathType Leaf)) {
            $debugSource = $WorkerDebugSource
        }
        $null = Copy-VerifiedFile -Source $debugSource -Destination (Join-Path $debugDir "verthys-worker.exe")
    }
}

$manifest = Write-VerthysBundleManifest `
    -Channel $Channel `
    -WorkerPath $stagedWorker `
    -WorkerSource $WorkerSource `
    -Producer $Producer `
    -RepoRoot $repoFull

Write-Host ("[stage] channel={0} worker={1} targets={2}" -f `
    $Channel, $workerHash.Substring(0, 12), $SyncTargets)

return [pscustomobject]@{
    Channel      = $Channel
    WorkerPath   = $stagedWorker
    WorkerSha256 = $workerHash
    Manifest     = $manifest
}
