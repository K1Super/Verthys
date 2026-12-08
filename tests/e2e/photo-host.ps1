<#
  tests/e2e/photo-host.ps1 — E2E-14 照片批量链路

  覆盖：创建容器 → 锁定 → 重新解锁 → 启用照片模块 → 生成 N 张唯一
        JPEG → 真实 photo_import_start → 预览抽样 → venc-multiple +
        分类清单导出 → 校验导出文件 → 锁定销毁 worker。

  构建：cargo build --features e2e_photo（默认 debug），并用本机
        CN=Verthys 证书签名；v2 服务要求已签名客户端。
  运行：结果写入沙箱 result.txt；PASS 且退出码 0 才通过。
  隔离：数据/状态/导出全部落在沙箱；真实审计日志按测试进程回收。
#>
[CmdletBinding()]
param(
    [switch]$SkipBuild,
    [string]$OutJson,
    [int]$TimeoutSeconds = 7200,
    [switch]$KeepSandbox,
    [int]$Count = 10000,
    [int]$ExportCount = 100
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$repoRoot = (Resolve-Path (Join-Path $PSScriptRoot '../..')).Path
$srcTauri = Join-Path $repoRoot 'verthys-tauri/src-tauri'
$workerDir = Join-Path $repoRoot 'verthys-tauri/verthys-worker'
$exePath = Join-Path $srcTauri 'target/debug/verthys-tauri.exe'
$debugWorkerPath = Join-Path $workerDir 'target/debug/verthys-worker.exe'
$siblingWorker = Join-Path $srcTauri 'target/debug/verthys-worker.exe'

if (-not $SkipBuild) {
    $envLoader = Join-Path $repoRoot 'scripts/lib/env.load.ps1'
    if (Test-Path -LiteralPath $envLoader) { . $envLoader }
    Push-Location $srcTauri
    try { & cargo build --features e2e_photo --quiet; $buildExit = $LASTEXITCODE }
    finally { Pop-Location }
    if ($buildExit -ne 0) { throw 'e2e_photo 宿主构建失败' }
    Push-Location $workerDir
    try { & cargo build --quiet; $workerBuildExit = $LASTEXITCODE }
    finally { Pop-Location }
    if ($workerBuildExit -ne 0) { throw 'debug worker 构建失败' }
    & (Join-Path $repoRoot 'scripts/build/sign.ps1') -Files @($exePath) `
        -Subject 'CN=Verthys, O=K1Super, C=CN' -NoBackup | Out-Null
    if ($LASTEXITCODE -ne 0) { throw '宿主签名失败' }
}
if (-not (Test-Path -LiteralPath $exePath)) { throw "应用二进制缺失: $exePath" }
if (-not (Test-Path -LiteralPath $debugWorkerPath)) {
    throw "debug worker 缺失: $debugWorkerPath（请先构建 verthys-worker）"
}

Import-Module (Join-Path $PSScriptRoot '../lib/VerthysTestHygiene.psm1') -Force
Import-Module (Join-Path $PSScriptRoot '../lib/VerthysTestAudit.psm1') -Force
$hygiene = Start-VerthysTestHygiene

# Tauri app_config_dir 由系统已知文件夹解析，审计日志仍写入真实配置目录。
$realAppData = [Environment]::GetFolderPath([Environment+SpecialFolder]::ApplicationData)
$auditPath = Join-Path $realAppData 'com.verthys.app\audit.log'
$auditSnapshot = New-VerthysAuditSnapshot -Path $auditPath

$sandbox = Join-Path $env:TEMP ("photo_host_" + [guid]::NewGuid().ToString('N'))
$dataDir = Join-Path $sandbox 'data'
$resultPath = Join-Path $sandbox 'result.txt'
New-Item -ItemType Directory -Path $dataDir -Force | Out-Null

$oldPhoto = $env:VERTHYS_E2E_PHOTO
$oldDir = $env:VERTHYS_E2E_PHOTO_DIR
$oldResult = $env:VERTHYS_E2E_PHOTO_RESULT
$oldCount = $env:VERTHYS_E2E_PHOTO_COUNT
$oldExport = $env:VERTHYS_E2E_PHOTO_EXPORT
$oldLocalAppData = $env:LOCALAPPDATA
$oldTestStateDir = $env:VERTHYS_TEST_STATE_DIR
$oldMachineBypass = $env:VERTHYS_TEST_MACHINE_LIMITER_BYPASS

$env:VERTHYS_E2E_PHOTO = '1'
$env:VERTHYS_E2E_PHOTO_DIR = $sandbox
$env:VERTHYS_E2E_PHOTO_RESULT = $resultPath
$env:VERTHYS_E2E_PHOTO_COUNT = [string]$Count
$env:VERTHYS_E2E_PHOTO_EXPORT = [string]$ExportCount
$env:LOCALAPPDATA = Join-Path $sandbox 'localappdata'
New-Item -ItemType Directory -Path $env:LOCALAPPDATA -Force | Out-Null
$env:VERTHYS_TEST_STATE_DIR = Join-Path $sandbox 'security_state'
New-Item -ItemType Directory -Path $env:VERTHYS_TEST_STATE_DIR -Force | Out-Null
$env:VERTHYS_TEST_MACHINE_LIMITER_BYPASS = '1'

$workerBackup = Join-Path $env:TEMP ('verthys-worker.photo.' + [guid]::NewGuid().ToString('N') + '.exe')
$workerBackedUp = $false
$workerSwapped = $false
$proc = $null
$output = @()
$verdict = 'FAIL'
$passed = 0
$failed = 1

try {
    if (Test-Path -LiteralPath $siblingWorker) {
        Move-Item -LiteralPath $siblingWorker -Destination $workerBackup -Force
        $workerBackedUp = $true
    }
    Copy-Item -LiteralPath $debugWorkerPath -Destination $siblingWorker -Force
    $workerSwapped = $true

    $proc = Start-Process -FilePath $exePath `
        -ArgumentList @('--data-dir', $dataDir) `
        -PassThru -NoNewWindow `
        -RedirectStandardOutput (Join-Path $sandbox 'stdout.txt') `
        -RedirectStandardError (Join-Path $sandbox 'stderr.txt')

    if (-not $proc.WaitForExit($TimeoutSeconds * 1000)) {
        try { & taskkill.exe /PID $proc.Id /T /F | Out-Null } catch { }
        throw "照片 E2E 超时（${TimeoutSeconds}s）"
    }

    $text = ''
    if (Test-Path -LiteralPath $resultPath) {
        $text = Get-Content -LiteralPath $resultPath -Raw
    }
    $output = @($text -split "`r?`n" | Where-Object { $_ -ne '' })

    if ($proc.ExitCode -eq 0 -and $text -match '^PASS') {
        $passed = 1
        $failed = 0
        $verdict = 'PASS'
    } else {
        $detail = if ($output.Count -gt 1) { $output[1] } else { '无结果文件或结果非法' }
        throw "照片 E2E 失败（exit=$($proc.ExitCode)）: $detail"
    }
} catch {
    $output += "ERROR: $($_.Exception.Message)"
    throw
} finally {
    if ($null -ne $proc -and -not $proc.HasExited) {
        try { & taskkill.exe /PID $proc.Id /T /F | Out-Null } catch { }
    }
    if ($workerSwapped -and (Test-Path -LiteralPath $siblingWorker)) {
        Remove-Item -LiteralPath $siblingWorker -Force
    }
    if ($workerBackedUp -and (Test-Path -LiteralPath $workerBackup)) {
        Move-Item -LiteralPath $workerBackup -Destination $siblingWorker -Force
    }

    $env:VERTHYS_E2E_PHOTO = $oldPhoto
    $env:VERTHYS_E2E_PHOTO_DIR = $oldDir
    $env:VERTHYS_E2E_PHOTO_RESULT = $oldResult
    $env:VERTHYS_E2E_PHOTO_COUNT = $oldCount
    $env:VERTHYS_E2E_PHOTO_EXPORT = $oldExport
    $env:LOCALAPPDATA = $oldLocalAppData
    $env:VERTHYS_TEST_STATE_DIR = $oldTestStateDir
    $env:VERTHYS_TEST_MACHINE_LIMITER_BYPASS = $oldMachineBypass

    if ($null -ne $proc) {
        try {
            $removed = Restore-VerthysAuditLog -Path $auditPath -Snapshot $auditSnapshot `
                -ProcessIds @([uint32]$proc.Id)
            if ($removed -gt 0) {
                Write-Host "[hygiene] 已从真实审计日志移除本次测试记录 $removed 字节"
            }
        } catch {
            Write-Host "ERROR: 审计日志恢复失败: $($_.Exception.Message)" -ForegroundColor Red
            $verdict = 'FAIL'
            $passed = 0
            $failed = 1
        }
    }

    if ($KeepSandbox) {
        Write-Host "sandbox kept: $sandbox"
    } else {
        Remove-Item -LiteralPath $sandbox -Recurse -Force -ErrorAction SilentlyContinue
    }
    Complete-VerthysTestHygiene -Scope $hygiene
}

Write-Host "=== E2E PHOTO ==="
$output | ForEach-Object { Write-Host $_ }
Write-Host "E2E PHOTO $verdict"

if ($OutJson) {
    $parent = Split-Path -Parent $OutJson
    if ($parent -and -not (Test-Path -LiteralPath $parent)) {
        New-Item -ItemType Directory -Path $parent -Force | Out-Null
    }
    $report = [pscustomobject]@{
        Timestamp = (Get-Date).ToString('s')
        Stage     = 'PHOTO-HOST'
        Tests     = @('host_photo_bulk_import_browse_export_catalog')
        Verdict   = $verdict
        Passed    = $passed
        Failed    = $failed
        Count     = $Count
        Export    = $ExportCount
    }
    $report | ConvertTo-Json -Depth 4 | Set-Content -LiteralPath $OutJson -Encoding utf8
}

if ($verdict -ne 'PASS') { exit 1 }
exit 0
