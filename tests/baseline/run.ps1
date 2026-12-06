# P0 功能回归基线入口
#
# 只调用仓库既有测试资产，不复制用例、不伪造结果：
#   - tests/e2e/product.ps1：C 公共 API 产品链往返
#   - cargo test security::gateway：P0 grant/path 模型
#   - tests/security/run.ps1 -Profile baseline：非内核安全正控
#
# 用法：
#   pwsh -NoProfile -File tests/baseline/run.ps1 -Quick
#   pwsh -NoProfile -File tests/baseline/run.ps1
param(
    [switch]$Quick,
    [string]$OutDir = 'build/p0-baseline'
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$repoRoot = (Resolve-Path (Join-Path $PSScriptRoot '../..')).Path
if (-not [IO.Path]::IsPathRooted($OutDir)) { $OutDir = Join-Path $repoRoot $OutDir }
New-Item -ItemType Directory -Force -Path $OutDir | Out-Null

$steps = New-Object System.Collections.Generic.List[object]

function Invoke-BaselineStep {
    param([string]$Name, [scriptblock]$Action)
    $started = Get-Date
    try {
        & $Action
        $code = if ($null -ne $LASTEXITCODE) { [int]$LASTEXITCODE } else { 0 }
        $status = if ($code -eq 0) { 'PASS' } else { 'FAIL' }
    } catch {
        $code = 1
        $status = 'ERROR'
        Write-Host "步骤异常: $Name — $($_.Exception.Message)" -ForegroundColor Red
    }
    $elapsed = ((Get-Date) - $started).TotalSeconds
    $steps.Add([pscustomobject]@{ name = $Name; status = $status; exit_code = $code; seconds = [Math]::Round($elapsed, 2) })
    Write-Host ("[{0}] {1} ({2}s)" -f $status, $Name, [Math]::Round($elapsed, 2))
}

# build_test 关闭 caller 签名，用于功能基线；caller 认证由 build + 签名宿主单独覆盖。
$productBuildDir = if (Test-Path -LiteralPath (Join-Path $repoRoot 'build_test/core/tests/Release/verthys_tests.exe')) { 'build_test' } else { 'build' }
$callerAuth = if ($productBuildDir -eq 'build_test') { 'disabled' } else { 'enabled' }

Invoke-BaselineStep 'product-e2e' {
    & pwsh -NoProfile -File (Join-Path $repoRoot 'tests/e2e/product.ps1') -SkipBuild -BuildDir $productBuildDir -OutJson (Join-Path $OutDir 'product.json')
    if ($LASTEXITCODE -ne 0) { throw "product.ps1 退出码 $LASTEXITCODE" }
}

Invoke-BaselineStep 'gateway-unit-tests' {
    Push-Location (Join-Path $repoRoot 'verthys-tauri/src-tauri')
    try {
        & cargo test security::gateway --quiet
        if ($LASTEXITCODE -ne 0) { throw "cargo test 退出码 $LASTEXITCODE" }
    } finally {
        Pop-Location
    }
}

if (-not $Quick) {
    Invoke-BaselineStep 'security-baseline' {
        & pwsh -NoProfile -File (Join-Path $repoRoot 'tests/security/run.ps1') `
            -Suite vault -Profile baseline -OutDir (Join-Path $OutDir 'security-vault')
        if ($LASTEXITCODE -ne 0) { throw "security baseline 退出码 $LASTEXITCODE" }
    }
}

$failed = @($steps | Where-Object { $_.status -ne 'PASS' })
$summary = [pscustomobject]@{
    generated_at = (Get-Date).ToString('o')
    mode = if ($Quick) { 'quick' } else { 'full' }
    product_build_dir = $productBuildDir
    caller_auth = $callerAuth
    steps = $steps
    failed = $failed.Count
}
$summary | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath (Join-Path $OutDir 'summary.json') -Encoding utf8
Write-Host "基线结果: $OutDir"
if ($failed.Count -gt 0) { exit 1 }
exit 0
