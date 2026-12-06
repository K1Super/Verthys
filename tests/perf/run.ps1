# P0 性能基线入口
#
# 运行现有 core perf 用例并记录原始输出。当前 perf 资产覆盖：
#   - perf_vault_unlock_latency
#   - perf_import_commit_path
#   - perf_chunk_throughput / perf_module_switch_latency / perf_blake3_throughput
#
# 明确缺口：扫描 1 万条与导出 1 千条尚无独立 perf 用例，本脚本不伪造数据，
# 在结果 JSON 中标记为 gaps，P0 阶段门禁必须显式处理。
#
# 用法：pwsh -NoProfile -File tests/perf/run.ps1
param(
    [string]$OutDir = 'build/p0-baseline/perf'
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$repoRoot = (Resolve-Path (Join-Path $PSScriptRoot '../..')).Path
if (-not [IO.Path]::IsPathRooted($OutDir)) { $OutDir = Join-Path $repoRoot $OutDir }
New-Item -ItemType Directory -Force -Path $OutDir | Out-Null

$candidates = @(
    # build_test 关闭 caller 签名，适合功能/性能基线；caller 认证由签名宿主单独覆盖。
    (Join-Path $repoRoot 'build_test/core/tests/Release/verthys_tests.exe'),
    (Join-Path $repoRoot 'build/core/tests/Release/verthys_tests.exe')
)
$exe = $candidates | Where-Object { Test-Path -LiteralPath $_ } | Select-Object -First 1
if (-not $exe) {
    Write-Host '未找到 verthys_tests.exe；请先构建 core Release 测试' -ForegroundColor Yellow
    exit 2
}

$logPath = Join-Path $OutDir 'perf.log'
$output = @(& $exe perf 2>&1 | ForEach-Object { "$_" })
$output | Set-Content -LiteralPath $logPath -Encoding utf8

$summary = @($output | Where-Object { $_ -match '^=== Summary: (\d+) passed, (\d+) failed ===' })
$passed = 0
$failed = 0
if ($summary.Count -eq 1 -and $summary[0] -match '^=== Summary: (\d+) passed, (\d+) failed ===') {
    $passed = [int]$Matches[1]
    $failed = [int]$Matches[2]
}

$expected = @(
    'perf_vault_unlock_latency',
    'perf_import_commit_path',
    'perf_chunk_throughput',
    'perf_module_switch_latency',
    'perf_blake3_throughput',
    'api_perf_scan_export'
)
$coverage = @($expected | Where-Object { $output -match [regex]::Escape($_) })
# api_perf_scan_export 在 caller 签名开启的构建中会打印 SKIP；只有看到实际
# scan/export 数值才算覆盖，避免把 skip 当成基准数据。
$apiPerfRan = ($output -match '\[PERF\] api scan') -and ($output -match '\[PERF\] api export')
if ($expected -contains 'api_perf_scan_export' -and -not $apiPerfRan) {
    $coverage = @($coverage | Where-Object { $_ -ne 'api_perf_scan_export' })
}
$missing = @($expected | Where-Object { $coverage -notcontains $_ })

$result = [pscustomobject]@{
    generated_at = (Get-Date).ToString('o')
    exe = $exe
    log = $logPath
    passed = $passed
    failed = $failed
    coverage = $coverage
    missing = $missing
    gaps = @()
}
$result | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath (Join-Path $OutDir 'perf.json') -Encoding utf8

Write-Host "性能基线: PASS=$passed FAIL=$failed COVERAGE=$($coverage.Count)/$($expected.Count)；原始日志 $logPath"
if ($summary.Count -ne 1 -or $passed -le 0 -or $failed -gt 0 -or $missing.Count -gt 0) { exit 1 }
exit 0
