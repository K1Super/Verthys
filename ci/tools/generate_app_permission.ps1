# 从 policy.toml 生成应用命令 ACL 权限集。
#
# policy.toml 是命令清单的唯一真相；本脚本把同一清单写成一个 Tauri
# 应用权限集，避免手写 160+ 条 allow 权限产生漂移。
#
# 用法：pwsh -NoProfile -File ci/tools/generate_app_permission.ps1
param(
    [string]$RepoRoot
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

if (-not $RepoRoot) {
    $RepoRoot = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
}
$projectRoot = (Resolve-Path $RepoRoot).Path
$policyPath = Join-Path $projectRoot 'verthys-tauri/src-tauri/src/security/gateway/policy.toml'
$outPath = Join-Path $projectRoot 'verthys-tauri/src-tauri/permissions/app.toml'

if (-not (Test-Path -LiteralPath $policyPath)) {
    throw "策略表不存在: $policyPath"
}

$names = Select-String -LiteralPath $policyPath -Pattern '^name = "(.*)"$' |
    ForEach-Object { $_.Matches[0].Groups[1].Value } |
    Select-Object -Unique
if ($names.Count -eq 0) {
    throw "策略表没有命令: $policyPath"
}

$list = ($names | ForEach-Object { '"' + $_ + '"' }) -join ', '
$content = @"
# 应用命令 ACL 权限集。
#
# 由 policy.toml 的命令清单生成；新增/删除命令必须同步更新本文件。
# commands.allow 逐条列出允许的应用命令，未列出的命令由框架默认拒绝。
[[permission]]
identifier = "allow-app-commands"
description = "允许 policy.toml 登记的全部应用命令。"
commands.allow = [$list]
"@

New-Item -ItemType Directory -Force -Path (Split-Path -Parent $outPath) | Out-Null
Set-Content -LiteralPath $outPath -Value $content -Encoding utf8
Write-Host "已生成 $outPath（$($names.Count) 条命令）"
