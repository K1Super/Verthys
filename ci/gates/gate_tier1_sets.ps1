<#
.SYNOPSIS
    跨进程 Tier-1 加固集合门禁（GATE-13）

.DESCRIPTION
    解析 host、worker、service 三处加固实现，校验各自的 Tier-1 策略集合、
    Tier-2 边界与进程差异符合策略矩阵。文件缺失、调用点解析不到、集合为空、
    条目重复或声明数量不符均判失败；门禁不提供跳过开关。

    供 run_gates.ps1 点引用后调用 Test-VerthysTier1Sets；也可直接执行，
    直接执行时以退出码 0/1 表示 PASS/FAIL。
#>
[CmdletBinding()]
param(
    [string]$GateRepoRoot
)

$ErrorActionPreference = 'Stop'

function ConvertTo-CanonicalPolicyName {
    # 只统一 service 与 host/worker 的策略命名；级别仍由各源文件的解析结果决定。
    param([string]$Name)
    switch ($Name) {
        'dep' { return 'dep_permanent' }
        'extension_point' { return 'extension_point_disable' }
        default { return $Name }
    }
}

function Read-HostPolicies {
    param([string]$Path)
    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) {
        throw "host 加固实现缺失: $Path"
    }
    $text = Get-Content -LiteralPath $Path -Raw -Encoding UTF8
    $calls = [regex]::Matches(
        $text,
        '"(?<name>[a-z_]+)"\s*,\s*(?<bit>BIT_[A-Z_]+|0)\s*,\s*&mut report')
    if ($calls.Count -eq 0) {
        throw 'host 策略调用点未解析到'
    }
    if ($calls.Count -ne 6) {
        throw "host 策略调用点数量异常: $($calls.Count)"
    }

    $tier1 = New-Object System.Collections.Generic.List[string]
    $tier2 = New-Object System.Collections.Generic.List[string]
    foreach ($call in $calls) {
        $name = $call.Groups['name'].Value
        if ($call.Groups['bit'].Value -eq '0') {
            if ($tier2.Contains($name)) { throw "host 策略重复: $name" }
            $tier2.Add($name)
        } else {
            if ($tier1.Contains($name)) { throw "host 策略重复: $name" }
            $tier1.Add($name)
        }
    }

    if ($tier2 -notcontains 'signature_audit') {
        throw 'host 未找到 Tier-2 signature_audit 调用'
    }
    if ($text -notmatch 'policy:\s*"cfg"\s*,\s*tier:\s*Tier::Two') {
        throw 'host 未找到 Tier-2 cfg 记录'
    }
    if ($text -match 'ProcessDynamicCodePolicy|ProcessChildProcessPolicy') {
        throw 'host 不得设置 ACG 或 ChildProcess 策略'
    }
    [pscustomobject]@{
        Tier1 = $tier1.ToArray()
        Tier2 = $tier2.ToArray()
    }
}

function Read-WorkerPolicies {
    param([string]$Path)
    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) {
        throw "worker 加固实现缺失: $Path"
    }
    $text = Get-Content -LiteralPath $Path -Raw -Encoding UTF8
    $options = [System.Text.RegularExpressions.RegexOptions]::Singleline

    $tier1Block = [regex]::Match(
        $text,
        'const\s+TIER1_POLICIES\s*:\s*\[\s*PolicySpec\s*;\s*(?<declared>\d+)\s*\]\s*=\s*\[(?<body>.*?)\];',
        $options)
    if (-not $tier1Block.Success) {
        throw 'worker TIER1_POLICIES 未解析到'
    }
    $declared = [int]$tier1Block.Groups['declared'].Value
    $names = @(
        [regex]::Matches($tier1Block.Groups['body'].Value, 'name:\s*"(?<name>[a-z_]+)"') |
            ForEach-Object { $_.Groups['name'].Value }
    )
    if ($names.Count -ne $declared) {
        throw "worker TIER1_POLICIES 声明 $declared 项，解析到 $($names.Count) 项"
    }
    $unique = @($names | Select-Object -Unique)
    if ($unique.Count -ne $names.Count) {
        throw 'worker TIER1_POLICIES 存在重复策略'
    }
    if ($names -contains 'control_flow_guard') {
        throw 'worker 将 CFG 列入 Tier-1'
    }

    $tier2Block = [regex]::Match(
        $text,
        'const\s+TIER2_POLICIES\s*:[^=]*=\s*\[(?<body>.*?)\];',
        $options)
    if (-not $tier2Block.Success) {
        throw 'worker TIER2_POLICIES 未解析到'
    }
    if ($tier2Block.Groups['body'].Value -notmatch 'name:\s*"control_flow_guard"') {
        throw 'worker 未把 CFG 列为 Tier-2'
    }
    [pscustomobject]@{
        Tier1 = $names
        Tier2 = @('control_flow_guard')
    }
}

function Read-ServicePolicies {
    param([string]$Path)
    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) {
        throw "service 加固实现缺失: $Path"
    }
    $text = Get-Content -LiteralPath $Path -Raw -Encoding UTF8
    if ($text -match 'ProcessStrictHandleCheckPolicy|ProcessChildProcessPolicy') {
        throw 'service 不得设置 StrictHandle 或 ChildProcess 策略'
    }

    $options = [System.Text.RegularExpressions.RegexOptions]::Singleline
    $block = [regex]::Match(
        $text,
        'g_mitigations\s*\[\s*VTY_MIT_COUNT\s*\]\s*=\s*\{(?<body>.*?)\};',
        $options)
    if (-not $block.Success) {
        throw 'service g_mitigations 未解析到'
    }
    $entries = [regex]::Matches(
        $block.Groups['body'].Value,
        '\{\s*Process\w+\s*,\s*L"(?<name>[a-z_]+)"\s*,\s*[^,{}]+,\s*[^,{}]+,\s*(?<tier>[12])\s*,\s*(?:0|1)\s*\}')
    if ($entries.Count -eq 0) {
        throw 'service g_mitigations 条目未解析到'
    }
    if ($entries.Count -ne 6) {
        throw "service g_mitigations 条目数量异常: $($entries.Count)"
    }

    $tier1 = New-Object System.Collections.Generic.List[string]
    $tier2 = New-Object System.Collections.Generic.List[string]
    $all = New-Object System.Collections.Generic.List[string]
    foreach ($entry in $entries) {
        $name = $entry.Groups['name'].Value
        if ($all.Contains($name)) { throw "service 策略重复: $name" }
        $all.Add($name)
        if ([int]$entry.Groups['tier'].Value -eq 1) {
            $tier1.Add($name)
        } else {
            $tier2.Add($name)
        }
    }
    if ($tier2 -notcontains 'redirection_trust') {
        throw 'service 未把 RedirectionTrust 列为 Tier-2'
    }
    if ($tier2 -notcontains 'cfg') {
        throw 'service 未把 CFG 列为 Tier-2'
    }
    [pscustomobject]@{
        Tier1 = $tier1.ToArray()
        Tier2 = $tier2.ToArray()
    }
}

function Add-Tier1SetErrors {
    param(
        [string]$Process,
        [string[]]$Actual,
        [string[]]$Expected,
        $Errors
    )
    $missing = @($Expected | Where-Object { $Actual -notcontains $_ })
    $extra = @($Actual | Where-Object { $Expected -notcontains $_ })
    if ($missing.Count -gt 0) {
        $Errors.Add("$Process Tier-1 缺少: $($missing -join ', ')")
    }
    if ($extra.Count -gt 0) {
        $Errors.Add("$Process Tier-1 多出: $($extra -join ', ')")
    }
}

function Test-VerthysTier1Sets {
    param([string]$RepoRoot)
    if (-not $RepoRoot) {
        throw 'RepoRoot 必填'
    }
    $root = (Resolve-Path -LiteralPath $RepoRoot).Path
    $errors = New-Object System.Collections.Generic.List[string]

    $expectedHost = @(
        'dep_permanent', 'extension_point_disable', 'image_load',
        'redirection_trust', 'strict_handle'
    )
    $expectedWorker = @(
        'dep_permanent', 'extension_point_disable', 'image_load',
        'redirection_trust', 'strict_handle', 'child_process', 'dynamic_code'
    )
    $expectedService = @(
        'dep_permanent', 'extension_point_disable', 'image_load', 'dynamic_code'
    )

    $hostPolicies = $null
    $workerPolicies = $null
    $servicePolicies = $null
    $serviceCanonical = @()

    try {
        $hostPolicies = Read-HostPolicies -Path (Join-Path $root 'verthys-tauri\src-tauri\src\security\hardening\process.rs')
    } catch {
        $errors.Add($_.Exception.Message)
    }
    try {
        $workerPolicies = Read-WorkerPolicies -Path (Join-Path $root 'verthys-tauri\verthys-worker\src\defense.rs')
    } catch {
        $errors.Add($_.Exception.Message)
    }
    try {
        $servicePolicies = Read-ServicePolicies -Path (Join-Path $root 'security-service\src\service_main.c')
    } catch {
        $errors.Add($_.Exception.Message)
    }

    if ($null -ne $hostPolicies) {
        Add-Tier1SetErrors -Process 'host' -Actual $hostPolicies.Tier1 -Expected $expectedHost -Errors $errors
    }
    if ($null -ne $workerPolicies) {
        Add-Tier1SetErrors -Process 'worker' -Actual $workerPolicies.Tier1 -Expected $expectedWorker -Errors $errors
    }
    if ($null -ne $servicePolicies) {
        $serviceCanonical = @($servicePolicies.Tier1 | ForEach-Object { ConvertTo-CanonicalPolicyName $_ })
        Add-Tier1SetErrors -Process 'service' -Actual $serviceCanonical -Expected $expectedService -Errors $errors
    }

    if ($null -ne $hostPolicies -and $null -ne $workerPolicies) {
        $outside = @($hostPolicies.Tier1 | Where-Object { $workerPolicies.Tier1 -notcontains $_ })
        if ($outside.Count -gt 0) {
            $errors.Add("host Tier-1 不在 worker 集合内: $($outside -join ', ')")
        }
    }
    if ($null -ne $servicePolicies -and $null -ne $workerPolicies) {
        $outside = @($serviceCanonical | Where-Object { $workerPolicies.Tier1 -notcontains $_ })
        if ($outside.Count -gt 0) {
            $errors.Add("service Tier-1 不在 worker 集合内: $($outside -join ', ')")
        }
    }

    $ok = $errors.Count -eq 0
    $detail = if ($ok) {
        "host=$($expectedHost.Count) worker=$($expectedWorker.Count) service=$($expectedService.Count)，三进程集合与策略矩阵一致"
    } else {
        $errors -join '; '
    }
    [pscustomobject]@{
        Ok = $ok
        Detail = $detail
        Errors = $errors.ToArray()
        HostTier1 = if ($null -ne $hostPolicies) { $hostPolicies.Tier1 } else { @() }
        WorkerTier1 = if ($null -ne $workerPolicies) { $workerPolicies.Tier1 } else { @() }
        ServiceTier1 = $serviceCanonical
    }
}

if ($MyInvocation.InvocationName -ne '.') {
    if (-not $GateRepoRoot) {
        $GateRepoRoot = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
    }
    $result = Test-VerthysTier1Sets -RepoRoot $GateRepoRoot
    if ($result.Ok) {
        Write-Host "[PASS] GATE-13 跨进程 Tier-1 集合 — $($result.Detail)"
        exit 0
    }
    Write-Host "[FAIL] GATE-13 跨进程 Tier-1 集合 — $($result.Detail)" -ForegroundColor Red
    exit 1
}
