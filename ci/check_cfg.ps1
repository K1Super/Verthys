# CFG 构建门禁（04 §7.3 / H-07）
# 对给定 PE 运行 dumpbin /headers 与 /loadconfig：
#   1. DLL characteristics 必须含 Guard CF（链接标志）；
#   2. Guard CF function table 非零且 function count > 0（编译期插桩）。
# 只查 1 会把“仅链接参数、未插桩”的静默退化放过。
# 用法：pwsh -File ci\check_cfg.ps1 -Path build\core\Release\verthys.dll
#       pwsh -File ci\check_cfg.ps1 -Path a.exe,b.exe
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true, Position = 0)]
    [string[]]$Path
)

$ErrorActionPreference = "Stop"

function Resolve-Dumpbin {
    if ($env:VCToolsInstallDir) {
        $candidate = Join-Path $env:VCToolsInstallDir "bin\Hostx64\x64\dumpbin.exe"
        if (Test-Path -LiteralPath $candidate -PathType Leaf) {
            return $candidate
        }
    }
    $existing = Get-Command dumpbin.exe -ErrorAction SilentlyContinue
    if ($existing) {
        return $existing.Source
    }
    $vswhere = Join-Path ${env:ProgramFiles(x86)} "Microsoft Visual Studio\Installer\vswhere.exe"
    if (Test-Path -LiteralPath $vswhere -PathType Leaf) {
        $vsRoot = & $vswhere -latest -products * `
            -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 `
            -property installationPath
        if ($LASTEXITCODE -eq 0 -and $vsRoot) {
            $candidate = Get-ChildItem (Join-Path $vsRoot "VC\Tools\MSVC") `
                -Filter dumpbin.exe -Recurse -ErrorAction SilentlyContinue |
                Where-Object { $_.FullName -match 'Hostx64\\x64\\dumpbin\.exe$' } |
                Sort-Object FullName -Descending |
                Select-Object -First 1
            if ($candidate) {
                return $candidate.FullName
            }
        }
    }
    throw "dumpbin.exe 不可用：请在 VS 开发者环境或 CI 的 MSVC 步骤后运行"
}

$dumpbin = Resolve-Dumpbin
# 单路径绑定可能退化为字符串；统一成数组后再判断 Count 与逗号分隔形式。
$Path = @($Path)
$targets = if ($Path.Count -eq 1 -and $Path[0] -match ',') {
    @($Path[0] -split ',' |
        ForEach-Object { $_.Trim().Trim('"').Trim("'") } |
        Where-Object { $_ })
} else {
    @($Path)
}
if ($targets.Count -eq 0) {
    throw "CFG gate: 未提供 PE 路径"
}
$failed = @()
foreach ($item in $targets) {
    $resolved = Resolve-Path -LiteralPath $item -ErrorAction SilentlyContinue
    if (-not $resolved) {
        $failed += "$item (missing)"
        continue
    }
    $headers = & $dumpbin -nologo -headers $resolved.ProviderPath 2>&1 | Out-String
    if ($LASTEXITCODE -ne 0) {
        $failed += "$item (dumpbin headers exit $LASTEXITCODE)"
        continue
    }
    $loadconfig = & $dumpbin -nologo -loadconfig $resolved.ProviderPath 2>&1 | Out-String
    if ($LASTEXITCODE -ne 0) {
        $failed += "$item (dumpbin loadconfig exit $LASTEXITCODE)"
        continue
    }

    $headerOk = $headers -match 'Guard CF|Control Flow Guard'

    # 兼容两种 dumpbin 布局：
    #   VS2022+：<hex> Guard CF function table / <hex> Guard CF function count
    #   旧版：   Guard CF Function Table: <hex> / Guard CF Function Count: <hex>
    $tableA = [regex]::Match(
        $loadconfig, '(?im)^\s*([0-9A-F]{1,16})\s+Guard CF function table\s*$')
    $tableB = [regex]::Match(
        $loadconfig, '(?im)^\s*Guard CF function table\s*:\s*([0-9A-F]{1,16})\s*$')
    $countA = [regex]::Match(
        $loadconfig, '(?im)^\s*([0-9A-F]{1,16})\s+Guard CF function count\s*$')
    $countB = [regex]::Match(
        $loadconfig, '(?im)^\s*Guard CF function count\s*:\s*([0-9A-F]{1,16})\s*$')
    $tableHex = if ($tableA.Success) { $tableA.Groups[1].Value } elseif ($tableB.Success) { $tableB.Groups[1].Value } else { $null }
    $countHex = if ($countA.Success) { $countA.Groups[1].Value } elseif ($countB.Success) { $countB.Groups[1].Value } else { $null }
    $tableOk = $null -ne $tableHex -and [Convert]::ToUInt64($tableHex, 16) -ne 0
    $countOk = $null -ne $countHex -and [Convert]::ToUInt64($countHex, 16) -ne 0

    if ($headerOk -and $tableOk -and $countOk) {
        Write-Host "[ OK ] CFG: $item (functions=0x$countHex)"
    } else {
        $failed += ("$item (header={0}, table={1}, count={2})" -f `
            $headerOk, $tableOk, $countOk)
    }
}
if ($failed.Count -gt 0) {
    throw "CFG gate failed: $($failed -join '; ')"
}
