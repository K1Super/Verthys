<#
.SYNOPSIS
    GATE-01 至 GATE-13 报告模式执行器

.DESCRIPTION
    P0 阶段只建立门禁骨架：默认只输出 PASS/WARN/SKIP/FAIL 报告，不阻断构建。
    -Enforce 时才在 FAIL 或 WARN 时返回非零退出码。

    门禁规则见 docs/vault-boundary/07-build-gates.md。
#>
param(
    [switch]$Enforce,
    [string]$RepoRoot,
    [string[]]$Only = @()
)

$ErrorActionPreference = 'Stop'
# -Only 允许逗号分隔（CI 以 -File 传参时会被绑定为单个字符串）。
$normalizedOnly = New-Object System.Collections.Generic.List[string]
foreach ($item in $Only) {
    foreach ($part in ($item -split ',')) {
        $trimmed = $part.Trim()
        if ($trimmed) { $normalizedOnly.Add($trimmed) }
    }
}
$Only = $normalizedOnly.ToArray()
if (-not $RepoRoot) {
    $RepoRoot = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
}
$projectRoot = (Resolve-Path $RepoRoot).Path
$srcTauri = Join-Path $projectRoot 'verthys-tauri\src-tauri'
$policyPath = Join-Path $srcTauri 'src\security\gateway\policy.toml'
$classificationPath = Join-Path $srcTauri 'src\security\gateway\classification.md'
$libRs = Join-Path $srcTauri 'src\lib.rs'
$capabilitiesDir = Join-Path $srcTauri 'capabilities'
$reportDir = Join-Path $projectRoot 'build\p0-gates'

# .vsec 文件级校验与构建期注入共用同一实现，禁止门禁另写一套 HMAC/节解析。
. (Join-Path $projectRoot 'scripts\lib\vsec.ps1')

# GATE-13 复用独立脚本的解析实现，避免门禁与单独执行时出现两套集合定义。
. (Join-Path $PSScriptRoot 'gate_tier1_sets.ps1')

$results = New-Object System.Collections.Generic.List[object]

function Add-Result {
    param([string]$Id, [string]$Name, [string]$Status, [string]$Detail)
    $results.Add([pscustomobject]@{ Id = $Id; Name = $Name; Status = $Status; Detail = $Detail })
    $color = switch ($Status) {
        'PASS' { 'Green' }
        'SKIP' { 'DarkGray' }
        'WARN' { 'Yellow' }
        default { 'Red' }
    }
    Write-Host ("[{0}] {1} {2} — {3}" -f $Status, $Id, $Name, $Detail) -ForegroundColor $color
}

function Find-FirstPath {
    param([string[]]$Candidates)
    foreach ($candidate in $Candidates) {
        if ($candidate -and (Test-Path -LiteralPath $candidate)) {
            return (Resolve-Path -LiteralPath $candidate).Path
        }
    }
    return $null
}

function Get-RegisteredCommands {
    $text = Get-Content $libRs -Raw -Encoding UTF8
    $start = $text.IndexOf('generate_handler![')
    if ($start -lt 0) { throw 'generate_handler! 未找到' }
    $end = $text.IndexOf('])', $start)
    if ($end -lt 0) { throw 'generate_handler! 结束标记未找到' }
    $block = $text.Substring($start, $end - $start)
    $commands = New-Object System.Collections.Generic.List[string]
    foreach ($line in ($block -split "`r?`n")) {
        $t = $line.Trim()
        if ($t -match '^(?://.*)?$') { continue }
        $t = $t.TrimEnd(',')
        if ($t -match '^(?:::)?([A-Za-z0-9_]+::)*([A-Za-z0-9_]+)$') {
            $name = $matches[2]
            if ($name -ne 'generate_handler' -and -not $commands.Contains($name)) {
                $commands.Add($name)
            }
        }
    }
    return $commands
}

function Get-PolicyEntries {
    if (-not (Test-Path -LiteralPath $policyPath)) { throw "策略表不存在: $policyPath" }
    $entries = New-Object System.Collections.Generic.List[object]
    $current = $null
    foreach ($line in (Get-Content -LiteralPath $policyPath -Encoding UTF8)) {
        $t = $line.Trim()
        if ($t -eq '[[command]]') {
            if ($null -ne $current) { $entries.Add([pscustomobject]$current) }
            $current = @{}
            continue
        }
        if ($null -ne $current -and $t -match '^([a-z_]+)\s*=\s*(.+)$') {
            $key = $matches[1]
            $value = $matches[2].Trim()
            if ($value -match '^"(.*)"$') { $value = $matches[1] }
            elseif ($value -eq 'true') { $value = $true }
            elseif ($value -eq 'false') { $value = $false }
            $current[$key] = $value
        }
    }
    if ($null -ne $current) { $entries.Add([pscustomobject]$current) }
    return $entries
}

function Get-ClassificationLedgerNames {
    $names = New-Object System.Collections.Generic.List[string]
    if (-not (Test-Path -LiteralPath $classificationPath)) { return $names }
    foreach ($line in (Get-Content -LiteralPath $classificationPath -Encoding UTF8)) {
        if ($line -match '^\|\s*([A-Za-z0-9_]+)\s*\|') {
            $name = $matches[1]
            if (-not $names.Contains($name)) { $names.Add($name) }
        }
    }
    return $names
}

function Get-ClassificationLedgerRows {
    $rows = @{}
    if (-not (Test-Path -LiteralPath $classificationPath)) { return $rows }
    foreach ($line in (Get-Content -LiteralPath $classificationPath -Encoding UTF8)) {
        if ($line -match '^\|\s*([A-Za-z0-9_]+)\s*\|\s*([a-z]+)\s*\|\s*([^|]+?)\s*\|\s*(true|false)\s*\|') {
            $rows[$matches[1]] = [pscustomobject]@{
                class   = $matches[2]
                confirm = $matches[3].Trim()
                reduces = $matches[4]
            }
        }
    }
    return $rows
}

function Get-CapabilityAllowNames {
    $names = New-Object System.Collections.Generic.List[string]
    if (-not (Test-Path -LiteralPath $capabilitiesDir)) { return $names }
    foreach ($file in (Get-ChildItem -LiteralPath $capabilitiesDir -Filter '*.json' -File -ErrorAction SilentlyContinue)) {
        $json = Get-Content -LiteralPath $file.FullName -Raw -Encoding UTF8 | ConvertFrom-Json
        foreach ($permission in @($json.permissions)) {
            if ($permission -like 'allow-*') {
                # Tauri 权限标识把命令下划线转成连字符；策略表保留 Rust 函数名。
                $name = $permission.Substring(6).Replace('-', '_')
                if (-not $names.Contains($name)) { $names.Add($name) }
            }
        }
    }
    return $names
}

function Get-AppPermissionCommands {
    $path = Join-Path $srcTauri 'permissions\app.toml'
    $names = New-Object System.Collections.Generic.List[string]
    if (-not (Test-Path -LiteralPath $path)) { return $names }
    $text = Get-Content -LiteralPath $path -Raw -Encoding UTF8
    $match = [regex]::Match($text, 'commands\.allow\s*=\s*\[(.*?)\]', [System.Text.RegularExpressions.RegexOptions]::Singleline)
    if ($match.Success) {
        foreach ($m in [regex]::Matches($match.Groups[1].Value, '"([^"]+)"')) {
            $name = $m.Groups[1].Value
            if (-not $names.Contains($name)) { $names.Add($name) }
        }
    }
    return $names
}

function Get-WorkerBinary {
    # 只接受打包素材：GATE-09 必须检查最终交付字节，不能回退到开发/测试
    # 构建目录里的中间产物。staging 由 scripts/build/stage_bundle_assets.ps1
    # 单一生产者完成，缺失即视为门禁前置条件未满足。
    $staged = Join-Path $projectRoot 'verthys-tauri\src-tauri\binaries\verthys-worker-x86_64-pc-windows-msvc.exe'
    if (Test-Path -LiteralPath $staged -PathType Leaf) { return $staged }
    return $null
}

# X 清单条数从 runtime_hash.h 派生（门禁不维护第二份符号表）。
function Get-ExpectedRhashCount {
    $header = Join-Path $projectRoot 'core\src\security\integrity\runtime_hash.h'
    if (-not (Test-Path -LiteralPath $header)) { throw "运行时哈希清单缺失: $header" }
    $count = 0
    $inList = $false
    foreach ($line in (Get-Content -LiteralPath $header -Encoding UTF8)) {
        if ($line -match '#define\s+VERTHYS_RUNTIME_HASH_FUNCS') { $inList = $true; continue }
        if (-not $inList) { continue }
        if ($line -match '^\s*X\(\s*[A-Za-z0-9_]+\s*\)') { $count++; continue }
        if ($line.Trim() -eq '' -or $line -match '^\s*(//|/\*|\*)') { continue }
        break
    }
    if ($count -eq 0) { throw "运行时哈希清单解析为空: $header" }
    return $count
}

function Get-ServiceBinary {
    return Find-FirstPath @(
        (Join-Path $projectRoot 'build_security_service\Release\VerthysSecuritySvc.exe'),
        (Join-Path $projectRoot 'build_security_service\VerthysSecuritySvc.exe'),
        (Join-Path $projectRoot 'security-service\build\Release\VerthysSecuritySvc.exe'),
        (Join-Path $projectRoot 'build\security-service\Release\VerthysSecuritySvc.exe')
    )
}

function Get-Dumpbin {
    $cmd = Get-Command dumpbin.exe -ErrorAction SilentlyContinue
    if ($cmd) { return $cmd.Source }
    $programFilesX86 = ${env:ProgramFiles(x86)}
    if (-not $programFilesX86) { return $null }
    $vswhere = Join-Path $programFilesX86 'Microsoft Visual Studio\Installer\vswhere.exe'
    if (Test-Path -LiteralPath $vswhere) {
        $install = & $vswhere -latest -products * -property installationPath 2>$null
        if ($install) {
            $candidate = Join-Path $install 'VC\Tools\MSVC'
            if (Test-Path -LiteralPath $candidate) {
                $found = Get-ChildItem -LiteralPath $candidate -Recurse -Filter dumpbin.exe -File -ErrorAction SilentlyContinue |
                    Where-Object { $_.FullName -match 'x64' } | Select-Object -First 1
                if ($found) { return $found.FullName }
            }
        }
    }
    return $null
}

function Get-PeInfo {
    param([string]$Path)
    $bytes = [IO.File]::ReadAllBytes($Path)
    if ($bytes.Length -lt 0x40) { throw 'PE 过短' }
    $pe = [BitConverter]::ToInt32($bytes, 0x3C)
    if ($pe -lt 0 -or $pe + 24 -gt $bytes.Length) { throw 'PE 头越界' }
    $sig = [Text.Encoding]::ASCII.GetString($bytes, $pe, 4)
    if ($sig -ne "PE`0`0") { throw 'PE 签名不符' }
    $coff = $pe + 4
    $numSections = [BitConverter]::ToUInt16($bytes, $coff + 2)
    $optSize = [BitConverter]::ToUInt16($bytes, $coff + 16)
    $sectionStart = $coff + 20 + $optSize
    $sections = @{}
    for ($i = 0; $i -lt $numSections; $i++) {
        $offset = $sectionStart + $i * 40
        if ($offset + 40 -gt $bytes.Length) { break }
        $name = [Text.Encoding]::ASCII.GetString($bytes, $offset, 8).Trim([char]0)
        $rawSize = [BitConverter]::ToUInt32($bytes, $offset + 16)
        $rawPtr = [BitConverter]::ToUInt32($bytes, $offset + 20)
        $sections[$name] = [pscustomobject]@{ RawSize = $rawSize; RawPtr = $rawPtr }
    }
    return [pscustomobject]@{ Bytes = $bytes; Sections = $sections }
}

function Get-ReleaseBinaries {
    $roots = @(
        (Join-Path $projectRoot 'verthys-tauri\src-tauri\target\release'),
        (Join-Path $projectRoot 'verthys-tauri\src-tauri\binaries'),
        (Join-Path $projectRoot 'verthys-tauri\target\release'),
        (Join-Path $projectRoot 'build\release')
    )
    $files = New-Object System.Collections.Generic.List[object]
    foreach ($root in $roots) {
        if (-not (Test-Path -LiteralPath $root)) { continue }
        foreach ($file in (Get-ChildItem -LiteralPath $root -Recurse -File -ErrorAction SilentlyContinue)) {
            if ($file.Extension -in '.exe','.dll' -and $file.Length -gt 0 -and $file.Length -lt 64MB) {
                $files.Add($file)
            }
        }
    }
    return $files
}

try {
    $registered = Get-RegisteredCommands
    $policy = Get-PolicyEntries
    $policyNames = @($policy | ForEach-Object { $_.name })
    $appPermissionCommands = Get-AppPermissionCommands
    $capabilityText = if (Test-Path -LiteralPath (Join-Path $capabilitiesDir 'default.json')) {
        Get-Content -LiteralPath (Join-Path $capabilitiesDir 'default.json') -Raw -Encoding UTF8
    } else { '' }
    $capabilityNames = if ($capabilityText -match 'allow-app-commands') {
        $appPermissionCommands
    } else {
        Get-CapabilityAllowNames
    }
    $dumpbin = Get-Dumpbin

    # GATE-01 worker 导出表
    $worker = Get-WorkerBinary
    if (-not $worker) {
        Add-Result 'GATE-01' 'worker 导出表为空' 'SKIP' '未找到打包素材 worker（先执行 staging）'
    } elseif (-not $dumpbin) {
        Add-Result 'GATE-01' 'worker 导出表为空' 'SKIP' '未找到 dumpbin'
    } else {
        $exports = & $dumpbin /nologo /exports $worker 2>&1 | Out-String
        if ($exports -match 'Verthys_') {
            Add-Result 'GATE-01' 'worker 导出表为空' 'FAIL' "worker 含 Verthys_* 导出: $worker"
        } else {
            Add-Result 'GATE-01' 'worker 导出表为空' 'PASS' '无 Verthys_* 导出'
        }
    }

    # GATE-02 worker 导入表（静态链接后不得再依赖 verthys.dll）
    if (-not $worker) {
        Add-Result 'GATE-02' 'worker 导入表不含 verthys.dll' 'SKIP' '未找到打包素材 worker（先执行 staging）'
    } elseif (-not $dumpbin) {
        Add-Result 'GATE-02' 'worker 导入表不含 verthys.dll' 'SKIP' '未找到 dumpbin'
    } else {
        $imports = & $dumpbin /nologo /imports $worker 2>&1 | Out-String
        if ($imports -match 'verthys\.dll') {
            Add-Result 'GATE-02' 'worker 导入表不含 verthys.dll' 'FAIL' 'worker 仍导入 verthys.dll'
        } else {
            Add-Result 'GATE-02' 'worker 导入表不含 verthys.dll' 'PASS' '无 verthys.dll 导入'
        }
    }

    # GATE-03 常驻服务导入表白名单
    $service = Get-ServiceBinary
    if (-not $service) {
        Add-Result 'GATE-03' '常驻服务导入表白名单' 'SKIP' '未找到服务二进制'
    } elseif (-not $dumpbin) {
        Add-Result 'GATE-03' '常驻服务导入表白名单' 'SKIP' '未找到 dumpbin'
    } else {
        $forbidden = @('OpenSCManagerW','CreateServiceW','ChangeServiceConfigW','ChangeServiceConfig2W','DeleteService','StartServiceW','ControlService','AdjustTokenPrivileges','SetupDiCreateDeviceInfoList','SetupDiCallClassInstaller','SHCreateDirectoryExW','CopyFileW','MoveFileExW')
        $imports = & $dumpbin /nologo /imports $service 2>&1 | Out-String
        $hits = @($forbidden | Where-Object { $imports -match "\b$_\b" })
        if ($hits.Count -gt 0) {
            Add-Result 'GATE-03' '常驻服务导入表白名单' 'FAIL' ("禁止符号: " + ($hits -join ', '))
        } else {
            Add-Result 'GATE-03' '常驻服务导入表白名单' 'PASS' '无禁止符号'
        }
    }

    # GATE-04 policy -> capability
    $missingCap = @($policyNames | Where-Object { -not $capabilityNames.Contains($_) })
    $extraCap = @($capabilityNames | Where-Object { $policyNames -notcontains $_ })
    if ($missingCap.Count -eq 0 -and $extraCap.Count -eq 0) {
        Add-Result 'GATE-04' 'policy 与 capability 覆盖' 'PASS' '集合一致'
    } else {
        $detail = "policy 无 allow: $($missingCap.Count) [$($missingCap -join ', ')]; capability 无 policy: $($extraCap.Count) [$($extraCap -join ', ')]"
        Add-Result 'GATE-04' 'policy 与 capability 覆盖' 'FAIL' $detail
    }

    # GATE-05 注册 -> policy 双向
    $missingPolicy = @($registered | Where-Object { $policyNames -notcontains $_ })
    $extraPolicy = @($policyNames | Where-Object { $registered -notcontains $_ })
    if ($missingPolicy.Count -eq 0 -and $extraPolicy.Count -eq 0) {
        Add-Result 'GATE-05' '注册命令与策略表一致' 'PASS' "$($registered.Count) 条命令一致"
    } else {
        $detail = "注册未登记: $($missingPolicy.Count); 登记未注册: $($extraPolicy.Count)"
        Add-Result 'GATE-05' '注册命令与策略表一致' 'FAIL' $detail
    }

    # GATE-06 签名 pin
    $pin = $env:VERTHYS_PUBLISHER_SHA256
    if (-not $pin) {
        Add-Result 'GATE-06' '发布签名 pin' 'SKIP' 'VERTHYS_PUBLISHER_SHA256 未设置'
    } elseif ($pin -notmatch '^[0-9a-f]{64}$') {
        Add-Result 'GATE-06' '发布签名 pin' 'FAIL' 'pin 必须为 64 位小写十六进制'
    } else {
        Add-Result 'GATE-06' '发布签名 pin' 'PASS' '环境 pin 格式正确；二进制 pin 比对在 P1 接入'
    }

    # GATE-07 发布包文件
    $releaseBins = Get-ReleaseBinaries
    # PDB 只在会进入安装包的目录检查：target\release\deps 下的 PDB 是
    # Rust 构建中间物，不属于发布包，逐目录递归会把正常开发产物判红。
    $pdbRoots = @(
        (Join-Path $projectRoot 'verthys-tauri\src-tauri\binaries'),
        (Join-Path $projectRoot 'verthys-tauri\src-tauri\target\release\bundle')
    )
    $releasePdbs = New-Object System.Collections.Generic.List[object]
    foreach ($root in $pdbRoots) {
        if (-not (Test-Path -LiteralPath $root)) { continue }
        foreach ($file in (Get-ChildItem -LiteralPath $root -Recurse -File -Filter '*.pdb' -ErrorAction SilentlyContinue)) {
            $releasePdbs.Add($file)
        }
    }
    if ($releaseBins.Count -eq 0 -and $releasePdbs.Count -eq 0) {
        Add-Result 'GATE-07' '发布包不含 DLL/PDB/测试二进制' 'SKIP' '未找到 release 产物'
    } else {
        $bad = New-Object System.Collections.Generic.List[object]
        foreach ($bin in $releaseBins) {
            if ($bin.Name -eq 'verthys.dll' -or
                $bin.Name -in @('verthys_service_probe.exe','verthys_fake_service.exe')) {
                $bad.Add($bin)
            }
        }
        foreach ($pdb in $releasePdbs) {
            $bad.Add($pdb)
        }
        if ($bad.Count -gt 0) {
            Add-Result 'GATE-07' '发布包不含 DLL/PDB/测试二进制' 'FAIL' (($bad | ForEach-Object Name) -join ', ')
        } else {
            Add-Result 'GATE-07' '发布包不含 DLL/PDB/测试二进制' 'PASS' "$($releaseBins.Count) 个产物与 $($releasePdbs.Count) 个发布目录 PDB 检查通过"
        }
    }

    # GATE-08 测试后门字符串
    $testBackdoors = @('--allow-untrusted-parent','VERTHYS_TEST_MACHINE_LIMITER_BYPASS','test_ignore_client_auth','test_ignore_user_quota','test_allow_unsigned')
    $scanBins = @($releaseBins | Where-Object { $_.Extension -in '.exe','.dll' })
    if ($scanBins.Count -eq 0) {
        Add-Result 'GATE-08' 'release 不含测试后门字符串' 'SKIP' '未找到 release 产物'
    } else {
        $hits = New-Object System.Collections.Generic.List[string]
        foreach ($file in $scanBins) {
            $text = [Text.Encoding]::ASCII.GetString([IO.File]::ReadAllBytes($file.FullName))
            foreach ($needle in $testBackdoors) {
                if ($text.Contains($needle)) { $hits.Add("$($file.Name):$needle") }
            }
        }
        if ($hits.Count -gt 0) {
            Add-Result 'GATE-08' 'release 不含测试后门字符串' 'FAIL' (($hits | Select-Object -First 5) -join '; ')
        } else {
            Add-Result 'GATE-08' 'release 不含测试后门字符串' 'PASS' '未命中'
        }
    }

    # GATE-09 worker .vsec/.rhat 完整性（P1 起为硬门禁）
    if (-not $worker) {
        Add-Result 'GATE-09' 'worker .vsec/.rhat 完整性' 'FAIL' '未找到打包素材 worker（先执行 scripts/build/stage_bundle_assets.ps1）'
    } else {
        try {
            # 交付字节必须与 bundle manifest 记录的哈希一致，防止校验到
            # staging 目录里过期的 worker。
            $manifestPath = Join-Path $projectRoot 'verthys-tauri\src-tauri\bundle-assets.json'
            if (-not (Test-Path -LiteralPath $manifestPath -PathType Leaf)) {
                throw "bundle-assets.json 缺失: $manifestPath"
            }
            $manifest = Get-Content -LiteralPath $manifestPath -Raw -Encoding UTF8 | ConvertFrom-Json
            $manifestHash = [string]$manifest.worker.sha256
            if ([string]::IsNullOrEmpty($manifestHash)) {
                throw "bundle-assets.json 缺少 worker.sha256"
            }
            $actualHash = (Get-FileHash -LiteralPath $worker -Algorithm SHA256).Hash.ToLowerInvariant()
            if ($actualHash -ne $manifestHash.ToLowerInvariant()) {
                $shownManifest = $manifestHash.Substring(0, [Math]::Min(12, $manifestHash.Length))
                throw ("打包素材 worker 与清单不一致: actual={0} manifest={1}" -f
                    $actualHash.Substring(0, 12), $shownManifest)
            }

            $peInfo = Get-PeInfo $worker
            $hasVsec = $peInfo.Sections.ContainsKey('.vsec')
            $hasRhat = $peInfo.Sections.ContainsKey('.rhat')
            $vsecNonZero = $false
            if ($hasVsec) {
                $vsec = $peInfo.Sections['.vsec']
                $length = [Math]::Min(128, [int]$vsec.RawSize)
                for ($i = 0; $i -lt $length; $i++) {
                    if ($peInfo.Bytes[$vsec.RawPtr + $i] -ne 0) { $vsecNonZero = $true; break }
                }
            }

            $vsecOk = $false
            if ($hasVsec -and $vsecNonZero) {
                $vsecOk = Test-VsecBaseline -DllPath $worker
            }

            $rhatOk = $false
            $rhatDetail = 'rhat 缺失'
            if ($hasRhat) {
                $rhat = $peInfo.Sections['.rhat']
                $base = [int]$rhat.RawPtr
                # 以节 RawSize 为边界，防止 count/条目读到节外数据。
                $limit = [Math]::Min($peInfo.Bytes.Length, $base + [int]$rhat.RawSize)
                if ($base + 16 -le $limit) {
                    $magic = [Text.Encoding]::ASCII.GetString($peInfo.Bytes, $base, 4)
                    $version = [BitConverter]::ToUInt16($peInfo.Bytes, $base + 4)
                    $count = [BitConverter]::ToUInt16($peInfo.Bytes, $base + 6)
                    $expected = Get-ExpectedRhashCount
                    $entriesOk = (($base + 16 + 48 * $count) -le $limit)
                    $seen = New-Object 'System.Collections.Generic.HashSet[uint32]'
                    if ($entriesOk) {
                        for ($i = 0; $i -lt $count; $i++) {
                            $entry = $base + 16 + 48 * $i
                            $rva = [BitConverter]::ToUInt64($peInfo.Bytes, $entry)
                            $size = [BitConverter]::ToUInt32($peInfo.Bytes, $entry + 8)
                            $xIndex = [BitConverter]::ToUInt32($peInfo.Bytes, $entry + 12)
                            if ($rva -eq 0 -or $size -eq 0 -or $size -gt 65536 -or
                                $xIndex -ge $count -or -not $seen.Add($xIndex)) {
                                $entriesOk = $false
                                break
                            }
                        }
                    }
                    $rhatOk = ($magic -eq 'VRHT' -and $version -eq 1 -and $count -eq $expected -and $entriesOk)
                    $rhatDetail = "magic=$magic version=$version count=$count expected=$expected entriesOk=$entriesOk"
                } else {
                    $rhatDetail = '.rhat 节越界'
                }
            }

            if (-not ($vsecOk -and $rhatOk)) {
                Add-Result 'GATE-09' 'worker .vsec/.rhat 完整性' 'FAIL' "vsecOk=$vsecOk rhatOk=$rhatOk; $rhatDetail"
            } else {
                Add-Result 'GATE-09' 'worker .vsec/.rhat 完整性' 'PASS' ".vsec 基准有效，.rhat 覆盖 $((Get-ExpectedRhashCount)) 个 X 符号"
            }
        } catch {
            Add-Result 'GATE-09' 'worker .vsec/.rhat 完整性' 'FAIL' "PE/完整性解析失败: $($_.Exception.Message)"
        }
    }

    # GATE-10 网关/完整性/父校验绕过字符串
    $bypass = @('VERTHYS_GATEWAY_BYPASS','VERTHYS_SKIP_INTEGRITY','VERTHYS_SKIP_PARENT_CHECK','gateway_disabled')
    if ($scanBins.Count -eq 0) {
        Add-Result 'GATE-10' 'release 不含绕过字符串' 'SKIP' '未找到 release 产物'
    } else {
        $hits = New-Object System.Collections.Generic.List[string]
        foreach ($file in $scanBins) {
            $text = [Text.Encoding]::ASCII.GetString([IO.File]::ReadAllBytes($file.FullName))
            foreach ($needle in $bypass) {
                if ($text.Contains($needle)) { $hits.Add("$($file.Name):$needle") }
            }
        }
        if ($hits.Count -gt 0) {
            Add-Result 'GATE-10' 'release 不含绕过字符串' 'FAIL' (($hits | Select-Object -First 5) -join '; ')
        } else {
            Add-Result 'GATE-10' 'release 不含绕过字符串' 'PASS' '未命中'
        }
    }

    # GATE-11 分类台账
    $violations = @($policy | Where-Object {
        $_.reduces_protection -eq $true -and ($_.class -ne 'sensitive' -or $_.confirm -ne $true)
    })
    $sw = @($policy | Where-Object { $_.class -in @('sensitive','write') })
    $ledgerNames = Get-ClassificationLedgerNames
    $ledgerRows = Get-ClassificationLedgerRows
    $missingLedger = @($sw | Where-Object { -not $ledgerNames.Contains($_.name) })
    $ledgerMismatches = New-Object System.Collections.Generic.List[string]
    foreach ($row in $sw) {
        if (-not $ledgerRows.ContainsKey($row.name)) { continue }
        $ledger = $ledgerRows[$row.name]
        if ($ledger.class -ne $row.class) {
            $ledgerMismatches.Add("$($row.name): class $($ledger.class) != $($row.class)")
        }
        $policyReduces = if ($row.reduces_protection -eq $true) { 'true' } else { 'false' }
        if ($ledger.reduces -ne $policyReduces) {
            $ledgerMismatches.Add("$($row.name): reduces $($ledger.reduces) != $policyReduces")
        }
        if ($row.confirm -eq $true) {
            if ($ledger.confirm -ne 'true') {
                $ledgerMismatches.Add("$($row.name): confirm $($ledger.confirm) != true")
            }
        } elseif ($ledger.confirm -eq 'false') {
            # 与策略一致
        } elseif ($ledger.confirm -like 'conditional*') {
            if ([string]::IsNullOrEmpty([string]$row.confirm_when)) {
                $ledgerMismatches.Add("$($row.name): 台账为条件确认但策略无 confirm_when")
            }
        } else {
            $ledgerMismatches.Add("$($row.name): confirm $($ledger.confirm) != false")
        }
    }
    if ($violations.Count -gt 0) {
        Add-Result 'GATE-11' '安全降级分类台账' 'FAIL' "reduces_protection 但未 S+confirm: $($violations.Count)"
    } elseif ($missingLedger.Count -gt 0) {
        Add-Result 'GATE-11' '安全降级分类台账' 'FAIL' "台账缺少 S/W 命令: $($missingLedger.Count)"
    } elseif ($ledgerMismatches.Count -gt 0) {
        Add-Result 'GATE-11' '安全降级分类台账' 'FAIL' "台账字段漂移: $($ledgerMismatches -join '; ')"
    } else {
        Add-Result 'GATE-11' '安全降级分类台账' 'PASS' "$($sw.Count) 条 S/W 命令已登记且字段一致"
    }

    # GATE-12 capability 生成一致性
    $appPermission = Join-Path $srcTauri 'permissions\app.toml'
    $capabilityFile = Join-Path $capabilitiesDir 'default.json'
    $capabilityText = if (Test-Path -LiteralPath $capabilityFile) { Get-Content -LiteralPath $capabilityFile -Raw -Encoding UTF8 } else { '' }
    $aclManifest = Join-Path $srcTauri 'gen\schemas\acl-manifests.json'
    $aclAllowCount = -1
    if (Test-Path -LiteralPath $aclManifest) {
        try {
            $acl = Get-Content -LiteralPath $aclManifest -Raw -Encoding UTF8 | ConvertFrom-Json
            $aclAllow = $acl.'__app-acl__'.permissions.'allow-app-commands'.commands.allow
            if ($aclAllow) { $aclAllowCount = @($aclAllow).Count }
        } catch {
            $aclAllowCount = -2
        }
    }
    if (-not (Test-Path -LiteralPath $appPermission)) {
        Add-Result 'GATE-12' 'capability 生成一致性' 'FAIL' 'permissions/app.toml 缺失'
    } elseif ($appPermissionCommands.Count -eq 0) {
        Add-Result 'GATE-12' 'capability 生成一致性' 'FAIL' 'permissions/app.toml 未包含 commands.allow'
    } elseif ($capabilityText -notmatch 'allow-app-commands') {
        Add-Result 'GATE-12' 'capability 生成一致性' 'FAIL' 'default.json 未引用 allow-app-commands'
    } elseif ($aclAllowCount -eq -2) {
        Add-Result 'GATE-12' 'capability 生成一致性' 'FAIL' 'acl-manifests.json 解析失败'
    } elseif ($aclAllowCount -lt 0) {
        Add-Result 'GATE-12' 'capability 生成一致性' 'FAIL' 'acl-manifests.json 缺失或未包含 allow-app-commands'
    } elseif ($aclAllowCount -ne $appPermissionCommands.Count) {
        Add-Result 'GATE-12' 'capability 生成一致性' 'FAIL' "acl allow=$aclAllowCount 与 app.toml=$($appPermissionCommands.Count) 不一致"
    } else {
        Add-Result 'GATE-12' 'capability 生成一致性' 'PASS' "allow-app-commands 覆盖 $($appPermissionCommands.Count) 条命令"
    }

    # GATE-13 跨进程 Tier-1 集合
    try {
        $tier1 = Test-VerthysTier1Sets -RepoRoot $projectRoot
        if ($tier1.Ok) {
            Add-Result 'GATE-13' '跨进程 Tier-1 集合' 'PASS' $tier1.Detail
        } else {
            Add-Result 'GATE-13' '跨进程 Tier-1 集合' 'FAIL' $tier1.Detail
        }
    } catch {
        Add-Result 'GATE-13' '跨进程 Tier-1 集合' 'FAIL' "解析失败: $($_.Exception.Message)"
    }

    if ($Only.Count -gt 0) {
        $filtered = @($results | Where-Object { $Only -contains $_.Id })
        if ($filtered.Count -eq 0) {
            throw "未匹配任何门禁: $($Only -join ', ')"
        }
        $results = $filtered
    }

    $failed = @($results | Where-Object {
        $_.Status -in @('FAIL','WARN') -or ($Enforce -and $_.Status -eq 'SKIP')
    })
    $report = [pscustomobject]@{
        generated_at = (Get-Date).ToString('o')
        mode = if ($Enforce) { 'enforce' } else { 'report' }
        results = $results
        summary = [pscustomobject]@{
            pass = @($results | Where-Object Status -eq 'PASS').Count
            warn = @($results | Where-Object Status -eq 'WARN').Count
            fail = @($results | Where-Object Status -eq 'FAIL').Count
            skip = @($results | Where-Object Status -eq 'SKIP').Count
        }
    }
    New-Item -ItemType Directory -Force -Path $reportDir | Out-Null
    $reportPath = Join-Path $reportDir 'gate-report.json'
    $report | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath $reportPath -Encoding utf8

    Write-Host ''
    Write-Host ("汇总: PASS={0} WARN={1} FAIL={2} SKIP={3}" -f $report.summary.pass, $report.summary.warn, $report.summary.fail, $report.summary.skip)
    Write-Host "报告: $reportPath"
    if ($Enforce -and $failed.Count -gt 0) {
        Write-Host '门禁 Enforce 模式：存在 WARN/FAIL，退出码 1' -ForegroundColor Red
        exit 1
    }
    exit 0
} catch {
    Write-Host "门禁执行失败: $($_.Exception.Message)" -ForegroundColor Red
    exit 2
}
