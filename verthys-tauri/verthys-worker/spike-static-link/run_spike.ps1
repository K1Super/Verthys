# run_spike.ps1 - P1 static-link spike driver (S-1..S-6)
#
# What it proves:
#   S-1  Rust EXE map contains all core X-list symbols and PE has .pdata
#   S-2  rhash_gen patches .rhat into the static-linked EXE
#   S-3  .vsec injection produces three non-zero slots
#   S-4  Authenticode signing after .vsec does not invalidate hashed sections
#   S-5  integrity_verify_startup passes on clean, kills on .text tamper;
#        runtime_hash_scan detects an in-memory patch
#   S-6  WinVerifyTrust accepts the signed EXE and rejects a patched copy
#
# Usage:
#   pwsh -File run_spike.ps1 [-BuildDir <path>] [-Config Release] [-SkipBuild]
#
# The script is intentionally ASCII-only so Windows PowerShell 5.1 and
# PowerShell 7 can parse it without a BOM.

param(
    [string]$BuildDir = "",
    [string]$Config = "Release",
    [switch]$SkipBuild
)

$ErrorActionPreference = "Stop"
Set-StrictMode -Version 3.0

$SpikeDir = $PSScriptRoot
$RepoRoot = (Resolve-Path -LiteralPath (Join-Path $SpikeDir "..\..\..")).Path
if ([string]::IsNullOrWhiteSpace($BuildDir)) {
    $BuildDir = Join-Path $RepoRoot "build_test"
}
$BuildDir = (Resolve-Path -LiteralPath $BuildDir).Path

. (Join-Path $RepoRoot "scripts\lib\vsec.ps1")
. (Join-Path $RepoRoot "scripts\lib\release_signing.ps1")

$XList = @(
    "verthys_random_bytes",
    "verthys_generichash",
    "verthys_hmac_sha256",
    "integrity_verify_startup",
    "emergency_report",
    "emergency_trigger",
    "runtime_hash_scan",
    "vty_vault_create_internal",
    "vty_vault_open_internal",
    "vty_vault_open_recovery",
    "vty_chunk_seal",
    "vty_chunk_open",
    "vty_repo_add",
    "vty_repo_read",
    "vty_module_unlock"
)

function Write-Gate {
    param(
        [Parameter(Mandatory = $true)][string]$Id,
        [Parameter(Mandatory = $true)][bool]$Pass,
        [Parameter(Mandatory = $true)][string]$Detail
    )
    $label = if ($Pass) { "PASS" } else { "FAIL" }
    $color = if ($Pass) { "Green" } else { "Red" }
    Write-Host ("[{0}] {1} {2}" -f $label, $Id, $Detail) -ForegroundColor $color
}

function Get-PeLayout {
    param([Parameter(Mandatory = $true)][string]$Path)

    $bytes = [System.IO.File]::ReadAllBytes($Path)
    if ($bytes.Length -lt 0x40) { throw "PE too small: $Path" }
    if ($bytes[0] -ne 0x4D -or $bytes[1] -ne 0x5A) { throw "not MZ: $Path" }

    $eLfanew = [System.BitConverter]::ToInt32($bytes, 0x3C)
    if ($eLfanew -le 0 -or $eLfanew + 24 -gt $bytes.Length) { throw "bad e_lfanew: $Path" }
    if ($bytes[$eLfanew] -ne 0x50 -or $bytes[$eLfanew + 1] -ne 0x45) { throw "not PE: $Path" }

    $numSections = [System.BitConverter]::ToUInt16($bytes, $eLfanew + 6)
    $optSize = [System.BitConverter]::ToUInt16($bytes, $eLfanew + 20)
    $optStart = $eLfanew + 24
    $magic = [System.BitConverter]::ToUInt16($bytes, $optStart)
    if ($magic -ne 0x20B) { throw ("not PE32+: 0x{0:X4}" -f $magic) }

    $imageBase = [System.BitConverter]::ToUInt64($bytes, $optStart + 24)
    $numDirs = [System.BitConverter]::ToUInt32($bytes, $optStart + 108)
    $exceptionRva = 0
    $exceptionSize = 0
    if ($numDirs -gt 3) {
        $exceptionRva = [System.BitConverter]::ToUInt32($bytes, $optStart + 112 + 3 * 8)
        $exceptionSize = [System.BitConverter]::ToUInt32($bytes, $optStart + 112 + 3 * 8 + 4)
    }

    $secStart = $optStart + $optSize
    $sections = @()
    for ($i = 0; $i -lt $numSections; $i++) {
        $off = $secStart + 40 * $i
        $name = [System.Text.Encoding]::ASCII.GetString($bytes, $off, 8).TrimEnd([char]0)
        $virtualSize = [System.BitConverter]::ToUInt32($bytes, $off + 8)
        $virtualAddress = [System.BitConverter]::ToUInt32($bytes, $off + 12)
        $rawSize = [System.BitConverter]::ToUInt32($bytes, $off + 16)
        $rawPtr = [System.BitConverter]::ToUInt32($bytes, $off + 20)
        $sections += [pscustomobject]@{
            Name           = $name
            VirtualSize    = $virtualSize
            VirtualAddress = $virtualAddress
            RawSize        = $rawSize
            RawPtr         = $rawPtr
        }
    }

    return [pscustomobject]@{
        Bytes         = $bytes
        ImageBase     = $imageBase
        Sections      = $sections
        ExceptionRva  = $exceptionRva
        ExceptionSize = $exceptionSize
    }
}

function Convert-RvaToFileOffset {
    param(
        [Parameter(Mandatory = $true)]$Layout,
        [Parameter(Mandatory = $true)][uint32]$Rva
    )
    foreach ($section in $Layout.Sections) {
        $span = [Math]::Max([uint64]$section.VirtualSize, [uint64]$section.RawSize)
        if ($Rva -ge $section.VirtualAddress -and
            [uint64]$Rva -lt ([uint64]$section.VirtualAddress + $span)) {
            $delta = [uint64]$Rva - [uint64]$section.VirtualAddress
            if ($delta -lt $section.RawSize) {
                return [int]([uint64]$section.RawPtr + $delta)
            }
        }
    }
    return -1
}

function Get-MapSymbols {
    param([Parameter(Mandatory = $true)][string]$Path)

    $symbols = @{}
    $inPublics = $false
    foreach ($line in [System.IO.File]::ReadLines($Path)) {
        if ($line -match "Publics by Value") { $inPublics = $true; continue }
        if (-not $inPublics) { continue }
        if ($line -match "^\s*Static symbols") { break }

        $match = [regex]::Match(
            $line,
            "^\s+([0-9A-Fa-f]{4}):([0-9A-Fa-f]{8})\s+(\S+)\s+([0-9A-Fa-f]{8,16})\b")
        if (-not $match.Success) { continue }

        $name = $match.Groups[3].Value
        if ($symbols.ContainsKey($name)) { continue }
        $symbols[$name] = [pscustomobject]@{
            Section = [Convert]::ToInt32($match.Groups[1].Value, 16)
            Offset  = [Convert]::ToUInt32($match.Groups[2].Value, 16)
            RvaBase = [Convert]::ToUInt64($match.Groups[4].Value, 16)
        }
    }
    return $symbols
}

function Get-DecimalMetric {
    param(
        [Parameter(Mandatory = $true)][string]$Text,
        [Parameter(Mandatory = $true)][string]$Name
    )
    $match = [regex]::Match($Text, "$Name=(-?[0-9]+)")
    if ($match.Success) { return [int64]$match.Groups[1].Value }
    return $null
}

function Get-HexMetric {
    param(
        [Parameter(Mandatory = $true)][string]$Text,
        [Parameter(Mandatory = $true)][string]$Name
    )
    $match = [regex]::Match($Text, "$Name=(0x[0-9A-Fa-f]+)")
    if ($match.Success) { return [uint32]$match.Groups[1].Value }
    return $null
}

Write-Host "P1 static-link spike"
Write-Host ("  repo      = {0}" -f $RepoRoot)
Write-Host ("  build dir = {0}" -f $BuildDir)
Write-Host ("  config    = {0}" -f $Config)

if (-not $SkipBuild) {
    $cmake = Get-Command cmake.exe -ErrorAction SilentlyContinue
    if ($null -eq $cmake) { $cmake = Get-Command cmake -ErrorAction SilentlyContinue }
    if ($null -eq $cmake) { throw "cmake not found on PATH" }

    Write-Host "[build] verthys_core_static"
    & $cmake.Source --build $BuildDir --config $Config --target verthys_core_static
    if ($LASTEXITCODE -ne 0) { throw "cmake build verthys_core_static failed" }

    $cargo = Get-Command cargo.exe -ErrorAction SilentlyContinue
    if ($null -eq $cargo) { $cargo = Get-Command cargo -ErrorAction SilentlyContinue }
    if ($null -eq $cargo) { throw "cargo not found on PATH" }
}

$coreLib = Get-ChildItem -LiteralPath $BuildDir -Recurse -Filter "verthys_core_static.lib" -File |
    Where-Object { $_.FullName -match "\\$Config\\" } |
    Select-Object -First 1
if ($null -eq $coreLib) { throw "verthys_core_static.lib not found under $BuildDir" }

$flatccLib = Get-ChildItem -LiteralPath $BuildDir -Recurse -Filter "flatccrt.lib" -File |
    Where-Object { $_.FullName -match "\\$Config\\" } |
    Select-Object -First 1
if ($null -eq $flatccLib) { throw "flatccrt.lib not found under $BuildDir" }

$sodiumLib = Get-ChildItem -LiteralPath $BuildDir -Recurse -Filter "libsodium.lib" -File |
    Where-Object { $_.FullName -match "\\$Config\\" } |
    Select-Object -First 1
if ($null -eq $sodiumLib) { throw "libsodium.lib not found under $BuildDir" }

$rhashGen = Get-ChildItem -LiteralPath $BuildDir -Recurse -Filter "rhash_gen.exe" -File |
    Where-Object { $_.FullName -match "\\$Config\\" } |
    Select-Object -First 1
if ($null -eq $rhashGen) { throw "rhash_gen.exe not found under $BuildDir" }

$env:VERTHYS_CORE_LIB_DIR = $coreLib.Directory.FullName
$env:VERTHYS_THIRD_PARTY_LIB_DIR = $flatccLib.Directory.FullName
$MapPath = Join-Path $SpikeDir "target\release\verthys-static-link-spike.map"
$env:VERTHYS_SPIKE_MAP_PATH = $MapPath

if (-not $SkipBuild) {
    Write-Host "[build] verthys-static-link-spike (release)"
    Push-Location $SpikeDir
    try {
        & cargo build --release
        if ($LASTEXITCODE -ne 0) { throw "cargo build --release failed" }
    } finally {
        Pop-Location
    }
}

$Exe = Join-Path $SpikeDir "target\release\verthys-static-link-spike.exe"
if (-not (Test-Path -LiteralPath $Exe -PathType Leaf)) { throw "spike exe not found: $Exe" }
if (-not (Test-Path -LiteralPath $MapPath -PathType Leaf)) { throw "link map not found: $MapPath" }

# ---------- S-1: map symbols + .pdata ----------
$layout = Get-PeLayout -Path $Exe
$mapSymbols = Get-MapSymbols -Path $MapPath
$missing = @()
$symbolRvas = [ordered]@{}
foreach ($name in $XList) {
    if (-not $mapSymbols.ContainsKey($name)) {
        $missing += $name
        continue
    }
    $symbol = $mapSymbols[$name]
    $rva = [uint64]$symbol.RvaBase - [uint64]$layout.ImageBase
    if ($symbol.Section -ne 1 -or $rva -eq 0 -or $rva -gt [uint32]::MaxValue) {
        $missing += ("{0}(sec={1},rva=0x{2:X})" -f $name, $symbol.Section, $rva)
        continue
    }
    $symbolRvas[$name] = [uint32]$rva
}

$pdataBegins = @{}
$pdataCount = 0
if ($layout.ExceptionSize -ge 12) {
    $pdataOff = Convert-RvaToFileOffset -Layout $layout -Rva $layout.ExceptionRva
    if ($pdataOff -ge 0) {
        $pdataCount = [int]($layout.ExceptionSize / 12)
        for ($i = 0; $i -lt $pdataCount; $i++) {
            $begin = [System.BitConverter]::ToUInt32($layout.Bytes, $pdataOff + $i * 12)
            $pdataBegins[[string]$begin] = $true
        }
    }
}
$pdataHits = 0
foreach ($rva in $symbolRvas.Values) {
    if ($pdataBegins.ContainsKey([string]$rva)) { $pdataHits++ }
}
$s1Pass = ($missing.Count -eq 0) -and ($pdataCount -gt 0)
Write-Gate "S-1" $s1Pass ("symbols={0}/{1} pdata_entries={2} pdata_hits={3} missing={4}" -f
    $symbolRvas.Count, $XList.Count, $pdataCount, $pdataHits, ($missing -join ","))
if (-not $s1Pass) { exit 1 }

# ---------- S-2: rhash_gen .rhat patch ----------
$rhashOutput = & $rhashGen.FullName --patch $Exe --map $MapPath --xlist core 2>&1
$rhashExit = $LASTEXITCODE
$rhashText = ($rhashOutput | Out-String).Trim()
$layoutAfterRhash = Get-PeLayout -Path $Exe
$rhatSection = $layoutAfterRhash.Sections | Where-Object { $_.Name -eq ".rhat" } | Select-Object -First 1
$rhatMagic = ""
$rhatVersion = 0
$rhatCount = 0
if ($null -ne $rhatSection) {
    $rhatMagic = [System.Text.Encoding]::ASCII.GetString($layoutAfterRhash.Bytes, $rhatSection.RawPtr, 4)
    $rhatVersion = [System.BitConverter]::ToUInt16($layoutAfterRhash.Bytes, $rhatSection.RawPtr + 4)
    $rhatCount = [System.BitConverter]::ToUInt16($layoutAfterRhash.Bytes, $rhatSection.RawPtr + 6)
}
$s2Pass = ($rhashExit -eq 0) -and ($rhatMagic -eq "VRHT") -and
          ($rhatVersion -eq 1) -and ($rhatCount -eq $XList.Count)
Write-Gate "S-2" $s2Pass ("exit={0} magic={1} version={2} count={3}/{4}" -f
    $rhashExit, $rhatMagic, $rhatVersion, $rhatCount, $XList.Count)
if (-not $s2Pass) {
    Write-Host $rhashText
    exit 1
}

# ---------- S-3: .vsec injection ----------
Update-VsecBaseline -DllPath $Exe
$vsecTest = Test-VsecBaseline -DllPath $Exe
$layoutVsec = Get-PeLayout -Path $Exe
$vsecSection = $layoutVsec.Sections | Where-Object { $_.Name -eq ".vsec" } | Select-Object -First 1
if ($null -eq $vsecSection) { throw ".vsec section missing after injection" }
$vsecBlob = New-Object byte[] 128
[Array]::Copy($layoutVsec.Bytes, $vsecSection.RawPtr, $vsecBlob, 0, 128)
$vsecMagic = [System.Text.Encoding]::ASCII.GetString($vsecBlob, 0, 4)
$vsecVersion = [System.BitConverter]::ToUInt16($vsecBlob, 4)
$slotsNonZero = @()
for ($slot = 0; $slot -lt 3; $slot++) {
    $start = 8 + $slot * 32
    $nonZero = $false
    for ($i = 0; $i -lt 32; $i++) {
        if ($vsecBlob[$start + $i] -ne 0) { $nonZero = $true; break }
    }
    $slotsNonZero += $nonZero
}
$s3Pass = $vsecTest -and ($vsecMagic -eq "VESC") -and
          ($vsecVersion -ge 2) -and ($slotsNonZero -notcontains $false)
Write-Gate "S-3" $s3Pass ("test={0} magic={1} version={2} slots_nonzero={3}" -f
    $vsecTest, $vsecMagic, $vsecVersion, ($slotsNonZero -join ","))
if (-not $s3Pass) { exit 1 }

# ---------- S-4: sign after .vsec ----------
$signing = Resolve-VerthysReleaseSigning
if (-not $signing.Enabled) { throw "no publisher certificate configured" }
Invoke-VerthysAuthenticodeSign -Path $Exe -Certificate $signing.Certificate
Assert-VerthysAuthenticodeSignature -Path $Exe -ExpectedSha256 $signing.PublisherSha256 | Out-Null
$vsecAfterSign = Test-VsecBaseline -DllPath $Exe
$signature = Get-AuthenticodeSignature -LiteralPath $Exe
$signerSubject = if ($null -ne $signature.SignerCertificate) { $signature.SignerCertificate.Subject } else { "" }
$s4Pass = $vsecAfterSign -and ($signature.Status -eq "Valid") -and
          ($null -ne $signature.SignerCertificate)
Write-Gate "S-4" $s4Pass ("vsec_after_sign={0} status={1} signer={2}" -f
    $vsecAfterSign, $signature.Status, $signerSubject)
if (-not $s4Pass) { exit 1 }

# ---------- S-5: clean pass + file/memory tamper ----------
$cleanVsecOutput = & $Exe --vsec-only 2>&1
$cleanVsecExit = $LASTEXITCODE
$cleanVsecText = ($cleanVsecOutput | Out-String).Trim()
$cleanVsecRc = Get-DecimalMetric -Text $cleanVsecText -Name "vsec_rc"

$cleanRhatOutput = & $Exe --rhat-only 2>&1
$cleanRhatExit = $LASTEXITCODE
$cleanRhatText = ($cleanRhatOutput | Out-String).Trim()
$cleanRhatMismatch = Get-DecimalMetric -Text $cleanRhatText -Name "rhat_mismatches"

$memoryOutput = & $Exe --rhat-memory 2>&1
$memoryExit = $LASTEXITCODE
$memoryText = ($memoryOutput | Out-String).Trim()
$memoryBefore = Get-DecimalMetric -Text $memoryText -Name "rhat_before"
$memoryAfter = Get-DecimalMetric -Text $memoryText -Name "rhat_after_tamper"

$tamperDir = Join-Path $env:TEMP ("verthys_spike_tamper_" + [guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Path $tamperDir -Force | Out-Null
$tamperVsecExit = $null
try {
    $tamperExe = Join-Path $tamperDir "verthys-static-link-spike.exe"
    Copy-Item -LiteralPath $Exe -Destination $tamperExe -Force

    $tamperLayout = Get-PeLayout -Path $tamperExe
    $targetRva = $symbolRvas["vty_repo_read"]
    $textSection = $tamperLayout.Sections | Where-Object { $_.Name -eq ".text" } | Select-Object -First 1
    if ($null -eq $textSection) { throw ".text section missing" }
    $fileOffset = [int]([uint64]$textSection.RawPtr +
        ([uint64]$targetRva - [uint64]$textSection.VirtualAddress))
    if ($fileOffset -lt 0 -or $fileOffset -ge $tamperLayout.Bytes.Length) {
        throw "tamper offset out of range"
    }
    $tamperBytes = [System.IO.File]::ReadAllBytes($tamperExe)
    $tamperBytes[$fileOffset] = $tamperBytes[$fileOffset] -bxor 0xFF
    [System.IO.File]::WriteAllBytes($tamperExe, $tamperBytes)

    $tamperVsecOutput = & $tamperExe --vsec-only 2>&1
    $tamperVsecExit = $LASTEXITCODE

    $s5Pass = ($cleanVsecExit -eq 0) -and ($cleanVsecRc -eq 0) -and
              ($cleanRhatExit -eq 0) -and ($cleanRhatMismatch -eq 0) -and
              ($memoryExit -eq 0) -and ($memoryBefore -eq 0) -and
              ($null -ne $memoryAfter) -and ($memoryAfter -gt 0) -and
              ($tamperVsecExit -ne 0)
    Write-Gate "S-5" $s5Pass ("clean_vsec_exit={0} vsec_rc={1} clean_rhat_exit={2} rhat_mismatches={3} memory_before={4} memory_after={5} file_tamper_exit={6}" -f
        $cleanVsecExit, $cleanVsecRc, $cleanRhatExit, $cleanRhatMismatch,
        $memoryBefore, $memoryAfter, $tamperVsecExit)

    # ---------- S-6: self signature ----------
    $selfOutput = & $Exe --self-sign 2>&1
    $selfExit = $LASTEXITCODE
    $selfText = ($selfOutput | Out-String).Trim()
    $selfRc = Get-HexMetric -Text $selfText -Name "winverifytrust_rc"

    $tamperSelfOutput = & $tamperExe --self-sign 2>&1
    $tamperSelfExit = $LASTEXITCODE
    $tamperSelfText = ($tamperSelfOutput | Out-String).Trim()
    $tamperSelfRc = Get-HexMetric -Text $tamperSelfText -Name "winverifytrust_rc"

    $s6Pass = ($selfExit -eq 0) -and ($selfRc -eq 0) -and
              ($tamperSelfExit -ne 0) -and ($null -ne $tamperSelfRc) -and
              ($tamperSelfRc -ne 0)
    Write-Gate "S-6" $s6Pass ("clean_exit={0} clean_rc=0x{1:X8} tamper_exit={2} tamper_rc=0x{3:X8}" -f
        $selfExit, $selfRc, $tamperSelfExit, $tamperSelfRc)

    $allPass = $s1Pass -and $s2Pass -and $s3Pass -and $s4Pass -and $s5Pass -and $s6Pass

    $evidenceDir = Join-Path $RepoRoot "build\spike-static-link"
    New-Item -ItemType Directory -Path $evidenceDir -Force | Out-Null
    $evidencePath = Join-Path $evidenceDir "evidence.json"
    $evidence = [ordered]@{
        spike      = "P1 verthys_core_static Rust link"
        timestamp  = (Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ")
        build_dir  = $BuildDir
        config     = $Config
        core_lib   = $coreLib.FullName
        flatcc_lib = $flatccLib.FullName
        sodium_lib = $sodiumLib.FullName
        exe        = $Exe
        map        = $MapPath
        s1         = [ordered]@{
            pass           = $s1Pass
            symbols        = $symbolRvas
            missing        = $missing
            pdata_entries  = $pdataCount
            pdata_hits     = $pdataHits
        }
        s2         = [ordered]@{
            pass          = $s2Pass
            exit          = $rhashExit
            output        = $rhashText
            rhat_magic    = $rhatMagic
            rhat_version  = $rhatVersion
            rhat_count    = $rhatCount
        }
        s3         = [ordered]@{
            pass          = $s3Pass
            test_vsec     = $vsecTest
            magic         = $vsecMagic
            version       = $vsecVersion
            slots_nonzero = $slotsNonZero
        }
        s4         = [ordered]@{
            pass              = $s4Pass
            signer            = $signerSubject
            publisher_sha256  = $signing.PublisherSha256
            vsec_after_sign   = $vsecAfterSign
            signature_status  = [string]$signature.Status
        }
        s5         = [ordered]@{
            pass                  = $s5Pass
            clean_vsec_exit       = $cleanVsecExit
            clean_vsec_rc         = $cleanVsecRc
            clean_rhat_exit       = $cleanRhatExit
            clean_rhat_mismatches = $cleanRhatMismatch
            memory_tamper_exit    = $memoryExit
            memory_before         = $memoryBefore
            memory_after          = $memoryAfter
            file_tamper_exit      = $tamperVsecExit
        }
        s6         = [ordered]@{
            pass          = $s6Pass
            clean_exit    = $selfExit
            clean_rc      = $selfRc
            tampered_exit = $tamperSelfExit
            tampered_rc   = $tamperSelfRc
        }
        result     = if ($allPass) { "PASS" } else { "FAIL" }
    }
    $json = $evidence | ConvertTo-Json -Depth 8
    [System.IO.File]::WriteAllText(
        $evidencePath,
        $json,
        (New-Object System.Text.UTF8Encoding($false)))
    Write-Host ("[evidence] {0}" -f $evidencePath)

    if (-not $allPass) {
        Write-Host "SPIKE RESULT: FAIL" -ForegroundColor Red
        exit 1
    }
    Write-Host "SPIKE RESULT: PASS" -ForegroundColor Green
    exit 0
} finally {
    if (Test-Path -LiteralPath $tamperDir) {
        Remove-Item -LiteralPath $tamperDir -Recurse -Force -ErrorAction SilentlyContinue
    }
}
