# scripts/lib/ci_signing.ps1 - CI-only ephemeral signing + static library staging
#
# ASCII only: Windows PowerShell 5.1 decodes BOM-less files with the ANSI code
# page. Keep this file ASCII.
#
# CI lanes do not carry the production code-signing certificate. They build the
# static core and worker, so they still need:
#   - VERTHYS_CORE_LIB_DIR: the three Release static libraries
#   - VERTHYS_PUBLISHER_SHA256: the compile-time publisher pin
# This helper creates an ephemeral self-signed code-signing certificate, exports
# it to a temporary PFX, resolves the existing signing module and returns the
# signing context. Workflows then sign the worker with that certificate before
# staging, keeping the same fail-closed shape as the local build.

function Initialize-VerthysCiSigning {
    param([string]$Root = "")

    if ([string]::IsNullOrEmpty($Root)) {
        $Root = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
    }
    . (Join-Path $Root "scripts\lib\release_signing.ps1")

    $ephemeral = $false
    $certThumbprint = ""
    $trustedRoot = $false
    try {
        if ([string]::IsNullOrEmpty($env:VERTHYS_SIGNING_PFX) -and
            [string]::IsNullOrEmpty($env:VERTHYS_SIGNING_THUMBPRINT)) {
            # Ephemeral GitHub runners have no interactive session; a Root store
            # write can block on Cryptnet root auto-update. Disable the update on
            # the disposable runner before writing the ephemeral trust anchor.
            if ($env:GITHUB_ACTIONS -eq "true") {
                $authRootPolicy = "HKLM:\SOFTWARE\Policies\Microsoft\SystemCertificates\AuthRoot"
                New-Item -Path $authRootPolicy -Force | Out-Null
                Set-ItemProperty -Path $authRootPolicy -Name "DisableRootAutoUpdate" `
                    -Value 1 -Type DWord
                Write-Host "[ci-sign] root auto-update disabled"
            }
            Write-Host "[ci-sign] create ephemeral code-signing certificate"
            $cert = New-SelfSignedCertificate `
                -Type CodeSigningCert `
                -Subject "CN=Verthys CI Ephemeral" `
                -KeyUsage DigitalSignature `
                -KeyExportPolicy Exportable `
                -KeyAlgorithm RSA `
                -KeyLength 2048 `
                -Provider "Microsoft Software Key Storage Provider" `
                -CertStoreLocation "Cert:\CurrentUser\My" `
                -NotAfter (Get-Date).AddDays(2)
            # Track the cert as soon as it exists so any later failure in this
            # block (trust/export/resolve) reclaims it via the catch below.
            $certThumbprint = $cert.Thumbprint
            $ephemeral = $true
            Write-Host "[ci-sign] certificate created: $certThumbprint"
            $plain = [Guid]::NewGuid().ToString("N")
            $tempRoot = if ([string]::IsNullOrEmpty($env:RUNNER_TEMP)) {
                [System.IO.Path]::GetTempPath()
            } else {
                $env:RUNNER_TEMP
            }
            # A self-signed code-signing cert must be trusted in CurrentUser Root
            # before WinVerifyTrust reports Valid for the signed worker;
            # TrustedPeople alone is insufficient. certutil -user imports without
            # UI on a headless runner.
            # Headless trust write: the X509Store API has no UI prompt path, so a
            # non-interactive runner cannot block on a confirmation dialog.
            Write-Host "[ci-sign] trust certificate in CurrentUser Root"
            $rootStore = [System.Security.Cryptography.X509Certificates.X509Store]::new(
                "Root", "CurrentUser")
            try {
                $rootStore.Open([System.Security.Cryptography.X509Certificates.OpenFlags]::ReadWrite)
                $rootStore.Add($cert)
            } finally {
                $rootStore.Close()
            }
            $trustedRoot = $true
            Write-Host "[ci-sign] certificate trusted"
            $pfx = Join-Path $tempRoot ("verthys-ci-" + $plain + ".pfx")
            Write-Host "[ci-sign] export PFX"
            $secure = ConvertTo-SecureString -String $plain -Force -AsPlainText
            Export-PfxCertificate -Cert $cert -FilePath $pfx -Password $secure | Out-Null
            $env:VERTHYS_SIGNING_PFX = $pfx
            $env:VERTHYS_SIGNING_PFX_PASSWORD = $plain
        }

        $signing = Resolve-VerthysReleaseSigning -Required
        $env:VERTHYS_PUBLISHER_SHA256 = $signing.PublisherSha256
        Write-Host "[ci-sign] signing context ready"
        return [pscustomobject]@{
            Signing         = $signing
            Ephemeral       = $ephemeral
            CertThumbprint  = $certThumbprint
            TrustedRoot     = $trustedRoot
        }
    } catch {
        # Initialization can fail after the cert/PFX/env exist but before the
        # caller receives a context; reclaim them here so the job does not leak
        # a trusted ephemeral publisher.
        if ($ephemeral) {
            Remove-VerthysCiSigning -CiSigning ([pscustomobject]@{
                Ephemeral      = $true
                CertThumbprint = $certThumbprint
                TrustedRoot    = $trustedRoot
            })
        }
        throw
    }
}

function Remove-VerthysCiSigning {
    param($CiSigning)
    if ($null -ne $CiSigning -and $CiSigning.Ephemeral) {
        if ($CiSigning.TrustedRoot -and $CiSigning.CertThumbprint) {
            $rootStore = [System.Security.Cryptography.X509Certificates.X509Store]::new(
                "Root", "CurrentUser")
            try {
                $rootStore.Open([System.Security.Cryptography.X509Certificates.OpenFlags]::ReadWrite)
                foreach ($entry in @($rootStore.Certificates)) {
                    if ($entry.Thumbprint -eq $CiSigning.CertThumbprint) {
                        $rootStore.Remove($entry)
                    }
                }
            } finally {
                $rootStore.Close()
            }
        }
        if ($CiSigning.CertThumbprint) {
            Remove-Item -LiteralPath ("Cert:\CurrentUser\My\" + $CiSigning.CertThumbprint) `
                -Force -ErrorAction SilentlyContinue
        }
        if ($env:VERTHYS_SIGNING_PFX -and (Test-Path -LiteralPath $env:VERTHYS_SIGNING_PFX)) {
            Remove-Item -LiteralPath $env:VERTHYS_SIGNING_PFX -Force -ErrorAction SilentlyContinue
        }
        Remove-Item Env:VERTHYS_SIGNING_PFX -ErrorAction SilentlyContinue
        Remove-Item Env:VERTHYS_SIGNING_PFX_PASSWORD -ErrorAction SilentlyContinue
        Remove-Item Env:VERTHYS_PUBLISHER_SHA256 -ErrorAction SilentlyContinue
    }
}

function Stage-VerthysCiWorkerLibs {
    param(
        [Parameter(Mandatory = $true)][string]$SearchRoot,
        [string]$Root = ""
    )

    if ([string]::IsNullOrEmpty($Root)) {
        $Root = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
    }
    $libDir = Join-Path $Root "build\worker-libs"
    New-Item -ItemType Directory -Path $libDir -Force | Out-Null
    $hits = @()
    foreach ($name in @("verthys_core_static.lib", "flatccrt.lib", "libsodium.lib")) {
        $candidates = @(Get-ChildItem -LiteralPath $SearchRoot -Recurse -File -Filter $name -ErrorAction SilentlyContinue |
            Where-Object { $_.FullName -notmatch '\\worker-libs\\' })
        # Prefer Release; a Debug-only tree fails closed instead of linking a
        # debug CRT into the release worker. Ninja single-config outputs may
        # legitimately have no Release directory segment, so only \Debug\ is
        # rejected.
        $hit = $candidates |
            Where-Object { $_.FullName -notmatch '\\Debug\\' } |
            Select-Object -First 1
        if (-not $hit -and $candidates.Count -gt 0) {
            throw ("CI worker release build found only Debug libraries: {0}" -f
                (($candidates | ForEach-Object FullName) -join '; '))
        }
        if (-not $hit) {
            throw "CI worker library missing: $name under $SearchRoot"
        }
        $hits += $hit
    }
    foreach ($hit in $hits) {
        Copy-Item -LiteralPath $hit.FullName -Destination $libDir -Force
    }
    $env:VERTHYS_CORE_LIB_DIR = $libDir
    Remove-Item Env:VERTHYS_THIRD_PARTY_LIB_DIR -ErrorAction SilentlyContinue
    # GitHub Actions does not inherit $env: across steps; publish the directory
    # through GITHUB_ENV so later worker test/clippy/AST steps find the same libs.
    if (-not [string]::IsNullOrEmpty($env:GITHUB_ENV)) {
        [System.IO.File]::AppendAllText(
            $env:GITHUB_ENV,
            ("VERTHYS_CORE_LIB_DIR={0}`n" -f $libDir),
            (New-Object System.Text.UTF8Encoding($false)))
    }
    return $libDir
}

# Runtime hash X list is derived from runtime_hash.h; CI keeps no second copy.
function Get-VerthysCiRhashSymbols {
    param([Parameter(Mandatory = $true)][string]$Root)

    $header = Join-Path $Root "core\src\security\integrity\runtime_hash.h"
    if (-not (Test-Path -LiteralPath $header -PathType Leaf)) {
        throw "CI runtime hash header missing: $header"
    }
    $symbols = New-Object System.Collections.Generic.List[string]
    $inList = $false
    foreach ($line in (Get-Content -LiteralPath $header)) {
        if ($line -match '#define\s+VERTHYS_RUNTIME_HASH_FUNCS') { $inList = $true; continue }
        if (-not $inList) { continue }
        $match = [regex]::Match($line, '^\s*X\(\s*([A-Za-z0-9_]+)\s*\)')
        if ($match.Success) {
            $symbols.Add($match.Groups[1].Value)
            continue
        }
        if ($line.Trim() -eq '' -or $line -match '^\s*(//|/\*|\*)') { continue }
        break
    }
    if ($symbols.Count -eq 0) { throw "CI runtime hash header has no X entries: $header" }
    return $symbols
}

# Validate .rhat structure after rhash_gen and before .vsec injection, so a
# patch that points at the wrong image never reaches the shipped bytes.
function Assert-VerthysCiRhat {
    param(
        [Parameter(Mandatory = $true)]$Snapshot,
        [Parameter(Mandatory = $true)][int]$ExpectedCount
    )

    $rhat = $Snapshot.Sections | Where-Object { $_.Name -eq '.rhat' } | Select-Object -First 1
    if ($null -eq $rhat -or [int]$rhat.RawSize -lt 16) {
        throw "CI worker .rhat section missing"
    }
    $base = [int]$rhat.RawPtr
    $limit = [Math]::Min($Snapshot.Bytes.Length, $base + [int]$rhat.RawSize)
    $magic = [Text.Encoding]::ASCII.GetString($Snapshot.Bytes, $base, 4)
    $version = [BitConverter]::ToUInt16($Snapshot.Bytes, $base + 4)
    $count = [BitConverter]::ToUInt16($Snapshot.Bytes, $base + 6)
    if ($magic -ne 'VRHT' -or $version -ne 1 -or $count -ne $ExpectedCount) {
        throw ("CI worker .rhat header invalid: magic={0} version={1} count={2} expected={3}" -f
            $magic, $version, $count, $ExpectedCount)
    }
    if ($base + 16 + 48 * $count -gt $limit) {
        throw "CI worker .rhat entries exceed section bounds"
    }
    $seen = New-Object 'System.Collections.Generic.HashSet[uint32]'
    for ($i = 0; $i -lt $count; $i++) {
        $entry = $base + 16 + 48 * $i
        $rva = [BitConverter]::ToUInt64($Snapshot.Bytes, $entry)
        $size = [BitConverter]::ToUInt32($Snapshot.Bytes, $entry + 8)
        $xIndex = [BitConverter]::ToUInt32($Snapshot.Bytes, $entry + 12)
        if ($rva -eq 0 -or $size -eq 0 -or $size -gt 65536 -or
            $xIndex -ge $count -or -not $seen.Add($xIndex)) {
            throw ("CI worker .rhat entry invalid: i={0} rva={1} size={2} x_index={3}" -f
                $i, $rva, $size, $xIndex)
        }
    }
}

# CI production-equivalent sequence: map check -> rhash_gen -> .rhat check ->
# .vsec injection. The worker must complete it before signing/staging, otherwise
# GATE-09 and the runtime self-check fail.
function Complete-VerthysCiWorker {
    param(
        [Parameter(Mandatory = $true)][string]$WorkerPath,
        [Parameter(Mandatory = $true)][string]$SearchRoot,
        [string]$Root = ""
    )

    if ([string]::IsNullOrEmpty($Root)) {
        $Root = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
    }
    $workerMap = [System.IO.Path]::ChangeExtension($WorkerPath, ".map")
    if (-not (Test-Path -LiteralPath $workerMap -PathType Leaf)) {
        throw "CI worker map missing: $workerMap"
    }
    $mapText = [System.IO.File]::ReadAllText($workerMap)
    # The map must come from this exe link: cargo test overwrites it with the
    # test harness map.
    if ($mapText -notmatch '(?m)^\s*Timestamp is ([0-9A-Fa-f]+)') {
        throw "CI worker map has no link timestamp: $workerMap"
    }
    $mapTimestamp = [Convert]::ToUInt32($matches[1], 16)
    $exeBytes = [System.IO.File]::ReadAllBytes($WorkerPath)
    $peOffset = [BitConverter]::ToInt32($exeBytes, 0x3C)
    if ($peOffset -le 0 -or $peOffset + 12 -gt $exeBytes.Length) {
        throw "CI worker PE header out of bounds: $WorkerPath"
    }
    $exeTimestamp = [BitConverter]::ToUInt32($exeBytes, $peOffset + 8)
    if ($mapTimestamp -ne $exeTimestamp) {
        throw ("CI worker map and exe are from different links (map=0x{0:X8} exe=0x{1:X8})" -f
            $mapTimestamp, $exeTimestamp)
    }
    if ($mapText -match 'libtest') {
        throw "CI worker map comes from a test harness: $workerMap"
    }
    $symbols = @(Get-VerthysCiRhashSymbols -Root $Root)
    foreach ($symbol in $symbols) {
        $pattern = "(?m)^\s+[0-9A-Fa-f]{4}:[0-9A-Fa-f]+\s+" + [regex]::Escape($symbol) + "\s"
        if (-not ($mapText -match $pattern)) {
            throw "CI worker map is missing runtime hash symbol: $symbol"
        }
    }
    $rhashGen = Get-ChildItem -LiteralPath $SearchRoot -Recurse -File -Filter rhash_gen.exe -ErrorAction SilentlyContinue |
        Where-Object { $_.FullName -notmatch '\\worker-libs\\' } |
        Select-Object -First 1
    if (-not $rhashGen) {
        throw "CI rhash_gen.exe missing under $SearchRoot"
    }
    & $rhashGen.FullName --patch $WorkerPath --map $workerMap --xlist core
    if ($LASTEXITCODE -ne 0) {
        throw "CI rhash_gen patch failed (exit=$LASTEXITCODE)"
    }
    . (Join-Path $Root "scripts\lib\vsec.ps1")
    Assert-VerthysCiRhat -Snapshot (Get-VsecSnapshot -DllPath $WorkerPath) -ExpectedCount $symbols.Count
    Update-VsecBaseline -DllPath $WorkerPath
    if (-not (Test-VsecBaseline -DllPath $WorkerPath)) {
        throw "CI worker .vsec baseline verification failed"
    }
}

# Re-verify .vsec after Authenticode signing; signing must not rewrite the
# hashed sections (.text/.rdata/.rhat).
function Assert-VerthysCiWorkerVsec {
    param(
        [Parameter(Mandatory = $true)][string]$WorkerPath,
        [string]$Root = ""
    )

    if ([string]::IsNullOrEmpty($Root)) {
        $Root = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
    }
    . (Join-Path $Root "scripts\lib\vsec.ps1")
    if (-not (Test-VsecBaseline -DllPath $WorkerPath)) {
        throw "CI worker .vsec baseline invalid after signing: $WorkerPath"
    }
}
