<#
  VerthysTestAudit.psm1 — 真实审计日志快照与安全恢复

  审计日志位于系统 app_config_dir（不受 APPDATA 环境变量重定向）。桌面
  用例开始前快照文件内容；结束后仅在“测试前内容仍是前缀、新增段每行都
  属于本次测试进程会话”时截断回快照长度，其他情况保留原文件并报错。
  独占句柄阻止校验与截断之间出现第三方写入。
#>

Set-StrictMode -Version Latest

function Test-VerthysBytesPrefix {
    param([byte[]]$Prefix, [byte[]]$Value)
    if ($Value.Length -lt $Prefix.Length) { return $false }
    for ($i = 0; $i -lt $Prefix.Length; $i++) {
        if ($Prefix[$i] -ne $Value[$i]) { return $false }
    }
    return $true
}

function Test-VerthysAuditSegmentOwnership {
    param([byte[]]$Bytes, [int]$Offset, [uint32[]]$ProcessIds)
    $sessions = @($ProcessIds | ForEach-Object { "pid-$_" })
    $text = [Text.Encoding]::UTF8.GetString($Bytes, $Offset, $Bytes.Length - $Offset)
    foreach ($line in ($text -split "`r?`n")) {
        if ([string]::IsNullOrWhiteSpace($line)) { continue }
        try {
            $entry = $line | ConvertFrom-Json -ErrorAction Stop
        } catch {
            return $false
        }
        $event = $entry.PSObject.Properties['event']
        if ($null -eq $event) { return $false }
        $sessionId = $event.Value.PSObject.Properties['session_id']
        if ($null -eq $sessionId) { return $false }
        # 会签事件使用 pid-<pid>-<纳秒后缀> 的会话标识；只接受本测试进程的
        # 前缀，其他进程或伪造前缀仍然拒绝。
        $sessionValue = [string]$sessionId.Value
        $owned = $false
        foreach ($prefix in $sessions) {
            if ($sessionValue -eq $prefix -or $sessionValue.StartsWith($prefix + '-')) {
                $owned = $true
                break
            }
        }
        if (-not $owned) { return $false }
    }
    return $true
}

function New-VerthysAuditSnapshot {
    param([string]$Path)
    if (Test-Path -LiteralPath $Path) {
        return ,([IO.File]::ReadAllBytes($Path))
    }
    return $null
}

function Restore-VerthysAuditLog {
    <#
    把真实审计日志恢复到测试前状态：以独占句柄重读当前文件，仅当测试前
    内容仍是前缀、且新增段每行都属于给定测试进程时才截断；否则保留原
    文件并报错。
    #>
    param([string]$Path, $Snapshot, [uint32[]]$ProcessIds)

    $existed = $null -ne $Snapshot
    if (-not (Test-Path -LiteralPath $Path)) {
        if ($existed) { throw "审计日志在测试期间被删除: $Path" }
        return 0
    }
    $stream = [IO.File]::Open($Path, [IO.FileMode]::Open, [IO.FileAccess]::ReadWrite, [IO.FileShare]::None)
    try {
        $length = [int]$stream.Length
        $current = New-Object byte[] $length
        $read = 0
        while ($read -lt $length) {
            $count = $stream.Read($current, $read, $length - $read)
            if ($count -le 0) { throw "审计日志读取不完整: $Path" }
            $read += $count
        }
        if ($existed -and -not (Test-VerthysBytesPrefix -Prefix $Snapshot -Value $current)) {
            throw "审计日志测试前内容已变化，拒绝改写: $Path"
        }
        $offset = if ($existed) { $Snapshot.Length } else { 0 }
        if (-not (Test-VerthysAuditSegmentOwnership -Bytes $current -Offset $offset -ProcessIds $ProcessIds)) {
            throw "审计日志新增段含非本次测试进程的记录，拒绝改写: $Path"
        }
        if (($current.Length - $offset) -eq 0) { return 0 }
        $stream.SetLength([long]$offset)
        return ($current.Length - $offset)
    } finally {
        $stream.Dispose()
    }
}

Export-ModuleMember -Function New-VerthysAuditSnapshot, Restore-VerthysAuditLog
