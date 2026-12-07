<#
  tests/e2e/gateway-host.ps1 — 命令网关原生对话框桌面 E2E

  范围（真实桌面链路）：
    G-14 不带保存 grant 调用 verthys_create → E_GATEWAY_GRANT
    G-02 原生保存对话框创建容器 → 锁库 → 原生打开对话框 → unlock 成功
    G-05 渲染进程内直接调用 verthys_export（模拟 XSS 点击）→
         原生确认框取消 → E_GATEWAY_CONFIRM + 审计
    G-13 渲染进程内调用 security_session_stop → 原生确认框取消 →
         E_GATEWAY_CONFIRM + 审计

  构建：cargo build --features e2e_gateway（默认 debug）。
  驱动：应用内用例经真实 WebView2 IPC 调用命令；本脚本用 UIAutomation
        操作宿主进程的真实文件对话框与 TaskDialog，不注入任何确认结果。
  沙箱：--data-dir、安全状态目录与 LOCALAPPDATA 重定向到临时沙箱。
        审计日志位于系统 app_config_dir（不受 APPDATA 环境变量影响）；
        用例开始前快照文件内容，结束后仅在“新增段全部属于本次测试进程”
        时截断回快照长度，其他情况保留原文件并报错。
#>
[CmdletBinding()]
param(
    [switch]$SkipBuild,
    [string]$OutJson,
    [int]$TimeoutSeconds = 300,
    [switch]$KeepSandbox
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$repoRoot = (Resolve-Path (Join-Path $PSScriptRoot '../..')).Path
$srcTauri = Join-Path $repoRoot 'verthys-tauri/src-tauri'
$frontendDir = Join-Path $repoRoot 'verthys-tauri'
$workerDir = Join-Path $repoRoot 'verthys-tauri/verthys-worker'
$exePath = Join-Path $srcTauri 'target/debug/verthys-tauri.exe'
$debugWorkerPath = Join-Path $workerDir 'target/debug/verthys-worker.exe'

if (-not $SkipBuild) {
    $envLoader = Join-Path $repoRoot 'scripts/lib/env.load.ps1'
    if (Test-Path -LiteralPath $envLoader) { . $envLoader }
    # debug 宿主带 --allow-untrusted-parent；对应 worker 必须是 debug 构建。
    Push-Location $srcTauri
    try { & cargo build --features e2e_gateway --quiet; $buildExit = $LASTEXITCODE }
    finally { Pop-Location }
    if ($buildExit -ne 0) { throw 'e2e_gateway 宿主构建失败' }
    Push-Location $workerDir
    try { & cargo build --quiet; $workerBuildExit = $LASTEXITCODE }
    finally { Pop-Location }
    if ($workerBuildExit -ne 0) { throw 'debug worker 构建失败' }
}
if (-not (Test-Path -LiteralPath $exePath)) { throw "应用二进制缺失: $exePath" }
if (-not (Test-Path -LiteralPath $debugWorkerPath)) {
    throw "debug worker 缺失: $debugWorkerPath（请先构建 verthys-worker）"
}

Import-Module (Join-Path $PSScriptRoot '../lib/VerthysTestHygiene.psm1') -Force
$hygiene = Start-VerthysTestHygiene

$sandbox = Join-Path $env:TEMP ("gateway_host_" + [guid]::NewGuid().ToString('N'))
$dataDir = Join-Path $sandbox 'data'
$stepDir = Join-Path $sandbox 'driver'
$resultPath = Join-Path $sandbox 'result.txt'
New-Item -ItemType Directory -Path $dataDir -Force | Out-Null
New-Item -ItemType Directory -Path $stepDir -Force | Out-Null

$oldGateway = $env:VERTHYS_E2E_GATEWAY
$oldGatewayDir = $env:VERTHYS_E2E_GATEWAY_DIR
$oldGatewayResult = $env:VERTHYS_E2E_GATEWAY_RESULT
$oldAppData = $env:APPDATA
$oldLocalAppData = $env:LOCALAPPDATA
$oldTestStateDir = $env:VERTHYS_TEST_STATE_DIR
$oldMachineBypass = $env:VERTHYS_TEST_MACHINE_LIMITER_BYPASS

$env:VERTHYS_E2E_GATEWAY = '1'
$env:VERTHYS_E2E_GATEWAY_DIR = $stepDir
$env:VERTHYS_E2E_GATEWAY_RESULT = $resultPath
# Tauri 的 app_config_dir 由系统已知文件夹解析，APPDATA 覆盖只影响部分子进程；
# 审计日志因此仍写入真实配置目录，由用例校验本次运行尾段。
$isoAppData = Join-Path $sandbox 'appdata'
$isoLocalAppData = Join-Path $sandbox 'localappdata'
New-Item -ItemType Directory -Path $isoAppData -Force | Out-Null
New-Item -ItemType Directory -Path $isoLocalAppData -Force | Out-Null
$env:APPDATA = $isoAppData
$env:LOCALAPPDATA = $isoLocalAppData
$env:VERTHYS_TEST_STATE_DIR = Join-Path $sandbox 'security_state'
New-Item -ItemType Directory -Path $env:VERTHYS_TEST_STATE_DIR -Force | Out-Null
$env:VERTHYS_TEST_MACHINE_LIMITER_BYPASS = '1'

Add-Type -AssemblyName UIAutomationClient
Add-Type -AssemblyName UIAutomationTypes
Add-Type -TypeDefinition @'
using System;
using System.Collections.Generic;
using System.Runtime.InteropServices;
using System.Text;

public static class VerthysE2eNative
{
    public delegate bool EnumWindowsProc(IntPtr hWnd, IntPtr lParam);

    [DllImport("user32.dll")]
    public static extern bool EnumWindows(EnumWindowsProc callback, IntPtr lParam);
    [DllImport("user32.dll")]
    public static extern uint GetWindowThreadProcessId(IntPtr hWnd, out uint processId);
    [DllImport("user32.dll", CharSet = CharSet.Unicode)]
    public static extern int GetWindowText(IntPtr hWnd, StringBuilder text, int maxCount);
    [DllImport("user32.dll", CharSet = CharSet.Unicode)]
    public static extern int GetClassName(IntPtr hWnd, StringBuilder text, int maxCount);
    [DllImport("user32.dll")]
    public static extern bool IsWindowVisible(IntPtr hWnd);
    [DllImport("user32.dll")]
    public static extern bool IsWindow(IntPtr hWnd);
    [DllImport("user32.dll")]
    public static extern IntPtr SendMessage(IntPtr hWnd, uint message, IntPtr wParam, IntPtr lParam);

    public static IntPtr FindTopWindow(uint targetPid, string title)
    {
        IntPtr found = IntPtr.Zero;
        EnumWindows(delegate(IntPtr hWnd, IntPtr lParam)
        {
            uint pid;
            GetWindowThreadProcessId(hWnd, out pid);
            if (pid != targetPid || !IsWindowVisible(hWnd)) return true;
            StringBuilder text = new StringBuilder(512);
            GetWindowText(hWnd, text, text.Capacity);
            if (text.ToString() == title) { found = hWnd; return false; }
            return true;
        }, IntPtr.Zero);
        return found;
    }

    public static string ListTopWindows(uint targetPid)
    {
        List<string> lines = new List<string>();
        EnumWindows(delegate(IntPtr hWnd, IntPtr lParam)
        {
            uint pid;
            GetWindowThreadProcessId(hWnd, out pid);
            if (pid == targetPid)
            {
                StringBuilder text = new StringBuilder(512);
                GetWindowText(hWnd, text, text.Capacity);
                StringBuilder cls = new StringBuilder(256);
                GetClassName(hWnd, cls, cls.Capacity);
                lines.Add(string.Format("hwnd=0x{0:X} visible={1} class=[{2}] title=[{3}]",
                    hWnd.ToInt64(), IsWindowVisible(hWnd), cls, text));
            }
            return true;
        }, IntPtr.Zero);
        return string.Join(" | ", lines);
    }
}
'@

function Get-AppWindows {
    param([int]$ProcessId)
    $root = [System.Windows.Automation.AutomationElement]::RootElement
    $condition = New-Object System.Windows.Automation.AndCondition(
        (New-Object System.Windows.Automation.PropertyCondition(
            [System.Windows.Automation.AutomationElement]::ProcessIdProperty, $ProcessId)),
        (New-Object System.Windows.Automation.PropertyCondition(
            [System.Windows.Automation.AutomationElement]::ControlTypeProperty,
            [System.Windows.Automation.ControlType]::Window))
    )
    return $root.FindAll([System.Windows.Automation.TreeScope]::Children, $condition)
}

function Find-AppWindow {
    param([int]$ProcessId, [string]$Name, [int]$TimeoutSeconds = 30)
    $deadline = (Get-Date).AddSeconds($TimeoutSeconds)
    while ((Get-Date) -lt $deadline) {
        foreach ($window in (Get-AppWindows -ProcessId $ProcessId)) {
            if ($window.Current.Name -eq $Name) { return $window }
        }
        Start-Sleep -Milliseconds 100
    }
    $names = @(Get-AppWindows -ProcessId $ProcessId | ForEach-Object {
        "[$($_.Current.Name)] class=$($_.Current.ClassName)"
    }) -join ', '
    throw "未找到原生窗口: $Name（当前窗口: $names）"
}

function Wait-WindowClosed {
    param([int]$ProcessId, [string]$Name, [int]$TimeoutSeconds = 30)
    $deadline = (Get-Date).AddSeconds($TimeoutSeconds)
    while ((Get-Date) -lt $deadline) {
        $found = $false
        foreach ($window in (Get-AppWindows -ProcessId $ProcessId)) {
            if ($window.Current.Name -eq $Name) { $found = $true; break }
        }
        if (-not $found) { return }
        Start-Sleep -Milliseconds 100
    }
    throw "原生窗口未关闭: $Name"
}

function Set-FileDialogPath {
    param($Window, [string]$Path)
    $editCondition = New-Object System.Windows.Automation.PropertyCondition(
        [System.Windows.Automation.AutomationElement]::ControlTypeProperty,
        [System.Windows.Automation.ControlType]::Edit)
    $edits = $Window.FindAll([System.Windows.Automation.TreeScope]::Descendants, $editCondition)
    $target = $null
    foreach ($edit in $edits) {
        if ($edit.Current.AutomationId -eq '1001') { $target = $edit; break }
    }
    if ($null -eq $target) {
        foreach ($edit in $edits) {
            if ($edit.Current.Name -match '文件名|File name') { $target = $edit; break }
        }
    }
    if ($null -eq $target) {
        foreach ($edit in $edits) {
            $pattern = $null
            if ($edit.TryGetCurrentPattern(
                [System.Windows.Automation.ValuePattern]::Pattern, [ref]$pattern)) {
                $target = $edit
                break
            }
        }
    }
    if ($null -eq $target) { throw '文件对话框缺少文件名输入框' }
    $valuePattern = $target.GetCurrentPattern([System.Windows.Automation.ValuePattern]::Pattern)
    $valuePattern.SetValue($Path)
    Start-Sleep -Milliseconds 200
}

function Invoke-FileDialogAction {
    param([int]$ProcessId, [string]$Title, [string]$Path)
    $window = Find-AppWindow -ProcessId $ProcessId -Name $Title
    Set-FileDialogPath -Window $window -Path $Path
    $buttonCondition = New-Object System.Windows.Automation.PropertyCondition(
        [System.Windows.Automation.AutomationElement]::ControlTypeProperty,
        [System.Windows.Automation.ControlType]::Button)
    $buttons = $window.FindAll([System.Windows.Automation.TreeScope]::Descendants, $buttonCondition)
    $action = $null
    foreach ($button in $buttons) {
        if ($button.Current.AutomationId -eq '1') { $action = $button; break }
    }
    if ($null -eq $action) {
        foreach ($button in $buttons) {
            if ($button.Current.Name -match '^(保存|打开|Save|Open)') { $action = $button; break }
        }
    }
    if ($null -eq $action) { throw '文件对话框缺少确认按钮' }
    $invoke = $action.GetCurrentPattern([System.Windows.Automation.InvokePattern]::Pattern)
    $invoke.Invoke()
    Wait-WindowClosed -ProcessId $ProcessId -Name $Title
}

function Invoke-ConfirmDialogAction {
    param([int]$ProcessId, [string]$Title, [string]$ButtonName)
    $deadline = (Get-Date).AddSeconds(30)
    $hwnd = [IntPtr]::Zero
    while ((Get-Date) -lt $deadline) {
        $hwnd = [VerthysE2eNative]::FindTopWindow([uint32]$ProcessId, $Title)
        if ($hwnd -ne [IntPtr]::Zero) { break }
        Start-Sleep -Milliseconds 100
    }
    if ($hwnd -eq [IntPtr]::Zero) {
        $windows = [VerthysE2eNative]::ListTopWindows([uint32]$ProcessId)
        throw "未找到原生确认窗口: $Title（当前窗口: $windows）"
    }
    # TaskDialog 的取消按钮固定为 IDNO；TDM_CLICK_BUTTON 等价真实点击。
    $idNo = 7
    [void][VerthysE2eNative]::SendMessage($hwnd, 0x0466, [IntPtr]$idNo, [IntPtr]::Zero)
    $closeDeadline = (Get-Date).AddSeconds(30)
    while ((Get-Date) -lt $closeDeadline) {
        if (-not [VerthysE2eNative]::IsWindow($hwnd)) { return }
        Start-Sleep -Milliseconds 100
    }
    throw "原生确认窗口未关闭: $Title"
}

function Write-DriverLog {
    param([string]$StepDir, [string]$Message)
    $line = "{0} {1}" -f (Get-Date).ToString('HH:mm:ss.fff'), $Message
    Add-Content -LiteralPath (Join-Path $StepDir 'driver.log') -Value $line -Encoding utf8
}

function Test-LocalPort {
    param([int]$Port)
    try {
        $client = New-Object Net.Sockets.TcpClient
        $client.Connect('127.0.0.1', $Port)
        $client.Close()
        return $true
    } catch {
        return $false
    }
}

function Start-FrontendServer {
    param([string]$FrontendDir, [int]$Port = 1420, [int]$TimeoutSeconds = 90)
    if (Test-LocalPort -Port $Port) {
        # 已存在开发服务器：复用且不接管其生命周期。
        return [pscustomobject]@{ Process = $null; Owned = $false }
    }
    $process = Start-Process -FilePath 'npm.cmd' `
        -ArgumentList @('run', 'dev', '--', '--port', "$Port", '--strictPort') `
        -WorkingDirectory $FrontendDir -PassThru -WindowStyle Hidden
    $deadline = (Get-Date).AddSeconds($TimeoutSeconds)
    while ((Get-Date) -lt $deadline) {
        if ($process.HasExited) {
            throw "前端开发服务器启动失败（exit=$($process.ExitCode)）"
        }
        if (Test-LocalPort -Port $Port) {
            return [pscustomobject]@{ Process = $process; Owned = $true }
        }
        Start-Sleep -Milliseconds 250
    }
    try { & taskkill.exe /PID $process.Id /T /F | Out-Null } catch { }
    throw '前端开发服务器未在限定时间内就绪'
}

function Invoke-DialogAutomationLoop {
    param([int]$ProcessId, [string]$StepDir, [string]$ResultPath, [int]$TimeoutSeconds)
    $deadline = (Get-Date).AddSeconds($TimeoutSeconds)
    $lastSeq = 0
    $stepPath = Join-Path $StepDir 'gateway-step.json'
    $donePath = Join-Path $StepDir 'gateway-step-done.json'
    Write-DriverLog -StepDir $StepDir -Message "loop start pid=$ProcessId"
    while ((Get-Date) -lt $deadline) {
        if (Test-Path -LiteralPath $ResultPath) {
            Write-DriverLog -StepDir $StepDir -Message 'result file observed'
            return 'DONE'
        }
        if ($null -eq (Get-Process -Id $ProcessId -ErrorAction SilentlyContinue)) {
            Write-DriverLog -StepDir $StepDir -Message 'process exited'
            return 'EXITED'
        }
        if (Test-Path -LiteralPath $stepPath) {
            $step = $null
            try {
                $step = Get-Content -LiteralPath $stepPath -Raw -Encoding utf8 | ConvertFrom-Json
            } catch {
                Write-DriverLog -StepDir $StepDir -Message "step parse failed: $($_.Exception.Message)"
                $step = $null
            }
            if ($null -ne $step -and [int]$step.seq -gt $lastSeq) {
                $seq = [int]$step.seq
                $action = [string]$step.action
                Write-DriverLog -StepDir $StepDir -Message "step seq=$seq action=$action title=[$([string]$step.title)]"
                try {
                    switch ($action) {
                        'save' {
                            Invoke-FileDialogAction -ProcessId $ProcessId `
                                -Title ([string]$step.title) -Path ([string]$step.path)
                        }
                        'open' {
                            Invoke-FileDialogAction -ProcessId $ProcessId `
                                -Title ([string]$step.title) -Path ([string]$step.path)
                        }
                        'confirm_cancel' {
                            Invoke-ConfirmDialogAction -ProcessId $ProcessId `
                                -Title ([string]$step.title) -ButtonName '取消'
                        }
                        default { throw "未知步骤动作: $action" }
                    }
                } catch {
                    Write-DriverLog -StepDir $StepDir -Message "step seq=$seq failed: $($_.Exception.Message)"
                    throw
                }
                $tmp = "$donePath.tmp"
                [pscustomobject]@{
                    seq    = $seq
                    action = $action
                    at     = (Get-Date).ToString('s')
                } | ConvertTo-Json -Compress | Set-Content -LiteralPath $tmp -Encoding utf8
                Move-Item -LiteralPath $tmp -Destination $donePath -Force
                Write-DriverLog -StepDir $StepDir -Message "step seq=$seq done"
                $lastSeq = $seq
            }
        }
        Start-Sleep -Milliseconds 120
    }
    Write-DriverLog -StepDir $StepDir -Message 'loop timeout'
    return 'TIMEOUT'
}

function Test-BytesPrefix {
    param([byte[]]$Prefix, [byte[]]$Value)
    if ($Value.Length -lt $Prefix.Length) { return $false }
    for ($i = 0; $i -lt $Prefix.Length; $i++) {
        if ($Prefix[$i] -ne $Value[$i]) { return $false }
    }
    return $true
}

function Test-AuditSegmentOwnership {
    param([byte[]]$Bytes, [int]$Offset, [uint32]$ProcessId)
    $session = "pid-$ProcessId"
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
        if ($null -eq $sessionId -or $sessionId.Value -ne $session) { return $false }
    }
    return $true
}

function Restore-AuditLog {
    <#
    把真实审计日志恢复到测试前状态：以独占句柄重读当前文件，仅当测试前
    内容仍是前缀、且新增段每行都属于本次测试进程会话时才截断；否则保留
    原文件并报错。独占句柄阻止校验与截断之间出现第三方写入。
    #>
    param([string]$Path, $Snapshot, [uint32]$ProcessId)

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
        if ($existed -and -not (Test-BytesPrefix -Prefix $Snapshot -Value $current)) {
            throw "审计日志测试前内容已变化，拒绝改写: $Path"
        }
        $offset = if ($existed) { $Snapshot.Length } else { 0 }
        if (-not (Test-AuditSegmentOwnership -Bytes $current -Offset $offset -ProcessId $ProcessId)) {
            throw "审计日志新增段含非本次测试进程的记录，拒绝改写: $Path"
        }
        if (($current.Length - $offset) -eq 0) { return 0 }
        $stream.SetLength([long]$offset)
        return ($current.Length - $offset)
    } finally {
        $stream.Dispose()
    }
}

# 审计日志由 app_config_dir 决定（系统已知文件夹），不随 APPDATA 重定向；
# 运行前快照，结束后只移除本次测试进程追加的记录。
$realAppData = [System.Environment]::GetFolderPath([System.Environment+SpecialFolder]::ApplicationData)
$auditPath = Join-Path $realAppData 'com.verthys.app\audit.log'
$auditSnapshot = if (Test-Path -LiteralPath $auditPath) {
    [IO.File]::ReadAllBytes($auditPath)
} else {
    $null
}

$proc = $null
$vite = $null
$workerSwapped = $false
$workerBackedUp = $false
$siblingWorker = Join-Path $srcTauri 'target/debug/verthys-worker.exe'
# 备份放在沙箱之外：任何清理路径都不能让原 worker 随沙箱一起被删除。
$workerBackup = Join-Path $env:TEMP ('verthys-worker.backup.' + [guid]::NewGuid().ToString('N') + '.exe')
$cleanupErrors = New-Object System.Collections.Generic.List[string]
$output = @()
$verdict = 'FAIL'
$passed = 0
$failed = 1

try {
    # 调试宿主只信任 debug worker；临时替换开发运行时同级 worker，结束后恢复。
    if (Test-Path -LiteralPath $siblingWorker) {
        Move-Item -LiteralPath $siblingWorker -Destination $workerBackup -Force
        $workerBackedUp = $true
    }
    Copy-Item -LiteralPath $debugWorkerPath -Destination $siblingWorker -Force
    $workerSwapped = $true

    $vite = Start-FrontendServer -FrontendDir $frontendDir
    $proc = Start-Process -FilePath $exePath `
        -ArgumentList @('--data-dir', $dataDir) `
        -PassThru
    $driverOutcome = Invoke-DialogAutomationLoop -ProcessId $proc.Id -StepDir $stepDir `
        -ResultPath $resultPath -TimeoutSeconds $TimeoutSeconds

    if (-not $proc.WaitForExit(30000)) {
        try { & taskkill.exe /PID $proc.Id /T /F | Out-Null } catch { }
        throw "网关桌面 E2E 超时（driver=$driverOutcome）"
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
        throw "网关桌面 E2E 失败（exit=$($proc.ExitCode), driver=$driverOutcome）: $detail"
    }
} catch {
    $output += "ERROR: $($_.Exception.Message)"
    $driverLog = Join-Path $stepDir 'driver.log'
    if (Test-Path -LiteralPath $driverLog) {
        $output += Get-Content -LiteralPath $driverLog -Encoding utf8
    }
    throw
} finally {
    if ($null -ne $proc -and -not $proc.HasExited) {
        try { & taskkill.exe /PID $proc.Id /T /F | Out-Null } catch { }
    }
    if ($null -ne $vite -and $vite.Owned -and $null -ne $vite.Process -and -not $vite.Process.HasExited) {
        try { & taskkill.exe /PID $vite.Process.Id /T /F | Out-Null } catch { }
    }
    # 恢复失败不能阻断后续环境恢复与沙箱清理；原文件必须留在可追溯位置。
    if ($workerBackedUp -or $workerSwapped) {
        try {
            if ($workerSwapped -and (Test-Path -LiteralPath $siblingWorker)) {
                Remove-Item -LiteralPath $siblingWorker -Force
            }
            if ($workerBackedUp -and (Test-Path -LiteralPath $workerBackup)) {
                Move-Item -LiteralPath $workerBackup -Destination $siblingWorker -Force
            }
        } catch {
            $message = "worker 恢复失败，备份保留在 $workerBackup：$($_.Exception.Message)"
            $cleanupErrors.Add($message)
            Write-Host "ERROR: $message" -ForegroundColor Red
        }
    }
    $env:VERTHYS_E2E_GATEWAY = $oldGateway
    $env:VERTHYS_E2E_GATEWAY_DIR = $oldGatewayDir
    $env:VERTHYS_E2E_GATEWAY_RESULT = $oldGatewayResult
    $env:APPDATA = $oldAppData
    $env:LOCALAPPDATA = $oldLocalAppData
    $env:VERTHYS_TEST_STATE_DIR = $oldTestStateDir
    $env:VERTHYS_TEST_MACHINE_LIMITER_BYPASS = $oldMachineBypass

    if ($null -ne $proc) {
        try {
            $removed = Restore-AuditLog -Path $auditPath -Snapshot $auditSnapshot -ProcessId ([uint32]$proc.Id)
            if ($removed -gt 0) {
                Write-Host "[hygiene] 已从真实审计日志移除本次测试记录 $removed 字节"
            }
        } catch {
            $cleanupErrors.Add($_.Exception.Message)
            Write-Host "ERROR: $($_.Exception.Message)" -ForegroundColor Red
        }
    }

    if ($KeepSandbox) {
        Write-Host "sandbox kept: $sandbox"
    } else {
        try {
            Remove-Item -LiteralPath $sandbox -Recurse -Force
        } catch {
            $message = "sandbox 删除失败（残留 $sandbox）：$($_.Exception.Message)"
            $cleanupErrors.Add($message)
            Write-Host "ERROR: $message" -ForegroundColor Red
        }
    }
    Complete-VerthysTestHygiene -Scope $hygiene
}

if ($cleanupErrors.Count -gt 0) {
    $verdict = 'FAIL'
    $passed = 0
    $failed = 1
    foreach ($cleanupError in $cleanupErrors) {
        $output += "ERROR: $cleanupError"
    }
}

Write-Host "=== E2E GATEWAY ==="
$output | ForEach-Object { Write-Host $_ }
Write-Host "E2E GATEWAY $verdict"

if ($OutJson) {
    $parent = Split-Path -Parent $OutJson
    if ($parent -and -not (Test-Path -LiteralPath $parent)) {
        New-Item -ItemType Directory -Path $parent -Force | Out-Null
    }
    $report = [pscustomobject]@{
        Timestamp = (Get-Date).ToString('s')
        Stage     = 'GATEWAY-E2E'
        Tests     = @('G-14', 'G-02', 'G-05', 'G-13', 'AUDIT')
        Verdict   = $verdict
        Passed    = $passed
        Failed    = $failed
        Output    = $output
    }
    $report | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath $OutJson -Encoding utf8
}

if ($verdict -ne 'PASS') { exit 1 }
exit 0
