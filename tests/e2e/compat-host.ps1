<#
  tests/e2e/compat-host.ps1 — 加固兼容性桌面 E2E

  范围：
    Full 首次启动：全新 WebView2 配置目录加载页面 + 中文输入法真实按键提交
    Full 重启：同一配置目录再次加载（更新后重启的 WebView2 缓存路径）
    Restricted：人为让 Tier-1 StrictHandle 缺位 → 原生受限提示 →
                页面可用、中文仍可输入、unlock/export 返回 E_GATEWAY_RESTRICTED
                且写入拒绝审计
    恢复：Restricted 运行结束后不带强制失败环境重新启动，重新应用全部 Tier-1
          后回到 Full

  构建：cargo build --features e2e_compat（默认 debug）。
  驱动：应用内用例经真实 WebView2 页面执行，键盘与鼠标输入经 SendInput
        进入系统输入队列并由真实输入法提交；本脚本核验原生受限提示文本、
        缓存目录与结果文件。
  沙箱：--data-dir、安全状态目录、APPDATA/LOCALAPPDATA 与 WebView2 配置
        目录全部重定向到临时沙箱。审计日志位于系统 app_config_dir，不在
        沙箱内；用例前快照，结束后只移除本次测试进程新增段。
#>
[CmdletBinding()]
param(
    [switch]$SkipBuild,
    [string]$OutJson,
    [int]$RunTimeoutSeconds = 300,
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
    Push-Location $srcTauri
    try { & cargo build --features e2e_compat --quiet; $buildExit = $LASTEXITCODE }
    finally { Pop-Location }
    if ($buildExit -ne 0) { throw 'e2e_compat 宿主构建失败' }
    Push-Location $workerDir
    try { & cargo build --quiet; $workerExit = $LASTEXITCODE }
    finally { Pop-Location }
    if ($workerExit -ne 0) { throw 'debug worker 构建失败' }
}
if (-not (Test-Path -LiteralPath $exePath)) { throw "应用二进制缺失: $exePath" }
if (-not (Test-Path -LiteralPath $debugWorkerPath)) {
    throw "debug worker 缺失: $debugWorkerPath（请先构建 verthys-worker）"
}

Import-Module (Join-Path $PSScriptRoot '../lib/VerthysTestHygiene.psm1') -Force
Import-Module (Join-Path $PSScriptRoot '../lib/VerthysTestAudit.psm1') -Force
$hygiene = Start-VerthysTestHygiene

$sandbox = Join-Path $env:TEMP ("compat_host_" + [guid]::NewGuid().ToString('N'))
$webviewProfile = Join-Path $sandbox 'webview'
New-Item -ItemType Directory -Path $sandbox -Force | Out-Null

$oldCompat = $env:VERTHYS_E2E_COMPAT
$oldMode = $env:VERTHYS_E2E_COMPAT_MODE
$oldResult = $env:VERTHYS_E2E_COMPAT_RESULT
$oldForce = $env:VERTHYS_E2E_COMPAT_FORCE_TIER1
$oldWebview = $env:WEBVIEW2_USER_DATA_FOLDER
$oldAppData = $env:APPDATA
$oldLocalAppData = $env:LOCALAPPDATA
$oldTestStateDir = $env:VERTHYS_TEST_STATE_DIR
$oldMachineBypass = $env:VERTHYS_TEST_MACHINE_LIMITER_BYPASS

$env:VERTHYS_E2E_COMPAT = '1'
$env:WEBVIEW2_USER_DATA_FOLDER = $webviewProfile
$env:APPDATA = Join-Path $sandbox 'appdata'
$env:LOCALAPPDATA = Join-Path $sandbox 'localappdata'
New-Item -ItemType Directory -Path $env:APPDATA -Force | Out-Null
New-Item -ItemType Directory -Path $env:LOCALAPPDATA -Force | Out-Null
$env:VERTHYS_TEST_MACHINE_LIMITER_BYPASS = '1'

Add-Type -AssemblyName UIAutomationClient
Add-Type -AssemblyName UIAutomationTypes
Add-Type -TypeDefinition @'
using System;
using System.Collections.Generic;
using System.Runtime.InteropServices;
using System.Text;

public static class VerthysCompatNative
{
    public delegate bool EnumWindowsProc(IntPtr hWnd, IntPtr lParam);

    [DllImport("user32.dll")]
    public static extern bool EnumWindows(EnumWindowsProc callback, IntPtr lParam);
    [DllImport("user32.dll")]
    public static extern bool EnumChildWindows(IntPtr parent, EnumWindowsProc callback, IntPtr lParam);
    [DllImport("user32.dll")]
    static extern uint GetWindowThreadProcessId(IntPtr hWnd, out uint processId);
    public static uint GetWindowThreadId(IntPtr hWnd) { uint pid; return GetWindowThreadProcessId(hWnd, out pid); }
    public static uint GetWindowOwnerPid(IntPtr hWnd) { uint pid; GetWindowThreadProcessId(hWnd, out pid); return pid; }
    [DllImport("user32.dll", CharSet = CharSet.Unicode)]
    public static extern int GetWindowText(IntPtr hWnd, StringBuilder text, int maxCount);
    [DllImport("user32.dll")]
    public static extern bool IsWindowVisible(IntPtr hWnd);
    [DllImport("user32.dll")]
    public static extern bool IsWindow(IntPtr hWnd);
    [DllImport("user32.dll")]
    public static extern IntPtr SendMessage(IntPtr hWnd, uint message, IntPtr wParam, IntPtr lParam);
    [DllImport("user32.dll")]
    public static extern bool SetForegroundWindow(IntPtr hWnd);
    [DllImport("user32.dll")]
    public static extern IntPtr GetForegroundWindow();
    [DllImport("kernel32.dll")]
    public static extern uint GetCurrentThreadId();
    [DllImport("user32.dll")]
    public static extern bool AttachThreadInput(uint idAttach, uint idAttachTo, bool fAttach);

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
                lines.Add(string.Format("hwnd=0x{0:X} visible={1} title=[{2}]",
                    hWnd.ToInt64(), IsWindowVisible(hWnd), text));
            }
            return true;
        }, IntPtr.Zero);
        return string.Join(" | ", lines);
    }

    public static string GetChildTexts(IntPtr parent)
    {
        List<string> texts = new List<string>();
        EnumChildWindows(parent, delegate(IntPtr hWnd, IntPtr lParam)
        {
            StringBuilder text = new StringBuilder(512);
            GetWindowText(hWnd, text, text.Capacity);
            if (text.Length > 0) texts.Add(text.ToString());
            return true;
        }, IntPtr.Zero);
        return string.Join(" | ", texts);
    }

    public static void ForceForeground(IntPtr hWnd)
    {
        IntPtr foreground = GetForegroundWindow();
        uint foregroundThread = foreground == IntPtr.Zero ? 0 : GetWindowThreadId(foreground);
        uint current = GetCurrentThreadId();
        if (foregroundThread != 0) AttachThreadInput(current, foregroundThread, true);
        SetForegroundWindow(hWnd);
        if (foregroundThread != 0) AttachThreadInput(current, foregroundThread, false);
    }
}
'@

function Find-AppWindow {
    param([int]$ProcessId, [string]$Name, [int]$TimeoutSeconds = 60)
    $deadline = (Get-Date).AddSeconds($TimeoutSeconds)
    while ((Get-Date) -lt $deadline) {
        $hwnd = [VerthysCompatNative]::FindTopWindow([uint32]$ProcessId, $Name)
        if ($hwnd -ne [IntPtr]::Zero) { return $hwnd }
        Start-Sleep -Milliseconds 100
    }
    $windows = [VerthysCompatNative]::ListTopWindows([uint32]$ProcessId)
    throw "未找到原生窗口: $Name（当前窗口: $windows）"
}

function Wait-WindowClosed {
    param([int]$ProcessId, [string]$Name, [int]$TimeoutSeconds = 30)
    $deadline = (Get-Date).AddSeconds($TimeoutSeconds)
    while ((Get-Date) -lt $deadline) {
        if ([VerthysCompatNative]::FindTopWindow([uint32]$ProcessId, $Name) -eq [IntPtr]::Zero) {
            return
        }
        Start-Sleep -Milliseconds 100
    }
    throw "原生窗口未关闭: $Name"
}

function Invoke-RestrictedDialogCheck {
    <#
    受限模式必须在主窗口出现前给出原生提示；核验标题、主指令与内容后
    点击“确定”。提示文本来自 TaskDialog 子控件，不依赖 WebView。
    #>
    param([int]$ProcessId)

    $title = 'Verthys 安全提示'
    $hwnd = Find-AppWindow -ProcessId $ProcessId -Name $title -TimeoutSeconds 60
    Start-Sleep -Milliseconds 300

    # TaskDialog 的指令与内容不落在子窗口句柄上，只有 UIA 能暴露文本。
    $root = [System.Windows.Automation.AutomationElement]::FromHandle($hwnd)
    $descendants = $root.FindAll(
        [System.Windows.Automation.TreeScope]::Descendants,
        [System.Windows.Automation.Condition]::TrueCondition)
    $texts = @()
    $okButton = $null
    foreach ($element in $descendants) {
        if ($element.Current.ControlType -eq [System.Windows.Automation.ControlType]::Text) {
            $texts += $element.Current.Name
        }
        if ($element.Current.AutomationId -eq 'CommandButton_1') {
            $okButton = $element
        }
    }
    $joined = $texts -join ' | '
    $mainInstruction = '部分安全策略不可用，已进入受限模式'
    if ($texts -notcontains $mainInstruction) {
        throw "受限提示缺少主指令（可见文本: $joined）"
    }
    if ($joined -notmatch '解锁、导出、导入等敏感操作在当前会话不可用') {
        throw "受限提示缺少能力说明（可见文本: $joined）"
    }
    $invoked = $false
    if ($null -ne $okButton) {
        try {
            $invoke = $okButton.GetCurrentPattern([System.Windows.Automation.InvokePattern]::Pattern)
            $invoke.Invoke()
            $invoked = $true
        } catch [System.InvalidOperationException] {
            $invoked = $false
        }
    }
    if (-not $invoked) {
        # TaskDialog 的“确定”按钮固定为 IDOK；TDM_CLICK_BUTTON 等价真实点击。
        [void][VerthysCompatNative]::SendMessage($hwnd, 0x0466, [IntPtr]1, [IntPtr]::Zero)
    }
    Wait-WindowClosed -ProcessId $ProcessId -Name $title
    return $mainInstruction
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

function Test-VerthysFrontend {
    # 端口被占用时必须确认对端是本仓库前端，否则页面校验会被任意站点冒充。
    param([int]$Port)
    try {
        $client = [Net.Http.HttpClient]::new()
        $client.Timeout = [TimeSpan]::FromSeconds(3)
        try {
            $html = $client.GetStringAsync("http://127.0.0.1:$Port/").GetAwaiter().GetResult()
        } finally {
            $client.Dispose()
        }
        return ($html -match '<title>\s*Verthys\s*</title>' -and $html -match 'id="app"')
    } catch {
        return $false
    }
}

function Start-FrontendServer {
    param([string]$FrontendDir, [int]$Port = 1420, [int]$TimeoutSeconds = 90)
    if (Test-LocalPort -Port $Port) {
        if (-not (Test-VerthysFrontend -Port $Port)) {
            throw "端口 $Port 已被非 Verthys 前端占用，拒绝复用"
        }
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
        if ((Test-LocalPort -Port $Port) -and (Test-VerthysFrontend -Port $Port)) {
            return [pscustomobject]@{ Process = $process; Owned = $true }
        }
        Start-Sleep -Milliseconds 250
    }
    try { & taskkill.exe /PID $process.Id /T /F | Out-Null } catch { }
    throw '前端开发服务器未在限定时间内就绪'
}

function Get-WebViewProfileFiles {
    # 只统计 WebView2 自身目录，测试标记文件不参与计数，避免计数被自身抬高。
    param([string]$Profile)
    if (-not (Test-Path -LiteralPath $Profile)) { return @() }
    $webviewRoot = Join-Path $Profile 'EBWebView'
    $root = if (Test-Path -LiteralPath $webviewRoot) { $webviewRoot } else { $Profile }
    return @(Get-ChildItem -LiteralPath $root -Recurse -File -ErrorAction SilentlyContinue)
}

function Test-CacheArtifacts {
    param([string]$Profile)
    $files = @(Get-WebViewProfileFiles -Profile $Profile)
    if ($files.Count -eq 0) { return $false }
    foreach ($file in $files) {
        if ($file.FullName -match 'Cache|Code Cache|GPUCache|Local State|Preferences') {
            return $true
        }
    }
    return $false
}

function Assert-ResultSteps {
    param([string]$Text, [string]$RunName, [string[]]$Required)
    foreach ($prefix in $Required) {
        if ($Text -notmatch "(?m)^$([regex]::Escape($prefix))") {
            throw "$RunName 缺少步骤: $prefix"
        }
    }
}

function Invoke-CompatRun {
    param(
        [string]$RunName,
        [string]$Mode,
        [bool]$ExpectRestrictedDialog,
        [string[]]$RequiredSteps,
        [hashtable]$ExtraEnv
    )

    $runDir = Join-Path $sandbox $RunName
    $dataDir = Join-Path $runDir 'data'
    $stateDir = Join-Path $runDir 'state'
    $resultPath = Join-Path $runDir 'result.txt'
    New-Item -ItemType Directory -Path $dataDir -Force | Out-Null
    New-Item -ItemType Directory -Path $stateDir -Force | Out-Null

    $env:VERTHYS_E2E_COMPAT_MODE = $Mode
    $env:VERTHYS_E2E_COMPAT_RESULT = $resultPath
    $env:VERTHYS_TEST_STATE_DIR = $stateDir
    Remove-Item Env:VERTHYS_E2E_COMPAT_FORCE_TIER1 -ErrorAction SilentlyContinue
    if ($ExtraEnv) {
        foreach ($key in $ExtraEnv.Keys) {
            Set-Item -Path "env:$key" -Value $ExtraEnv[$key]
        }
    }

    $started = Get-Date
    $proc = Start-Process -FilePath $exePath `
        -ArgumentList @('--data-dir', $dataDir) `
        -PassThru
    $runProcessIds.Add([uint32]$proc.Id)
    $dialogSeen = $false
    try {
        if ($ExpectRestrictedDialog) {
            $instruction = Invoke-RestrictedDialogCheck -ProcessId $proc.Id
            $dialogSeen = $true
            Write-Host "[compat] $RunName 原生受限提示: $instruction"
        }
        $mainHwnd = Find-AppWindow -ProcessId $proc.Id -Name 'Verthys' -TimeoutSeconds 90
        [VerthysCompatNative]::ForceForeground($mainHwnd)

        if (-not $proc.WaitForExit($RunTimeoutSeconds * 1000)) {
            throw "$RunName 未在限定时间内退出"
        }
        if ($proc.ExitCode -ne 0) {
            $detail = if (Test-Path -LiteralPath $resultPath) {
                Get-Content -LiteralPath $resultPath -Raw -Encoding utf8
            } else {
                '无结果文件'
            }
            throw "$RunName 退出码 $($proc.ExitCode): $detail"
        }
        if (-not (Test-Path -LiteralPath $resultPath)) {
            throw "$RunName 缺少结果文件"
        }
        $text = Get-Content -LiteralPath $resultPath -Raw -Encoding utf8
        if ($text -notmatch '^PASS') {
            throw "$RunName 结果不是 PASS: $text"
        }
        Assert-ResultSteps -Text $text -RunName $RunName -Required $RequiredSteps
        return [pscustomobject]@{
            Name       = $RunName
            Text       = ($text -split "`r?`n" | Where-Object { $_ -ne '' })
            DurationMs = [int]((Get-Date) - $started).TotalMilliseconds
            DialogSeen = $dialogSeen
        }
    } finally {
        if (-not $proc.HasExited) {
            try { & taskkill.exe /PID $proc.Id /T /F | Out-Null } catch { }
        }
    }
}

$vite = $null
$workerSwapped = $false
$workerBackedUp = $false
$siblingWorker = Join-Path $srcTauri 'target/debug/verthys-worker.exe'
$workerBackup = Join-Path $env:TEMP ('verthys-worker.backup.' + [guid]::NewGuid().ToString('N') + '.exe')
$runProcessIds = New-Object System.Collections.Generic.List[uint32]
$cleanupErrors = New-Object System.Collections.Generic.List[string]
$output = @()
$verdict = 'FAIL'
$passed = 0
$failed = 1

# 审计日志由 app_config_dir 决定（系统已知文件夹），不随 APPDATA 重定向。
$realAppData = [System.Environment]::GetFolderPath([System.Environment+SpecialFolder]::ApplicationData)
$auditPath = Join-Path $realAppData 'com.verthys.app\audit.log'
$auditSnapshot = New-VerthysAuditSnapshot -Path $auditPath

try {
    # 中文输入验收依赖 zh-CN/zh-Hans 输入法（驱动加载 00000804）；
    # 缺失时给出明确前置条件，而不是等待输入法超时。
    try {
        $languages = @(Get-WinUserLanguageList)
    } catch {
        throw "无法读取系统输入法列表: $($_.Exception.Message)"
    }
    $hasChineseIme = $false
    foreach ($language in $languages) {
        $tips = @($language.InputMethodTips)
        if (($language.LanguageTag -match '^zh-(CN|Hans)' -or $tips -match '^0804') -and $tips.Count -gt 0) {
            $hasChineseIme = $true
            break
        }
    }
    if (-not $hasChineseIme) {
        throw '本机未安装中文（简体）输入法，无法执行中文输入验收'
    }

    if (Test-Path -LiteralPath $siblingWorker) {
        Move-Item -LiteralPath $siblingWorker -Destination $workerBackup -Force
        $workerBackedUp = $true
    }
    Copy-Item -LiteralPath $debugWorkerPath -Destination $siblingWorker -Force
    $workerSwapped = $true

    $vite = Start-FrontendServer -FrontendDir $frontendDir

    # 首次启动：配置目录必须不存在，由本次 WebView2 初始化创建。
    if (Test-Path -LiteralPath $webviewProfile) {
        throw "WebView2 配置目录未隔离，无法验证首次启动: $webviewProfile"
    }

    $first = Invoke-CompatRun -RunName 'full-first' -Mode 'full' `
        -ExpectRestrictedDialog $false `
        -RequiredSteps @('FULL_WEBVIEW', 'FULL_IME', 'FULL_STATE') `
        -ExtraEnv @{}
    $firstFiles = @(Get-WebViewProfileFiles -Profile $webviewProfile).Count
    if ($firstFiles -eq 0) { throw '首次启动后 WebView2 配置目录没有文件' }
    if (-not (Test-CacheArtifacts -Profile $webviewProfile)) {
        throw '首次启动后 WebView2 缓存或配置产物缺失'
    }
    $output += 'CACHE_FIRST_LAUNCH profile=created'
    $output += $first.Text

    # 同配置目录二次启动：模拟更新后重启时 WebView2 沿用既有缓存。
    # 目录标记会随配置目录保留；标记消失即说明目录被重建，复用不成立。
    $beforeSecond = @(Get-WebViewProfileFiles -Profile $webviewProfile)
    if ($beforeSecond.Count -eq 0) { throw '二次启动前 WebView2 配置目录为空' }
    $markerPath = Join-Path $webviewProfile 'e2e-cache-marker.txt'
    [IO.File]::WriteAllText($markerPath, 'compat-relaunch', [Text.UTF8Encoding]::new($false))
    $secondStarted = (Get-Date).AddSeconds(-2)
    $second = Invoke-CompatRun -RunName 'full-relaunch' -Mode 'full' `
        -ExpectRestrictedDialog $false `
        -RequiredSteps @('FULL_WEBVIEW', 'FULL_IME', 'FULL_STATE') `
        -ExtraEnv @{}
    if (-not (Test-Path -LiteralPath $markerPath)) {
        throw '二次启动后配置目录标记丢失，未复用既有 WebView2 缓存目录'
    }
    $afterSecond = @(Get-WebViewProfileFiles -Profile $webviewProfile)
    if ($afterSecond.Count -lt $beforeSecond.Count) {
        throw "二次启动后配置目录文件减少（before=$($beforeSecond.Count) after=$($afterSecond.Count)）"
    }
    $freshWrites = @($afterSecond | Where-Object { $_.LastWriteTime -ge $secondStarted })
    if ($freshWrites.Count -eq 0) {
        throw '二次启动未写入 WebView2 配置目录，无法证明复用既有缓存'
    }
    $output += "CACHE_RELAUNCH before=$($beforeSecond.Count) after=$($afterSecond.Count) fresh=$($freshWrites.Count) marker=kept"
    $output += $second.Text

    # 受限模式：Tier-1 StrictHandle 只置一位，复现真实失败路径。
    $restricted = Invoke-CompatRun -RunName 'restricted' -Mode 'restricted' `
        -ExpectRestrictedDialog $true `
        -RequiredSteps @('RESTRICTED_WEBVIEW', 'RESTRICTED_IME', 'RESTRICTED_STATE',
                         'RESTRICTED_GATEWAY', 'RESTRICTED_AUDIT',
                         'RESTRICTED_HARDENING_AUDIT') `
        -ExtraEnv @{ VERTHYS_E2E_COMPAT_FORCE_TIER1 = 'strict_handle' }
    if (-not $restricted.DialogSeen) { throw '受限模式未观察到原生提示' }
    $output += 'RESTRICTED_PROMPT title=Verthys 安全提示'
    $output += $restricted.Text

    # 受限运行结束后不带强制失败环境重启：必须重新应用全部 Tier-1 才回到 Full。
    $recovered = Invoke-CompatRun -RunName 'full-recovered' -Mode 'full' `
        -ExpectRestrictedDialog $false `
        -RequiredSteps @('FULL_WEBVIEW', 'FULL_IME', 'FULL_STATE') `
        -ExtraEnv @{}
    $output += 'RECOVERED_FULL after_restricted=true'
    $output += $recovered.Text

    $verdict = 'PASS'
    $passed = 1
    $failed = 0
} catch {
    $output += "ERROR: $($_.Exception.Message)"
    throw
} finally {
    if ($null -ne $vite -and $vite.Owned -and $null -ne $vite.Process -and -not $vite.Process.HasExited) {
        try { & taskkill.exe /PID $vite.Process.Id /T /F | Out-Null } catch { }
    }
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
    $env:VERTHYS_E2E_COMPAT = $oldCompat
    $env:VERTHYS_E2E_COMPAT_MODE = $oldMode
    $env:VERTHYS_E2E_COMPAT_RESULT = $oldResult
    $env:VERTHYS_E2E_COMPAT_FORCE_TIER1 = $oldForce
    $env:WEBVIEW2_USER_DATA_FOLDER = $oldWebview
    $env:APPDATA = $oldAppData
    $env:LOCALAPPDATA = $oldLocalAppData
    $env:VERTHYS_TEST_STATE_DIR = $oldTestStateDir
    $env:VERTHYS_TEST_MACHINE_LIMITER_BYPASS = $oldMachineBypass

    if ($runProcessIds.Count -gt 0) {
        try {
            $removed = Restore-VerthysAuditLog -Path $auditPath -Snapshot $auditSnapshot `
                -ProcessIds @($runProcessIds)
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

Write-Host "=== E2E COMPAT ==="
$output | ForEach-Object { Write-Host $_ }
Write-Host "E2E COMPAT $verdict"

if ($OutJson) {
    $parent = Split-Path -Parent $OutJson
    if ($parent -and -not (Test-Path -LiteralPath $parent)) {
        New-Item -ItemType Directory -Path $parent -Force | Out-Null
    }
    $report = [pscustomobject]@{
        Timestamp = (Get-Date).ToString('s')
        Stage     = 'COMPAT-E2E'
        Tests     = @('H-05', 'H-06', 'H-11', 'CACHE')
        Verdict   = $verdict
        Passed    = $passed
        Failed    = $failed
        Output    = $output
    }
    $reportJson = $report | ConvertTo-Json -Depth 6
    [IO.File]::WriteAllText($OutJson, $reportJson, [Text.UTF8Encoding]::new($false))
}

if ($verdict -ne 'PASS') { exit 1 }
exit 0
