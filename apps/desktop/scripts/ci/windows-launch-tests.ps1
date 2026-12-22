# SPDX-License-Identifier: MIT
#
# S1 Windows launch tests (gate G2/G3/G4): cold and warm sp2p:// delivery,
# Send To argv with two files giving one send, the Explorer context-menu verb
# (two --shell-menu processes giving one send), single-instance forwarding.
# Assertions are hard; screenshots are best effort. Run against the INSTALLED
# exe, in an interactive session (CI runner).
#
#   windows-launch-tests.ps1 -Exe <installed sp2p-desktop.exe> `
#       -ServerUrl http://127.0.0.1:PORT -Cli <sp2p.exe> [-WorkDir DIR]
#
# SHOTS_DIR (env) is the screenshot output. The test hook reports only session
# IDs, counts and statuses; this script never prints share codes or links.
param(
    [Parameter(Mandatory = $true)][string]$Exe,
    [Parameter(Mandatory = $true)][string]$ServerUrl,
    [Parameter(Mandatory = $true)][string]$Cli,
    [string]$WorkDir
)

$ErrorActionPreference = 'Stop'

if (-not $WorkDir) {
    $WorkDir = Join-Path ([System.IO.Path]::GetTempPath()) ("sp2p-launch-" + [guid]::NewGuid().ToString('N'))
}
New-Item -ItemType Directory -Force -Path $WorkDir | Out-Null
$Exe = (Resolve-Path -LiteralPath $Exe).Path
$Cli = (Resolve-Path -LiteralPath $Cli).Path
$capture = Join-Path $PSScriptRoot 'capture-windows.ps1'
$report = Join-Path $WorkDir 'launch.jsonl'
$hostPort = ([uri]$ServerUrl).Authority
$procName = 'sp2p-desktop'

$script:senders = @()
$script:results = New-Object System.Collections.Generic.List[string]
$script:userEnvSet = $false

function Fail([string]$message) {
    throw "FAIL: $message"
}

function Pass([string]$message) {
    Write-Host "ok: $message"
    $script:results.Add($message)
}

# Marks the report's current end: later reads start there. The running app
# keeps the file open for append, and truncating it under the app can leave
# a run of NULs before its next line, so the file is never truncated.
$script:reportOffset = 0
function Reset-Report {
    $script:reportOffset = 0
    if (Test-Path -LiteralPath $report) {
        $script:reportOffset = (Get-Item -LiteralPath $report).Length
    }
}

# Reads the JSON-lines report without holding a lock against the writer.
function Read-Report {
    if (-not (Test-Path -LiteralPath $report)) { return @() }
    try {
        $fs = [System.IO.File]::Open($report, 'Open', 'Read', 'ReadWrite,Delete')
        try {
            if ($script:reportOffset -gt $fs.Length) { $script:reportOffset = 0 }
            [void]$fs.Seek($script:reportOffset, 'Begin')
            $sr = New-Object System.IO.StreamReader($fs)
            $text = $sr.ReadToEnd()
        } finally {
            $fs.Dispose()
        }
    } catch {
        return @()
    }
    $events = New-Object System.Collections.Generic.List[object]
    foreach ($line in ($text -split "`n")) {
        $trimmed = $line.Trim().Trim([char]0)
        if ($trimmed) {
            try { $events.Add(($trimmed | ConvertFrom-Json)) } catch { }
        }
    }
    return $events.ToArray()
}

# Polls until any report event satisfies the predicate, or fails.
function Wait-Report([string]$what, [int]$seconds, [scriptblock]$predicate) {
    $deadline = (Get-Date).AddSeconds($seconds)
    while ((Get-Date) -lt $deadline) {
        foreach ($ev in @(Read-Report)) {
            if (& $predicate $ev) { return $ev }
        }
        Start-Sleep -Milliseconds 200
    }
    Fail "timed out after ${seconds}s waiting for: $what"
}

function Get-ProcCount {
    return @(Get-Process -Name $procName -ErrorAction SilentlyContinue).Count
}

# Waits for a process count; a forwarded second process may linger briefly.
function Wait-ProcCount([int]$want, [int]$seconds, [string]$what) {
    $deadline = (Get-Date).AddSeconds($seconds)
    while ((Get-Date) -lt $deadline) {
        if ((Get-ProcCount) -eq $want) { return }
        Start-Sleep -Milliseconds 200
    }
    Fail "$what (expected $want process(es), found $(Get-ProcCount))"
}

function Stop-App {
    Get-Process -Name $procName -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
    $deadline = (Get-Date).AddSeconds(15)
    while ((Get-ProcCount) -gt 0) {
        if ((Get-Date) -gt $deadline) { Fail 'could not stop sp2p-desktop' }
        Start-Sleep -Milliseconds 200
    }
}

function Get-MainPid {
    $p = Get-Process -Name $procName -ErrorAction SilentlyContinue | Select-Object -First 1
    if (-not $p) { Fail 'sp2p-desktop is not running' }
    return [int]$p.Id
}

function Save-Capture([string]$name) {
    try {
        & $capture -Name $name
    } catch {
        Write-Warning "capture $name failed (non-fatal): $($_.Exception.Message)"
    }
}

# Starts a CLI sender and returns @{ Code; Session }. The code is never printed.
function Start-Sender([string]$label) {
    $payload = Join-Path $WorkDir "payload-$label.bin"
    $bytes = New-Object byte[] 1048576
    (New-Object System.Random).NextBytes($bytes)
    [System.IO.File]::WriteAllBytes($payload, $bytes)
    $out = Join-Path $WorkDir "sender-$label.out"
    $err = Join-Path $WorkDir "sender-$label.err"
    $p = Start-Process -FilePath $Cli -PassThru -WindowStyle Hidden `
        -ArgumentList @('send', '-format', 'json', '-server', $ServerUrl, $payload) `
        -RedirectStandardOutput $out -RedirectStandardError $err
    $script:senders += $p
    $deadline = (Get-Date).AddSeconds(30)
    while ((Get-Date) -lt $deadline) {
        if (Test-Path -LiteralPath $out) {
            try {
                $fs = [System.IO.File]::Open($out, 'Open', 'Read', 'ReadWrite,Delete')
                try { $text = (New-Object System.IO.StreamReader($fs)).ReadToEnd() } finally { $fs.Dispose() }
            } catch { $text = '' }
            foreach ($line in ($text -split "`n")) {
                $trimmed = $line.Trim()
                if (-not $trimmed) { continue }
                try { $obj = $trimmed | ConvertFrom-Json } catch { continue }
                if ($obj.event -eq 'session' -and $obj.code) {
                    $code = [string]$obj.code
                    $session = $code.Split('-')[0]
                    Write-Host "sender $label session: $session"
                    # Wait until the sender's preview is served, so the app's first fetch finds it.
                    $served = $false
                    for ($i = 0; $i -lt 25 -and -not $served; $i++) {
                        try {
                            $r = Invoke-WebRequest -UseBasicParsing -Uri "$ServerUrl/api/file-info/$session" -TimeoutSec 2
                            $served = ($r.StatusCode -eq 200)
                        } catch { $served = $false }
                        if (-not $served) { Start-Sleep -Milliseconds 200 }
                    }
                    if (-not $served) { Fail "sender $label's preview was not served at /api/file-info within 5s" }
                    return @{ Code = $code; Session = $session }
                }
            }
        }
        Start-Sleep -Milliseconds 200
    }
    Fail "sender $label printed no session event"
}

function Test-LinkEvent($ev, [string]$session) {
    return ($ev.event -eq 'link' -and $ev.sessionId -eq $session -and $ev.status -eq 'ready')
}

# Broadcasts WM_SETTINGCHANGE so shell-launched processes can pick up user env.
function Send-SettingChange {
    if (-not ('Sp2pBroadcast' -as [type])) {
        Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
public static class Sp2pBroadcast {
    [DllImport("user32.dll", SetLastError = true, CharSet = CharSet.Auto)]
    public static extern IntPtr SendMessageTimeout(IntPtr hWnd, uint msg, UIntPtr wParam, string lParam, uint flags, uint timeout, out UIntPtr result);
}
'@
    }
    $result = [UIntPtr]::Zero
    [void][Sp2pBroadcast]::SendMessageTimeout([IntPtr]0xffff, 0x1A, [UIntPtr]::Zero, 'Environment', 2, 5000, [ref]$result)
}

$f1 = Join-Path $WorkDir 'f1.txt'
$f2 = Join-Path $WorkDir 'f2.txt'
Set-Content -LiteralPath $f1 -Value 'one'
Set-Content -LiteralPath $f2 -Value 'two'

if ((Get-ProcCount) -gt 0) { Fail 'sp2p-desktop is already running; refusing to start' }

# ShellExecute children inherit this process's environment (checked in step b;
# the User-env fallback is recorded as an S1 finding if it is ever needed).
$env:SP2P_SERVER = $ServerUrl
$env:SP2P_DESKTOP_TEST_REPORT = $report
$env:SP2P_DESKTOP_NO_UPDATE = '1' # the in-app updater must not run in tests

try {
    Write-Host '== a. cold launch, idle'
    Reset-Report
    Start-Process -FilePath $Exe | Out-Null
    [void](Wait-Report 'start event' 60 { param($e) $e.event -eq 'start' })
    [void](Wait-Report 'frontend_ready' 60 { param($e) $e.event -eq 'frontend_ready' })
    Wait-ProcCount 1 10 'one process after launch'
    Save-Capture '01-idle'
    Stop-App
    Pass 'cold launch reaches frontend_ready'

    Write-Host '== b. cold sp2p:// URL (A)'
    Reset-Report
    $a = Start-Sender 'A'
    $sessionA = $a.Session
    Start-Process "sp2p://$hostPort/r#$($a.Code)" | Out-Null
    $started = $null
    try {
        $started = Wait-Report 'app start from the URL (env inherited)' 20 { param($e) $e.event -eq 'start' }
    } catch {
        # FINDING: ShellExecute did not pass our env to the child. Fall back to
        # the User environment plus a WM_SETTINGCHANGE broadcast, and retry.
        Write-Warning 'FINDING: the sp2p:// child did not inherit SP2P_* env; retrying via the User environment'
        Stop-App
        [Environment]::SetEnvironmentVariable('SP2P_SERVER', $ServerUrl, 'User')
        [Environment]::SetEnvironmentVariable('SP2P_DESKTOP_TEST_REPORT', $report, 'User')
        [Environment]::SetEnvironmentVariable('SP2P_DESKTOP_NO_UPDATE', '1', 'User')
        $script:userEnvSet = $true
        Send-SettingChange
        Reset-Report
        Start-Process "sp2p://$hostPort/r#$($a.Code)" | Out-Null
        $started = Wait-Report 'app start from the URL (User env fallback)' 30 { param($e) $e.event -eq 'start' }
    }
    [void](Wait-Report "link A delivered" 60 { param($e) Test-LinkEvent $e $sessionA })
    [void](Wait-Report 'frontend_ready' 60 { param($e) $e.event -eq 'frontend_ready' })
    Wait-ProcCount 1 15 'one process after the cold URL'
    $mainPid = Get-MainPid
    Save-Capture '02-receive-url-cold'
    Pass "cold sp2p:// delivered session $sessionA intact (fragment survived ShellExecute)"

    Write-Host '== c. Send To simulation, two files'
    $second = Start-Process -FilePath $Exe -PassThru -ArgumentList @(('"' + $f1 + '"'), ('"' + $f2 + '"'))
    if (-not $second.WaitForExit(15000)) {
        Stop-Process -Id $second.Id -Force -ErrorAction SilentlyContinue
        Fail 'the second process did not exit within 15s'
    }
    [void](Wait-Report 'second_instance intent with 2 files' 30 {
        param($e) $e.event -eq 'intent' -and $e.source -eq 'second_instance' -and $e.files -eq 2 -and $e.pid -eq $mainPid })
    [void](Wait-Report 'one send, 2 items, waiting' 30 {
        param($e) $e.event -eq 'send' -and $e.status -eq 'waiting' -and $e.items -eq 2 })
    Start-Sleep -Seconds 2 # a split delivery would show up as a second send by now
    $sends = @(Read-Report | Where-Object { $_.event -eq 'send' })
    $ids = @($sends | ForEach-Object { $_.id } | Sort-Object -Unique)
    if ($ids.Count -ne 1) { Fail "Send To produced $($ids.Count) sends, want 1" }
    if (@($sends | Where-Object { $_.items -ne 2 }).Count -gt 0) { Fail 'a send had items != 2' }
    Wait-ProcCount 1 15 'one process after Send To'
    Save-Capture '03-send-sendto'
    Pass 'Send To with 2 files gave one send; the second process exited; one process remains'

    Write-Host '== c2. context-menu verb simulation, one process per item'
    # Parenthesize each quoted path: in an array literal the comma binds
    # tighter than +, so '--shell-menu', '"' + $f1 + '"' would pass the
    # quotes as separate arguments and the path with spaces around it.
    Reset-Report
    $m1 = Start-Process -FilePath $Exe -PassThru -ArgumentList @('--shell-menu', ('"' + $f1 + '"'))
    $m2 = Start-Process -FilePath $Exe -PassThru -ArgumentList @('--shell-menu', ('"' + $f2 + '"'))
    foreach ($m in @($m1, $m2)) {
        if (-not $m.WaitForExit(15000)) {
            Stop-Process -Id $m.Id -Force -ErrorAction SilentlyContinue
            Fail 'a --shell-menu process did not exit within 15s'
        }
    }
    [void](Wait-Report 'shell_menu intent with 2 files' 30 {
        param($e) $e.event -eq 'intent' -and $e.source -eq 'shell_menu' -and $e.files -eq 2 -and $e.pid -eq $mainPid })
    [void](Wait-Report 'one send, 2 items, waiting' 30 {
        param($e) $e.event -eq 'send' -and $e.status -eq 'waiting' -and $e.items -eq 2 })
    Start-Sleep -Seconds 2 # a split delivery would show up as a second send by now
    $sends = @(Read-Report | Where-Object { $_.event -eq 'send' })
    $ids = @($sends | ForEach-Object { $_.id } | Sort-Object -Unique)
    if ($ids.Count -ne 1) { Fail "the context-menu verb produced $($ids.Count) sends, want 1" }
    if (@($sends | Where-Object { $_.items -ne 2 }).Count -gt 0) { Fail 'a send had items != 2' }
    Wait-ProcCount 1 15 'one process after the context-menu verb'
    Save-Capture '03b-send-shell-menu'
    Pass 'context-menu verb with 2 items gave one send; the extra processes exited; one process remains'

    Write-Host '== d. warm sp2p:// URL (B)'
    $b = Start-Sender 'B'
    $sessionB = $b.Session
    Start-Process "sp2p://$hostPort/r#$($b.Code)" | Out-Null
    [void](Wait-Report "link B delivered" 60 { param($e) Test-LinkEvent $e $sessionB })
    Wait-ProcCount 1 15 'one process after the warm URL'
    if ((Get-MainPid) -ne $mainPid) { Fail 'the first instance was replaced' }
    Save-Capture '04-cards'
    Pass "warm sp2p:// delivered session $sessionB, still one process"

    Write-Host '== e. cold Send To, one file'
    Stop-App
    Reset-Report
    Start-Process -FilePath $Exe -ArgumentList @(('"' + $f1 + '"')) | Out-Null
    [void](Wait-Report 'argv intent with 1 file' 60 { param($e) $e.event -eq 'intent' -and $e.source -eq 'argv' -and $e.files -eq 1 })
    Stop-App
    Pass 'cold Send To delivered the file intent'

    Write-Host 'launch tests passed'
    $failed = $false
} catch {
    $failed = $true
    Write-Host $_.Exception.Message
    if (Test-Path -LiteralPath $report) {
        Write-Host '--- launch report (session IDs and statuses only) ---'
        Get-Content -LiteralPath $report | Write-Host
    }
} finally {
    Get-Process -Name $procName -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
    foreach ($p in $script:senders) {
        if ($p -and -not $p.HasExited) { Stop-Process -Id $p.Id -Force -ErrorAction SilentlyContinue }
    }
    if ($script:userEnvSet) {
        [Environment]::SetEnvironmentVariable('SP2P_SERVER', $null, 'User')
        [Environment]::SetEnvironmentVariable('SP2P_DESKTOP_TEST_REPORT', $null, 'User')
        [Environment]::SetEnvironmentVariable('SP2P_DESKTOP_NO_UPDATE', $null, 'User')
    }
    if ($env:GITHUB_STEP_SUMMARY) {
        $lines = @('### Windows launch tests', '')
        foreach ($r in $script:results) { $lines += "- ✓ $r" }
        if ($failed) { $lines += '- ✗ failed, see the job log' }
        $lines += ''
        Add-Content -LiteralPath $env:GITHUB_STEP_SUMMARY -Value $lines -Encoding utf8
    }
}

if ($failed) { exit 1 }
