# SPDX-License-Identifier: MIT
#
# Captures the SP2P window to $env:SHOTS_DIR\NAME.png (default
# apps\desktop\native-screenshots\windows). Best effort: callers treat a
# failure as a warning. The runner screen is 1024x768 at 100%, so this does not
# exercise DPI scaling.
#
#   capture-windows.ps1 NAME [-ProcessName sp2p-desktop]
param(
    [Parameter(Mandatory = $true, Position = 0)][string]$Name,
    [string]$ProcessName = 'sp2p-desktop'
)

$ErrorActionPreference = 'Stop'

if ($Name -notmatch '^[A-Za-z0-9._-]+$') { throw "bad capture name: $Name" }

$desktop = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
$shotsDir = if ($env:SHOTS_DIR) { $env:SHOTS_DIR } else { Join-Path $desktop 'native-screenshots\windows' }
New-Item -ItemType Directory -Force -Path $shotsDir | Out-Null

Add-Type -AssemblyName System.Drawing
if (-not ('Sp2pWin32' -as [type])) {
    Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
public struct Sp2pRect { public int Left, Top, Right, Bottom; }
public static class Sp2pWin32 {
    [DllImport("user32.dll")] public static extern bool SetProcessDpiAwarenessContext(IntPtr value);
    [DllImport("user32.dll")] public static extern bool ShowWindow(IntPtr hWnd, int nCmdShow);
    [DllImport("user32.dll")] public static extern bool SetForegroundWindow(IntPtr hWnd);
    [DllImport("user32.dll")] public static extern bool GetWindowRect(IntPtr hWnd, out Sp2pRect rect);
}
'@
}

# DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2 = -4; harmless if already set.
[void][Sp2pWin32]::SetProcessDpiAwarenessContext([IntPtr]::new(-4))

$handle = [IntPtr]::Zero
for ($i = 0; $i -lt 20; $i++) {
    $proc = Get-Process -Name $ProcessName -ErrorAction SilentlyContinue |
        Where-Object { $_.MainWindowHandle -ne [IntPtr]::Zero } |
        Select-Object -First 1
    if ($proc) {
        $handle = $proc.MainWindowHandle
        break
    }
    Start-Sleep -Milliseconds 500
}
if ($handle -eq [IntPtr]::Zero) { throw "no window for $ProcessName" }

[void][Sp2pWin32]::ShowWindow($handle, 9) # SW_RESTORE
[void][Sp2pWin32]::SetForegroundWindow($handle)
Start-Sleep -Seconds 1 # let the window settle

$rect = New-Object Sp2pRect
if (-not [Sp2pWin32]::GetWindowRect($handle, [ref]$rect)) { throw 'GetWindowRect failed' }
$width = $rect.Right - $rect.Left
$height = $rect.Bottom - $rect.Top
if ($width -le 0 -or $height -le 0) { throw "empty window rect ${width}x${height}" }

$bitmap = New-Object System.Drawing.Bitmap $width, $height
try {
    $graphics = [System.Drawing.Graphics]::FromImage($bitmap)
    try {
        $graphics.CopyFromScreen($rect.Left, $rect.Top, 0, 0, $bitmap.Size)
    } finally {
        $graphics.Dispose()
    }
    $out = Join-Path $shotsDir "$Name.png"
    $bitmap.Save($out, [System.Drawing.Imaging.ImageFormat]::Png)
} finally {
    $bitmap.Dispose()
}
Write-Host "captured $Name (${width}x${height})"
