# SPDX-License-Identifier: MIT
#
# Verifies the per-user NSIS install (and, with -Uninstalled, its removal).
#
#   verify-windows-install.ps1 -BuiltExe bin\sp2p-desktop.exe
#   verify-windows-install.ps1 -Uninstalled
#
# Install mode asserts: the exe under $env:LOCALAPPDATA\Programs\SP2P and its
# SHA-256 equals the built exe; HKCU sp2p protocol key with the exact quoted
# command; the HKCU "Send with SP2P" context-menu verbs for files and folders
# with the exact quoted command; nothing under HKLM; the Send To shortcut targets the exe; the HKCU
# uninstall entry. -Uninstalled asserts the protocol key, the verbs, the Send To link and
# the uninstall entry are gone.
param(
    [string]$BuiltExe,
    [switch]$Uninstalled
)

$ErrorActionPreference = 'Stop'

$installDir = Join-Path $env:LOCALAPPDATA 'Programs\SP2P'
$exe = Join-Path $installDir 'sp2p-desktop.exe'
$protoKey = 'HKCU:\Software\Classes\sp2p'
$menuKeys = @('HKCU:\Software\Classes\*\shell\SP2P', 'HKCU:\Software\Classes\Directory\shell\SP2P')
$uninstallKey = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Uninstall\SP2P'
$sendToLink = Join-Path ([Environment]::GetFolderPath('SendTo')) 'SP2P.lnk'

$script:errors = 0
function Check([bool]$condition, [string]$what) {
    if ($condition) {
        Write-Host "ok: $what"
    } else {
        Write-Host "FAIL: $what"
        $script:errors++
    }
}

if ($Uninstalled) {
    Check (-not (Test-Path -LiteralPath $protoKey)) 'HKCU sp2p protocol key removed'
    foreach ($k in $menuKeys) { Check (-not (Test-Path -LiteralPath $k)) "context-menu key removed ($k)" }
    Check (-not (Test-Path -LiteralPath $sendToLink)) 'Send To shortcut removed'
    Check (-not (Test-Path -LiteralPath $uninstallKey)) 'HKCU uninstall entry removed'
    Check (-not (Test-Path -LiteralPath $exe)) 'installed exe removed'
} else {
    if (-not $BuiltExe) { throw 'pass -BuiltExe (the exe that went into the installer)' }

    Check (Test-Path -LiteralPath $exe) "installed exe exists ($exe)"
    if (Test-Path -LiteralPath $exe) {
        $installed = (Get-FileHash -Algorithm SHA256 -LiteralPath $exe).Hash
        $built = (Get-FileHash -Algorithm SHA256 -LiteralPath $BuiltExe).Hash
        Check ($installed -eq $built) 'installed exe SHA-256 equals the built exe'
    }

    Check (Test-Path -LiteralPath $protoKey) 'HKCU sp2p protocol key exists'
    if (Test-Path -LiteralPath $protoKey) {
        $props = Get-ItemProperty -LiteralPath $protoKey
        Check ($null -ne $props.PSObject.Properties['URL Protocol']) 'sp2p has the URL Protocol value'
        $cmdKey = 'HKCU:\Software\Classes\sp2p\shell\open\command'
        $cmd = $null
        if (Test-Path -LiteralPath $cmdKey) {
            $cmd = (Get-Item -LiteralPath $cmdKey).GetValue('')
        }
        $want = '"' + $exe + '" "%1"'
        Check ($cmd -ceq $want) "shell\open\command is exactly the quoted command (got: $cmd)"
    }
    foreach ($k in $menuKeys) {
        # -LiteralPath: the key name contains "*".
        Check (Test-Path -LiteralPath $k) "context-menu key exists ($k)"
        $cmdKey = "$k\command"
        $cmd = $null
        if (Test-Path -LiteralPath $cmdKey) { $cmd = (Get-Item -LiteralPath $cmdKey).GetValue('') }
        $want = '"' + $exe + '" --shell-menu "%1"'
        Check ($cmd -ceq $want) "context-menu command is exactly the quoted command (got: $cmd)"
        if (Test-Path -LiteralPath $k) {
            Check ((Get-Item -LiteralPath $k).GetValue('') -ceq 'Send with SP2P') "context-menu label is 'Send with SP2P'"
        }
    }
    Check (-not (Test-Path 'HKLM:\Software\Classes\sp2p')) 'HKLM sp2p protocol key is absent'
    Check (-not (Test-Path 'HKLM:\Software\Microsoft\Windows\CurrentVersion\Uninstall\SP2P')) 'HKLM uninstall entry is absent'
    Check (Test-Path -LiteralPath $uninstallKey) 'HKCU uninstall entry exists'

    Check (Test-Path -LiteralPath $sendToLink) "Send To shortcut exists ($sendToLink)"
    if (Test-Path -LiteralPath $sendToLink) {
        $shell = New-Object -ComObject WScript.Shell
        $target = $shell.CreateShortcut($sendToLink).TargetPath
        Check ($target -ieq $exe) "Send To shortcut targets the installed exe (got: $target)"
    }
}

if ($script:errors -gt 0) {
    Write-Host "$($script:errors) check(s) failed"
    exit 1
}
Write-Host 'install checks OK'
