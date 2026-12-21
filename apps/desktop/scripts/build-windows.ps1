# SPDX-License-Identifier: MIT
#
# Builds bin\sp2p-desktop.exe and the per-user NSIS installer
# bin\sp2p-desktop_windows_amd64.exe. Mirrors the Wails windows Taskfile
# (generate:syso, build:native, create:nsis:installer) without its
# `go mod tidy` and docker branches. Needs Go, Node and makensis on PATH.
#
#   scripts\build-windows.ps1 -Version 0.1.0-ci.abcd1234 [-SkipFrontend]
#
# The version goes into the ldflags as given; the installer and the PE use its
# numeric x.y.z part. The output is unsigned; the release workflow signs it.
#
# -Stage splits the build so the workflow can Authenticode-sign the exe before
# NSIS packs it: `exe` builds bin\sp2p-desktop.exe only, `installer` packs the
# existing exe (signed or not) into the installer, `all` (default) does both.
param(
    [Parameter(Mandatory = $true)][string]$Version,
    [switch]$SkipFrontend,
    [ValidateSet('all', 'exe', 'installer')][string]$Stage = 'all'
)

$ErrorActionPreference = 'Stop'

$root = Split-Path -Parent $PSScriptRoot
$short = ($Version -split '[-+]')[0]
if ($short -notmatch '^\d+\.\d+\.\d+$') {
    throw "Version must start with x.y.z, got: $Version"
}

function Assert-Native([string]$what) {
    if ($LASTEXITCODE -ne 0) {
        throw "$what failed with exit code $LASTEXITCODE"
    }
}

$syso = Join-Path $root 'wails_windows_amd64.syso'
$exe = Join-Path $root 'bin\sp2p-desktop.exe'
$nsisDir = Join-Path $root 'build\windows\nsis'

Push-Location $root
$savedCgo = $env:CGO_ENABLED
$savedGoos = $env:GOOS
$savedGoarch = $env:GOARCH
try {
    if ($Stage -ne 'installer' -and -not $SkipFrontend) {
        Write-Host '==> frontend'
        Push-Location (Join-Path $root 'frontend')
        try {
            npm ci
            Assert-Native 'npm ci'
            npm run build
            Assert-Native 'npm run build'
        } finally {
            Pop-Location
        }
    }

    if ($Stage -ne 'installer') {
        New-Item -ItemType Directory -Force -Path (Join-Path $root 'bin') | Out-Null

        Write-Host '==> syso (icon, manifest, version info)'
        # The PE version follows -Version: patch a temporary copy of info.json.
        $infoTmp = Join-Path $root 'build/windows/info.generated.json'
        $infoJson = Get-Content (Join-Path $root 'build/windows/info.json') -Raw | ConvertFrom-Json
        $infoJson.fixed.file_version = $short
        $infoJson.fixed.product_version = $short
        $infoJson.info.'0409'.FileVersion = $short
        $infoJson.info.'0409'.ProductVersion = $short
        $infoJson | ConvertTo-Json -Depth 5 | Set-Content -Encoding utf8NoBOM $infoTmp
        go tool wails3 generate syso -arch amd64 `
            -icon build/windows/icon.ico `
            -manifest build/windows/wails.exe.manifest `
            -info build/windows/info.generated.json `
            -out wails_windows_amd64.syso
        Assert-Native 'wails3 generate syso'
        Remove-Item -Force $infoTmp -ErrorAction SilentlyContinue

        Write-Host '==> go build windows/amd64'
        $env:GOOS = 'windows'
        $env:GOARCH = 'amd64'
        $env:CGO_ENABLED = '0'
        $ldflags = "-s -w -H windowsgui -X main.version=$Version -X github.com/zyno-io/sp2p/appcore.version=$Version"
        try {
            go build -tags production -trimpath -buildvcs=false -ldflags $ldflags -o $exe .
            Assert-Native 'go build'
        } finally {
            # The syso must never linger: it would leak into later (non-Windows) builds.
            Remove-Item -Force -ErrorAction SilentlyContinue $syso
        }
    }

    if ($Stage -eq 'exe') {
        Write-Host "built $exe ($Version)"
        return
    }
    if (-not (Test-Path $exe)) {
        throw "exe not found (run -Stage exe first): $exe"
    }

    Write-Host '==> WebView2 bootstrapper'
    go tool wails3 generate webview2bootstrapper -dir $nsisDir
    Assert-Native 'wails3 generate webview2bootstrapper'

    Write-Host '==> NSIS installer'
    $makensis = (Get-Command makensis -ErrorAction SilentlyContinue).Source
    if (-not $makensis) {
        $candidate = Join-Path ${env:ProgramFiles(x86)} 'NSIS\makensis.exe'
        if (Test-Path $candidate) { $makensis = $candidate }
    }
    if (-not $makensis) {
        throw 'makensis not found (install NSIS and put it on PATH)'
    }
    Push-Location $nsisDir
    try {
        & $makensis `
            '-DWAILS_INSTALL_SCOPE=user' `
            '-DREQUEST_EXECUTION_LEVEL=user' `
            "-DARG_WAILS_AMD64_BINARY=$exe" `
            "-DINFO_PRODUCTVERSION=$short" `
            'project.nsi'
        Assert-Native 'makensis'
    } finally {
        Pop-Location
    }

    $installer = Join-Path $root 'bin\sp2p-desktop_windows_amd64.exe'
    if (-not (Test-Path $installer)) {
        throw "installer not produced: $installer"
    }
    Write-Host "built $exe"
    Write-Host "built $installer ($Version, product version $short)"
} finally {
    Remove-Item -Force -ErrorAction SilentlyContinue $syso
    $env:CGO_ENABLED = $savedCgo
    $env:GOOS = $savedGoos
    $env:GOARCH = $savedGoarch
    Pop-Location
}
