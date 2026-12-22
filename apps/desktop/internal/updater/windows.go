// SPDX-License-Identifier: MIT

package updater

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
)

// Pinned identity of the release signer (Microsoft Trusted Signing). The leaf
// certificate and intermediates rotate every few days, so they are not pinned;
// the subject, the durable identity EKU and the Microsoft root are.
const (
	WindowsSignerName = "Signal24 LLC"
	// WindowsSignerEKU is the Trusted Signing durable identity OID for Signal24.
	WindowsSignerEKU = "1.3.6.1.4.1.311.97.924040550.696811518.865259399.405993542"
	// WindowsRootThumbprint is the SHA-1 thumbprint of the Microsoft Identity
	// Verification Root Certificate Authority 2020.
	WindowsRootThumbprint = "F40042E2E5F7E8EF8189FED15519AECE42C3BFA2"
)

// Fixed PowerShell scripts. Untrusted values (file paths) go through the
// environment, never into the script text.
const (
	psVerifyScript = `$ErrorActionPreference = 'Stop'
$f = $env:SP2P_UPDATE_FILE
$s = Get-AuthenticodeSignature -LiteralPath $f
$r = [ordered]@{ status = [string]$s.Status; cn = ''; o = @(); ekus = @(); root = ''; version = '' }
$c = $s.SignerCertificate
if ($c) {
  $r.cn = $c.GetNameInfo([System.Security.Cryptography.X509Certificates.X509NameType]::SimpleName, $false)
  $o = @()
  foreach ($line in ($c.SubjectName.Format($true) -split '\r?\n')) {
    if ($line -match '^O=(.*)$') { $o += $Matches[1] }
  }
  $r.o = $o
  $e = @()
  foreach ($x in $c.Extensions) {
    if ($x -is [System.Security.Cryptography.X509Certificates.X509EnhancedKeyUsageExtension]) {
      foreach ($oid in $x.EnhancedKeyUsages) { $e += $oid.Value }
    }
  }
  $r.ekus = $e
  $ch = New-Object System.Security.Cryptography.X509Certificates.X509Chain
  $ch.ChainPolicy.RevocationMode = [System.Security.Cryptography.X509Certificates.X509RevocationMode]::NoCheck
  [void]$ch.Build($c)
  if ($ch.ChainElements.Count -gt 0) { $r.root = $ch.ChainElements[$ch.ChainElements.Count - 1].Certificate.Thumbprint }
}
$r.version = [string](Get-Item -LiteralPath $f).VersionInfo.ProductVersion
$r | ConvertTo-Json -Compress`

	psWait = `$p = Get-Process -Id ([int]$env:SP2P_UPDATE_PID) -ErrorAction SilentlyContinue
if ($p) { [void]$p.WaitForExit(60000); if (-not $p.HasExited) { exit 1 } }
`

	// If the app is still running after the wait, nothing is installed or
	// relaunched.
	psApplyScript = `$ErrorActionPreference = 'SilentlyContinue'
` + psWait + `$p = Start-Process -FilePath $env:SP2P_UPDATE_INSTALLER -ArgumentList '/S' -Wait -PassThru
if ($env:SP2P_UPDATE_RELAUNCH -eq '1') { Start-Process -FilePath $env:SP2P_UPDATE_EXE }
Remove-Item -LiteralPath $env:SP2P_UPDATE_INSTALLER -Force`

	psRelaunchScript = `$ErrorActionPreference = 'SilentlyContinue'
` + psWait + `Start-Process -FilePath $env:SP2P_UPDATE_EXE`
)

var psArgs = []string{"-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command"}

// powershell returns the full path of Windows PowerShell so a planted
// powershell.exe earlier in PATH is never run. PATH is only the fallback when
// SystemRoot is unset.
func powershell(getenv func(string) string) string {
	if getenv == nil {
		getenv = os.Getenv
	}
	if root := strings.TrimRight(getenv("SystemRoot"), `\/`); root != "" {
		return root + `\System32\WindowsPowerShell\v1.0\powershell.exe`
	}
	return "powershell"
}

// psEnv pins PSModulePath to Windows PowerShell's own modules. An inherited
// PowerShell 7 module path (the app started from a pwsh session) makes 5.1
// load PS7's Microsoft.PowerShell.Security, and Get-AuthenticodeSignature
// then fails to load.
func psEnv(getenv func(string) string, env ...string) []string {
	if getenv == nil {
		getenv = os.Getenv
	}
	mods := ""
	if root := strings.TrimRight(getenv("SystemRoot"), `\/`); root != "" {
		mods = root + `\System32\WindowsPowerShell\v1.0\Modules`
	}
	return append([]string{"PSModulePath=" + mods}, env...)
}

// WindowsConfig configures the Windows verifier and applier.
type WindowsConfig struct {
	Run Runner // nil = ExecRunner
	// Exe is the running executable; InstallDir is the per-user install
	// directory the NSIS installer writes to ($LOCALAPPDATA\Programs\SP2P).
	Exe        string
	InstallDir string
	PID        int
	Spawn      func(env []string, name string, args ...string) error // nil = real
	Getenv     func(string) string                                   // nil = os.Getenv
}

func (c *WindowsConfig) run() Runner {
	if c.Run != nil {
		return c.Run
	}
	return ExecRunner
}

// WindowsVerifier checks the installer's Authenticode signature.
type WindowsVerifier struct{ C WindowsConfig }

// psList decodes a JSON string or array of strings (ConvertTo-Json writes a
// one-element array as a bare value in some PowerShell versions).
type psList []string

func (l *psList) UnmarshalJSON(b []byte) error {
	var many []string
	if err := json.Unmarshal(b, &many); err == nil {
		*l = many
		return nil
	}
	var one string
	if err := json.Unmarshal(b, &one); err != nil {
		return err
	}
	*l = []string{one}
	return nil
}

// signatureReport is what psVerifyScript prints.
type signatureReport struct {
	Status  string `json:"status"`
	CN      string `json:"cn"`
	O       psList `json:"o"`
	EKUs    psList `json:"ekus"`
	Root    string `json:"root"`
	Version string `json:"version"`
}

// parseSignatureReport decodes the script output.
func parseSignatureReport(out []byte) (*signatureReport, error) {
	var r signatureReport
	if err := json.Unmarshal(bytes.TrimSpace(bytes.TrimPrefix(bytes.TrimSpace(out), []byte("\xef\xbb\xbf"))), &r); err != nil {
		return nil, fmt.Errorf("parse signature report: %w", err)
	}
	return &r, nil
}

// check applies the pin: every condition must hold.
func (r *signatureReport) check(version string) error {
	if r.Status != "Valid" {
		return fmt.Errorf("signature status %q", r.Status)
	}
	if r.CN != WindowsSignerName {
		return fmt.Errorf("signer CN %q is not %q", r.CN, WindowsSignerName)
	}
	if len(r.O) != 1 || r.O[0] != WindowsSignerName {
		return fmt.Errorf("signer O %q is not %q", []string(r.O), WindowsSignerName)
	}
	if !slices.Contains(r.EKUs, WindowsSignerEKU) {
		return errors.New("signer certificate lacks the publisher identity EKU")
	}
	if !strings.EqualFold(r.Root, WindowsRootThumbprint) {
		return fmt.Errorf("chain root %q is not the expected Microsoft root", r.Root)
	}
	if r.Version != version {
		return fmt.Errorf("installer version %q is not %q", r.Version, version)
	}
	return nil
}

// Verify implements Verifier. The installer itself is the staged payload.
func (v WindowsVerifier) Verify(ctx context.Context, exe, version string) (string, error) {
	args := append(append([]string{}, psArgs...), psVerifyScript)
	out, err := v.C.run()(ctx, psEnv(v.C.Getenv, "SP2P_UPDATE_FILE="+exe), powershell(v.C.Getenv), args...)
	if err != nil {
		return "", fmt.Errorf("signature check: %w", err)
	}
	r, err := parseSignatureReport(out)
	if err != nil {
		return "", err
	}
	if err := r.check(version); err != nil {
		return "", err
	}
	return exe, nil
}

// WindowsApplier runs the NSIS installer silently after this process exits.
type WindowsApplier struct{ C WindowsConfig }

// CanApply implements Applier: only a per-user NSIS install updates itself.
func (a WindowsApplier) CanApply() error {
	if a.C.Exe == "" || a.C.InstallDir == "" {
		return errors.New("install location unknown")
	}
	if !strings.EqualFold(filepath.Clean(filepath.Dir(a.C.Exe)), filepath.Clean(a.C.InstallDir)) {
		return errors.New("not running from the per-user install directory")
	}
	return nil
}

// Apply implements Applier: a hidden, detached PowerShell waits for this PID to
// exit, runs `<installer> /S`, relaunches the app if asked, and deletes the
// installer. The caller must quit.
func (a WindowsApplier) Apply(installer string, relaunch bool) error {
	c := &a.C
	spawn := c.Spawn
	if spawn == nil {
		spawn = spawnDetachedEnv
	}
	rel := "0"
	if relaunch {
		rel = "1"
	}
	env := []string{
		fmt.Sprintf("SP2P_UPDATE_PID=%d", c.PID),
		"SP2P_UPDATE_INSTALLER=" + installer,
		"SP2P_UPDATE_EXE=" + c.Exe,
		"SP2P_UPDATE_RELAUNCH=" + rel,
	}
	args := append(append([]string{}, psArgs...), psApplyScript)
	if err := spawn(psEnv(c.Getenv, env...), powershell(c.Getenv), append([]string{"-WindowStyle", "Hidden"}, args...)...); err != nil {
		return fmt.Errorf("start installer helper: %w", err)
	}
	return nil
}

// RelaunchCurrent implements Applier: start the installed app again after this
// process exits.
func (a WindowsApplier) RelaunchCurrent() error {
	c := &a.C
	spawn := c.Spawn
	if spawn == nil {
		spawn = spawnDetachedEnv
	}
	env := []string{fmt.Sprintf("SP2P_UPDATE_PID=%d", c.PID), "SP2P_UPDATE_EXE=" + c.Exe}
	args := append(append([]string{}, psArgs...), psRelaunchScript)
	if err := spawn(psEnv(c.Getenv, env...), powershell(c.Getenv), append([]string{"-WindowStyle", "Hidden"}, args...)...); err != nil {
		return fmt.Errorf("relaunch: %w", err)
	}
	return nil
}

// Cleanup implements Applier. Installers live in the updater's own directory.
func (a WindowsApplier) Cleanup() {}

// Discard implements Applier.
func (a WindowsApplier) Discard(installer string) { _ = os.Remove(installer) }
