// SPDX-License-Identifier: MIT

package updater

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// WindowsSigner is the substring the installer's signing certificate's O= or
// CN= must contain.
const WindowsSigner = "Signal24"

// Fixed PowerShell scripts. Untrusted values (file paths) go through the
// environment, never into the script text.
const (
	psVerifyScript = `$ErrorActionPreference = 'Stop'
$f = $env:SP2P_UPDATE_FILE
$s = Get-AuthenticodeSignature -LiteralPath $f
Write-Output ('status:' + $s.Status)
if ($s.SignerCertificate) { Write-Output ('subject:' + $s.SignerCertificate.Subject) }
Write-Output ('version:' + (Get-Item -LiteralPath $f).VersionInfo.ProductVersion)`

	psApplyScript = `$ErrorActionPreference = 'SilentlyContinue'
try { Wait-Process -Id ([int]$env:SP2P_UPDATE_PID) -Timeout 60 } catch {}
$p = Start-Process -FilePath $env:SP2P_UPDATE_INSTALLER -ArgumentList '/S' -Wait -PassThru
if ($env:SP2P_UPDATE_RELAUNCH -eq '1') { Start-Process -FilePath $env:SP2P_UPDATE_EXE }
Remove-Item -LiteralPath $env:SP2P_UPDATE_INSTALLER -Force`
)

var psArgs = []string{"-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command"}

// WindowsConfig configures the Windows verifier and applier.
type WindowsConfig struct {
	Run Runner // nil = ExecRunner
	// Exe is the running executable; InstallDir is the per-user install
	// directory the NSIS installer writes to ($LOCALAPPDATA\Programs\SP2P).
	Exe        string
	InstallDir string
	PID        int
	Spawn      func(env []string, name string, args ...string) error // nil = real
}

func (c *WindowsConfig) run() Runner {
	if c.Run != nil {
		return c.Run
	}
	return ExecRunner
}

// WindowsVerifier checks the installer's Authenticode signature.
type WindowsVerifier struct{ C WindowsConfig }

// Verify implements Verifier. The installer itself is the staged payload.
func (v WindowsVerifier) Verify(ctx context.Context, exe, version string) (string, error) {
	args := append(append([]string{}, psArgs...), psVerifyScript)
	out, err := v.C.run()(ctx, []string{"SP2P_UPDATE_FILE=" + exe}, "powershell", args...)
	if err != nil {
		return "", fmt.Errorf("signature check: %w", err)
	}
	var status, subject, ver string
	for _, line := range strings.Split(string(out), "\n") {
		line = strings.TrimRight(line, "\r")
		switch {
		case strings.HasPrefix(line, "status:"):
			status = strings.TrimPrefix(line, "status:")
		case strings.HasPrefix(line, "subject:"):
			subject = strings.TrimPrefix(line, "subject:")
		case strings.HasPrefix(line, "version:"):
			ver = strings.TrimSpace(strings.TrimPrefix(line, "version:"))
		}
	}
	if status != "Valid" {
		return "", fmt.Errorf("signature status %q", status)
	}
	if !subjectHasSigner(subject, WindowsSigner) {
		return "", errors.New("installer is not signed by the expected publisher")
	}
	if ver != version {
		return "", fmt.Errorf("installer version %q is not %q", ver, version)
	}
	return exe, nil
}

// subjectHasSigner reports whether the O= or CN= value of an X.500 subject
// contains want. Values may be quoted and contain commas.
func subjectHasSigner(subject, want string) bool {
	for _, rdn := range splitDN(subject) {
		k, v, ok := strings.Cut(rdn, "=")
		if !ok {
			continue
		}
		k = strings.ToUpper(strings.TrimSpace(k))
		if k != "O" && k != "CN" {
			continue
		}
		v = strings.Trim(strings.TrimSpace(v), `"`)
		if strings.Contains(v, want) {
			return true
		}
	}
	return false
}

// splitDN splits on commas outside double quotes.
func splitDN(s string) []string {
	var out []string
	var cur strings.Builder
	inQ := false
	for _, r := range s {
		switch {
		case r == '"':
			inQ = !inQ
			cur.WriteRune(r)
		case r == ',' && !inQ:
			out = append(out, cur.String())
			cur.Reset()
		default:
			cur.WriteRune(r)
		}
	}
	return append(out, cur.String())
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
	if err := spawn(env, "powershell", append([]string{"-WindowStyle", "Hidden"}, args...)...); err != nil {
		return fmt.Errorf("start installer helper: %w", err)
	}
	return nil
}

// Discard implements Applier.
func (a WindowsApplier) Discard(installer string) { _ = os.Remove(installer) }
