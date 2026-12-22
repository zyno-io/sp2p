// SPDX-License-Identifier: MIT

package updater

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// realReport runs the real PowerShell signature script on path.
func realReport(t *testing.T, path string) *signatureReport {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	args := append(append([]string{}, psArgs...), psVerifyScript)
	out, err := ExecRunner(ctx, psEnv(os.Getenv, "SP2P_UPDATE_FILE="+path), powershell(os.Getenv), args...)
	if err != nil {
		t.Fatalf("signature script on %s: %v\n%s", path, err, out)
	}
	r, err := parseSignatureReport(out)
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	return r
}

// TestRealAuthenticodePin runs the real script. CI sets SP2P_UPDATER_SIGNED_EXE
// to a published, Signal24-signed binary (same Trusted Signing profile as the
// desktop installer); the pin must accept it and reject a Microsoft-signed
// system binary.
func TestRealAuthenticodePin(t *testing.T) {
	signed := os.Getenv("SP2P_UPDATER_SIGNED_EXE")
	if signed == "" {
		t.Skip("SP2P_UPDATER_SIGNED_EXE not set")
	}
	good := realReport(t, signed)
	if err := good.check(good.Version); err != nil {
		t.Fatalf("Signal24-signed %s rejected: %v (report %+v)", signed, err, *good)
	}

	notepad := filepath.Join(os.Getenv("SystemRoot"), "System32", "notepad.exe")
	other := realReport(t, notepad)
	err := other.check(other.Version)
	if err == nil {
		t.Fatalf("Microsoft-signed notepad.exe passed the Signal24 pin (report %+v)", *other)
	}
	if !strings.Contains(err.Error(), "signer") && !strings.Contains(err.Error(), "status") {
		t.Fatalf("notepad.exe rejected for an unexpected reason: %v", err)
	}
}
