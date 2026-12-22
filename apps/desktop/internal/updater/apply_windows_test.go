// SPDX-License-Identifier: MIT

//go:build windows

package updater

import (
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"
)

func copyFile(t *testing.T, src, dst string) {
	t.Helper()
	in, err := os.Open(src)
	if err != nil {
		t.Fatal(err)
	}
	defer in.Close()
	out, err := os.Create(dst)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := io.Copy(out, in); err != nil {
		t.Fatal(err)
	}
	if err := out.Close(); err != nil {
		t.Fatal(err)
	}
}

// TestRealApplyHelperRuns spawns the real hidden PowerShell helper, as the app
// does on quit. Stand-in executables replace the installer and the app. The
// helper must wait for the watched process to exit, run the "installer", and
// then delete it. Before, the helper was started with DETACHED_PROCESS, and
// Windows PowerShell exited without running its script.
func TestRealApplyHelperRuns(t *testing.T) {
	sys := filepath.Join(os.Getenv("SystemRoot"), "System32")
	dir := t.TempDir()
	installer := filepath.Join(dir, "update-0.0.1-test.exe")
	app := filepath.Join(dir, "app.exe")
	copyFile(t, filepath.Join(sys, "whoami.exe"), installer)
	copyFile(t, filepath.Join(sys, "hostname.exe"), app)

	// Stands in for the quitting app: the helper must outlast it.
	parent := exec.Command(filepath.Join(sys, "PING.EXE"), "-n", "3", "127.0.0.1")
	if err := parent.Start(); err != nil {
		t.Fatal(err)
	}
	defer parent.Wait()

	a := WindowsApplier{C: WindowsConfig{Exe: app, InstallDir: dir, PID: parent.Process.Pid}}
	if err := a.Apply(installer, true); err != nil {
		t.Fatalf("Apply: %v", err)
	}
	deadline := time.Now().Add(60 * time.Second)
	for time.Now().Before(deadline) {
		if _, err := os.Stat(installer); os.IsNotExist(err) {
			return
		}
		time.Sleep(250 * time.Millisecond)
	}
	t.Fatal("the helper did not run the installer and remove it within 60s")
}
