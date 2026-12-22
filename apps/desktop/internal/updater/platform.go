// SPDX-License-Identifier: MIT

package updater

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"time"
)

// Platform builds the real Verifier and Applier for goos from the running
// executable. It returns an error when this install cannot be inspected; the
// caller then leaves the updater off.
func Platform(goos string) (Verifier, Applier, error) {
	exe, err := os.Executable()
	if err != nil {
		return nil, nil, fmt.Errorf("locate executable: %w", err)
	}
	if resolved, err := filepath.EvalSymlinks(exe); err == nil {
		exe = resolved
	}
	switch goos {
	case "darwin":
		bundle := BundleFromExecutable(exe)
		c := MacConfig{Bundle: bundle, PID: os.Getpid()}
		if bundle == "" {
			// Not in a bundle (go run, a bare binary): CanApply refuses.
			return MacVerifier{C: c}, MacApplier{C: c}, nil
		}
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		id, err := c.plistValue(ctx, filepath.Join(bundle, "Contents", "Info.plist"), "CFBundleIdentifier")
		if err != nil {
			return nil, nil, err
		}
		c.BundleID = id
		return MacVerifier{C: c}, MacApplier{C: c}, nil
	case "windows":
		c := WindowsConfig{Exe: exe, PID: os.Getpid()}
		if local := os.Getenv("LOCALAPPDATA"); local != "" {
			c.InstallDir = filepath.Join(local, "Programs", "SP2P")
		}
		return WindowsVerifier{C: c}, WindowsApplier{C: c}, nil
	}
	return nil, nil, fmt.Errorf("updates are not supported on %s", goos)
}

// StateDir returns the per-user directory for update.json and downloads.
func StateDir() (string, error) {
	base, err := os.UserConfigDir()
	if err != nil {
		return "", fmt.Errorf("user config dir: %w", err)
	}
	return filepath.Join(base, "sp2p-desktop"), nil
}
