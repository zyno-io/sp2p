// SPDX-License-Identifier: MIT

//go:build windows

package updater

import (
	"os"
	"os/exec"
	"syscall"
)

const (
	createNoWindow  = 0x08000000
	newProcessGroup = 0x00000200
)

func spawnDetached(name string, args ...string) error {
	return spawnDetachedEnv(nil, name, args...)
}

// spawnDetachedEnv starts a hidden process that survives this one.
//
// It must not use DETACHED_PROCESS: Windows PowerShell 5.1 started without a
// console exits at once without running its script. CREATE_NO_WINDOW gives it
// a hidden console instead.
func spawnDetachedEnv(env []string, name string, args ...string) error {
	cmd := exec.Command(name, args...)
	cmd.Env = append(os.Environ(), env...)
	cmd.SysProcAttr = &syscall.SysProcAttr{
		HideWindow:    true,
		CreationFlags: createNoWindow | newProcessGroup,
	}
	if err := cmd.Start(); err != nil {
		return err
	}
	return cmd.Process.Release()
}
