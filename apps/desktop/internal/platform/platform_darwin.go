// SPDX-License-Identifier: MIT

//go:build darwin

package platform

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
)

func downloadsDir() string {
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		return ""
	}
	return filepath.Join(home, "Downloads")
}

// reveal selects the item in Finder. The path is passed as one argument (no
// shell, no environment expansion).
func reveal(path string) error {
	if err := exec.Command("/usr/bin/open", "-R", path).Run(); err != nil {
		return fmt.Errorf("open -R: %w", err)
	}
	return nil
}
