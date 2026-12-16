// SPDX-License-Identifier: MIT

// Package platform holds the small OS-specific helpers the desktop service
// needs. It has no UI dependencies.
package platform

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
)

// ErrUnsupported is returned by helpers that have no implementation on the
// current OS (only the Linux test builds hit this).
var ErrUnsupported = errors.New("not supported on this platform")

// DownloadsDir is the user's Downloads folder.
func DownloadsDir() string {
	if dir := downloadsDir(); dir != "" {
		return dir
	}
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		return os.TempDir()
	}
	return filepath.Join(home, "Downloads")
}

// Reveal shows the file or folder at path in the system file manager. The
// path must be absolute.
func Reveal(path string) error {
	if !filepath.IsAbs(path) {
		return fmt.Errorf("reveal: path is not absolute")
	}
	return reveal(path)
}
