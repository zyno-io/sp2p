// SPDX-License-Identifier: MIT

//go:build unix

package appcore

import (
	"os"
	"syscall"
)

// dupFD returns a new descriptor for f that the caller (the core) owns.
func dupFD(f *os.File) (int64, error) {
	fd, err := syscall.Dup(int(f.Fd()))
	return int64(fd), err
}
