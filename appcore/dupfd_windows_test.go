// SPDX-License-Identifier: MIT

//go:build windows

package appcore

import (
	"os"
	"syscall"
)

// dupFD returns a new handle for f that the caller (the core) owns.
func dupFD(f *os.File) (int64, error) {
	p, err := syscall.GetCurrentProcess()
	if err != nil {
		return 0, err
	}
	var h syscall.Handle
	err = syscall.DuplicateHandle(p, syscall.Handle(f.Fd()), p, &h, 0, false, syscall.DUPLICATE_SAME_ACCESS)
	return int64(h), err
}
