// SPDX-License-Identifier: MIT

//go:build !darwin

package updater

import "syscall"

// renameSwap is unsupported off macOS; swapBundle falls back to two renames.
func renameSwap(string, string) error { return syscall.ENOTSUP }
