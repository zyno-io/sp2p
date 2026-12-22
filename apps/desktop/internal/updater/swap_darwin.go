// SPDX-License-Identifier: MIT

//go:build darwin

package updater

import "golang.org/x/sys/unix"

// renameSwap atomically exchanges a and b (renamex_np with RENAME_SWAP).
func renameSwap(a, b string) error {
	return unix.RenamexNp(a, b, unix.RENAME_SWAP)
}
