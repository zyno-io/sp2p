// SPDX-License-Identifier: MIT

//go:build !windows

package main

// safeQuestionDialog reports whether a Question dialog honors its default and
// cancel buttons; NSAlert always does.
func safeQuestionDialog() bool { return true }
