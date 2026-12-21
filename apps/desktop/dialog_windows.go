// SPDX-License-Identifier: MIT

//go:build windows

package main

import "github.com/wailsapp/wails/v3/pkg/w32"

// safeQuestionDialog reports whether a Question dialog honors its default and
// cancel buttons. Without comctl32 v6 (a build missing the manifest), Wails
// falls back to a Yes/No MessageBox whose default is the first button, Send.
func safeQuestionDialog() bool { return w32.TaskDialogAvailable() }
