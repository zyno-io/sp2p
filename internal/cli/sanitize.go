// SPDX-License-Identifier: MIT

package cli

import "github.com/zyno-io/sp2p/internal/safetext"

// terminalText escapes remote-origin controls while retaining ordinary Unicode.
// UI-owned ANSI sequences must never pass through this function.
func terminalText(s string) string { return safetext.Sanitize(s) }
