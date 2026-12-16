// SPDX-License-Identifier: MIT

// Package safetext sanitizes remote-origin text for display.
package safetext

import (
	"fmt"
	"strings"
	"unicode"
)

// Sanitize escapes control, format, and line-separator characters while
// retaining ordinary Unicode. UI-owned ANSI sequences must never pass
// through this function.
func Sanitize(s string) string {
	var b strings.Builder
	for _, r := range s {
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) || r == '\u2028' || r == '\u2029' {
			fmt.Fprintf(&b, "\\u%04x", r)
		} else {
			b.WriteRune(r)
		}
	}
	return b.String()
}
