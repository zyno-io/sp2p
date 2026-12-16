// SPDX-License-Identifier: MIT

package safetext

import "testing"

func TestSanitize(t *testing.T) {
	if got := Sanitize("résumé\x1b]52;c;abc\a\n\u202e"); got != "résumé\\u001b]52;c;abc\\u0007\\u000a\\u202e" {
		t.Fatalf("unsafe display: %q", got)
	}
	if got := Sanitize("a\u2028b\u2029c"); got != "a\\u2028b\\u2029c" {
		t.Fatalf("line separators: %q", got)
	}
}
