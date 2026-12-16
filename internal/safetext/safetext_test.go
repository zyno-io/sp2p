// SPDX-License-Identifier: MIT

package safetext

import "testing"

func TestSanitize(t *testing.T) {
	if got := Sanitize("résumé\x1b]52;c;abc\a\n‮"); got != "résumé\\u001b]52;c;abc\\u0007\\u000a\\u202e" {
		t.Fatalf("unsafe display: %q", got)
	}
}
