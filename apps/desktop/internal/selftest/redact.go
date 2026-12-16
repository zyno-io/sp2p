// SPDX-License-Identifier: MIT

package selftest

import (
	"regexp"
	"strings"
)

// Messages that leave the selftest (stdout, the JSON report, CI logs) go
// through redact. appcore promises its messages never carry a seed, and the
// CLI's output can include share links; this is a second line of defense, so
// anything that looks like a link or a transfer code is replaced.
var (
	linkRE = regexp.MustCompile(`(?i)\b(?:https?|sp2p|wss?)://[^\s"'<>]*#[^\s"'<>]*`)
	// id-seed: an 8-character session ID, a dash, then a long seed (the
	// post-quantum form starts with "pqc1.").
	codeRE = regexp.MustCompile(`[a-z0-9]{8}-(?:pqc1\.)?[A-Za-z0-9]{16,}`)
	// anything after a # that is long enough to be a code
	fragRE = regexp.MustCompile(`#[A-Za-z0-9._-]{16,}`)
)

func redact(s string) string {
	s = linkRE.ReplaceAllString(s, "<link>")
	s = codeRE.ReplaceAllString(s, "<code>")
	s = fragRE.ReplaceAllString(s, "#<redacted>")
	return s
}

// tail returns the last n bytes of s (on a line boundary when possible),
// redacted.
func tail(s string, n int) string {
	s = strings.TrimSpace(redact(s))
	if len(s) > n {
		s = s[len(s)-n:]
		if i := strings.IndexByte(s, '\n'); i >= 0 {
			s = s[i+1:]
		}
	}
	return s
}
