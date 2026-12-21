// SPDX-License-Identifier: MIT

package selftest

import (
	"strings"
	"testing"
)

func TestRedact(t *testing.T) {
	seed := "AwqKfJNy1JacRxtmWObnqN19GfUHvw5xdW89VOvARDB"
	for _, in := range []string{
		"open http://127.0.0.1:1234/r#cm9tpu7f-pqc1." + seed + " failed",
		"code cm9tpu7f-pqc1." + seed,
		"sp2p://host/r#cm9tpu7f-" + seed,
		"x #" + seed,
	} {
		out := redact(in)
		if strings.Contains(out, seed) {
			t.Errorf("redact(%q) = %q still has the seed", in, out)
		}
	}
	if got := redact("dial tcp 127.0.0.1:5: connection refused"); got != "dial tcp 127.0.0.1:5: connection refused" {
		t.Errorf("redact changed an ordinary message: %q", got)
	}
}

func TestTail(t *testing.T) {
	long := strings.Repeat("line of text\n", 200)
	if got := tail(long, 100); len(got) > 100 || !strings.HasPrefix(got, "line") {
		t.Fatalf("tail = %q", got)
	}
}
