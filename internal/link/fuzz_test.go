// SPDX-License-Identifier: MIT

package link

import "testing"

func FuzzParse(f *testing.F) {
	for _, s := range []string{
		"https://sp2p.io/r#" + testCode,
		"https://sp2p.io/r/#" + testPQCode,
		"sp2p://sp2p.io/r#" + testCode,
		"sp2p://sp2p.io:444/r?c=" + testCode,
		"http://localhost:8080/r#" + testCode,
		"http://[::1]:8080/r#" + testCode,
		"https://[2001:db8::1]/r#" + testCode,
		testCode,
		testPQCode,
		"",
		"https://",
		"https://user@sp2p.io/r#" + testCode,
		"https://sp2p.io/r?c=" + testCode,
		"sp2p://sp2p.io/r?c=" + testCode + "#" + testCode,
		"https://sp2p.io/r#" + testID + "-pqc1.",
	} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, in string) {
		l, err := Parse(in, def)
		if err != nil {
			return
		}
		again, err := Parse(l.ShareURL(), "")
		if err != nil {
			t.Fatalf("ShareURL did not reparse: %v", err)
		}
		if !again.Equal(l) {
			t.Fatalf("round trip changed link: %s vs %s", l, again)
		}
		if l.Server() == "" || l.SessionID() == "" || len(l.Seed()) == 0 {
			t.Fatal("accepted link is incomplete")
		}
	})
}
