// SPDX-License-Identifier: MIT

package link

import (
	"fmt"
	"strings"
	"testing"

	"github.com/zyno-io/sp2p/internal/crypto"
)

const (
	testID     = "abc23xyz"
	testSeed   = "3kTMd92mB1x0Qw7RZeYh5A" // classical (128-bit)
	testPQSeed = "pqc1.4Q3V8JpqH2m7YdLw0NcUfKxZ1aEoRtGb9sIiXvMn5Cj"
	testCode   = testID + "-" + testSeed
	testPQCode = testID + "-" + testPQSeed
	def        = "https://sp2p.example"
)

func TestParseAccepted(t *testing.T) {
	cases := []struct {
		name, in, def string
		server, code  string
		pq            bool
	}{
		{"https", "https://sp2p.io/r#" + testCode, "", "https://sp2p.io", testCode, false},
		{"https trailing slash", "https://sp2p.io/r/#" + testCode, "", "https://sp2p.io", testCode, false},
		{"https pqc", "https://sp2p.io/r#" + testPQCode, "", "https://sp2p.io", testPQCode, true},
		{"https port", "https://Host.Example:8443/r#" + testCode, "", "https://host.example:8443", testCode, false},
		{"whitespace", "  \n https://sp2p.io/r#" + testCode + "\t", "", "https://sp2p.io", testCode, false},
		{"sp2p fragment", "sp2p://sp2p.io/r#" + testCode, "", "https://sp2p.io", testCode, false},
		{"sp2p query", "sp2p://sp2p.io:444/r?c=" + testCode, "", "https://sp2p.io:444", testCode, false},
		{"sp2p query pqc", "SP2P://sp2p.io/r?c=" + testPQCode, "", "https://sp2p.io", testPQCode, true},
		{"sp2p loopback ipv4 is http", "sp2p://127.0.0.1:8080/r#" + testCode, "", "http://127.0.0.1:8080", testCode, false},
		{"sp2p loopback ipv6 is http", "sp2p://[::1]:8080/r?c=" + testCode, "", "http://[::1]:8080", testCode, false},
		{"sp2p localhost is http", "sp2p://localhost:9/r#" + testCode, "", "http://localhost:9", testCode, false},
		{"sp2p public host is https", "sp2p://sp2p.example:8443/r#" + testCode, "", "https://sp2p.example:8443", testCode, false},
		{"http localhost", "http://localhost:8080/r#" + testCode, "", "http://localhost:8080", testCode, false},
		{"http 127", "http://127.0.0.1:9/r#" + testCode, "", "http://127.0.0.1:9", testCode, false},
		{"http ipv6 loopback", "http://[::1]:8080/r#" + testCode, "", "http://[::1]:8080", testCode, false},
		{"https ipv6", "https://[2001:db8::1]/r#" + testCode, "", "https://[2001:db8::1]", testCode, false},
		{"bare", testCode, def, def, testCode, false},
		{"bare pqc", testPQCode, def + "/", def, testPQCode, true},
		{"bare http default", testCode, "http://lan.local:8080", "http://lan.local:8080", testCode, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			l, err := Parse(tc.in, tc.def)
			if err != nil {
				t.Fatalf("Parse: %v", err)
			}
			if l.Server() != tc.server {
				t.Errorf("Server = %q, want %q", l.Server(), tc.server)
			}
			if l.Code() != tc.code {
				t.Errorf("Code = %q, want %q", l.Code(), tc.code)
			}
			if l.SessionID() != testID || l.PostQuantum() != tc.pq {
				t.Errorf("id=%q pq=%v", l.SessionID(), l.PostQuantum())
			}
			if want := tc.server + "/r#" + tc.code; l.ShareURL() != want {
				t.Errorf("ShareURL = %q, want %q", l.ShareURL(), want)
			}
			wantLen := 16
			if tc.pq {
				wantLen = 32
			}
			if len(l.Seed()) != wantLen {
				t.Errorf("seed length %d", len(l.Seed()))
			}
			if _, err := crypto.DecodeTransferSeed(l.SeedEncoded()); err != nil {
				t.Error(err)
			}
			if tc.name == "bare http default" {
				return // operator-configured plain http is not a valid shared link
			}
			again, err := Parse(l.ShareURL(), "")
			if err != nil || !again.Equal(l) {
				t.Errorf("round trip failed: %v", err)
			}
		})
	}
}

func TestParseRejected(t *testing.T) {
	long := "https://sp2p.io/r#" + testID + "-" + strings.Repeat("a", MaxInputLen)
	cases := map[string][2]string{
		"empty":               {"", def},
		"blank":               {"   ", def},
		"too long":            {long, def},
		"userinfo":            {"https://user:pw@sp2p.io/r#" + testCode, def},
		"userinfo no pw":      {"https://user@sp2p.io/r#" + testCode, def},
		"empty host":          {"https:///r#" + testCode, def},
		"http remote":         {"http://sp2p.io/r#" + testCode, def},
		"http lookalike":      {"http://127.0.0.1.evil.com/r#" + testCode, def},
		"ftp":                 {"ftp://sp2p.io/r#" + testCode, def},
		"ws":                  {"wss://sp2p.io/r#" + testCode, def},
		"other path":          {"https://sp2p.io/x#" + testCode, def},
		"deep path":           {"https://sp2p.io/r/x#" + testCode, def},
		"no path":             {"https://sp2p.io#" + testCode, def},
		"root path":           {"https://sp2p.io/#" + testCode, def},
		"query on https":      {"https://sp2p.io/r?c=" + testCode, def},
		"query and fragment":  {"sp2p://sp2p.io/r?c=" + testCode + "#" + testCode, def},
		"other query":         {"sp2p://sp2p.io/r?x=" + testCode, def},
		"two query params":    {"sp2p://sp2p.io/r?c=" + testCode + "&d=1", def},
		"encoded query":       {"sp2p://sp2p.io/r?c=%61bc23xyz-" + testSeed, def},
		"empty fragment":      {"https://sp2p.io/r#", def},
		"no fragment":         {"https://sp2p.io/r", def},
		"fragment junk":       {"https://sp2p.io/r#" + testCode + "/x", def},
		"fragment junk 2":     {"https://sp2p.io/r#" + testCode + "?a=1", def},
		"encoded fragment":    {"https://sp2p.io/r#abc23xyz-%33kTMd92mB1x0Qw7RZeYh5A", def},
		"bad port":            {"https://sp2p.io:99999/r#" + testCode, def},
		"port zero":           {"https://sp2p.io:0/r#" + testCode, def},
		"port empty":          {"https://sp2p.io:/r#" + testCode, def},
		"bad host chars":      {"https://sp_2p.io/r#" + testCode, def},
		"empty label":         {"https://sp2p..io/r#" + testCode, def},
		"embedded space":      {"https://sp2p.io/r #" + testCode, def},
		"newline":             {"https://sp2p.io/r#" + testID + "-\n" + testSeed, def},
		"non-ascii":           {"https://sp2p.io/r#" + testID + "-é", def},
		"bare no default":     {testCode, ""},
		"bare bad default":    {testCode, "ftp://x"},
		"bare default path":   {testCode, "https://sp2p.io/x"},
		"bare no dash":        {"abc23xyz", def},
		"bare empty seed":     {testID + "-", def},
		"bad session length":  {"abc23xy-" + testSeed, def},
		"bad session alpha":   {"abc23xy0-" + testSeed, def},
		"upper session":       {"ABC23XYZ-" + testSeed, def},
		"bad seed char":       {testID + "-" + testSeed[:10] + "_" + testSeed[11:], def},
		"seed too large":      {testID + "-" + strings.Repeat("z", 40), def},
		"unknown version":     {testID + "-v2." + testSeed, def},
		"pqc empty":           {testID + "-pqc1.", def},
		"pqc too long":        {testID + "-pqc1." + strings.Repeat("z", 44), def},
		"pqc non-canonical":   {testID + "-pqc1.0" + testPQSeed[5:], def},
		"opaque":              {"https:sp2p.io/r#" + testCode + "://", def},
		"scheme only":         {"https://", def},
		"decimal ip host":     {"https://2130706433/r#" + testCode, def},
		"hex ip host":         {"https://0x7f000001/r#" + testCode, def},
		"mixed hex ip host":   {"https://1.2.3.0x10/r#" + testCode, def},
		"numeric tld":         {"https://example.123/r#" + testCode, def},
		"ipv6 zone":           {"https://[fe80::1%25eth0]/r#" + testCode, def},
		"ipv6 non loopback h": {"http://[2001:db8::1]/r#" + testCode, def},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			if l, err := Parse(tc[0], tc[1]); err == nil {
				t.Fatalf("accepted %q as %s", tc[0], l)
			}
		})
	}
}

func TestStringRedactsSeed(t *testing.T) {
	l, err := Parse("https://sp2p.io/r#"+testCode, "")
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range []string{l.String(), (*l).String(), fmtV(l), fmtV(*l), fmtSharp(l), fmtSharp(*l)} {
		if strings.Contains(s, testSeed) {
			t.Fatalf("seed leaked: %s", s)
		}
	}
}

func TestIsDefaultServer(t *testing.T) {
	l, err := Parse("https://Sp2p.io:8443/r#"+testCode, "")
	if err != nil {
		t.Fatal(err)
	}
	for in, want := range map[string]bool{
		"https://sp2p.io:8443":  true,
		"https://sp2p.io:8443/": true,
		"https://SP2P.io:8443":  true,
		"https://sp2p.io":       false,
		"http://sp2p.io:8443":   false,
		"https://other.io:8443": false,
		"":                      false,
		"not a url":             false,
	} {
		if got := l.IsDefaultServer(in); got != want {
			t.Errorf("IsDefaultServer(%q) = %v, want %v", in, got, want)
		}
	}
	if l.Host() != "sp2p.io:8443" {
		t.Errorf("Host = %q", l.Host())
	}
}

func TestSeedIsCopy(t *testing.T) {
	l, _ := Parse(testCode, def)
	s := l.Seed()
	s[0] ^= 0xff
	if l.Seed()[0] == s[0] {
		t.Fatal("Seed exposes internal state")
	}
}

func fmtV(v any) string                { return fmtSprint("%v", v) }
func fmtSharp(v any) string            { return fmtSprint("%#v", v) }
func fmtSprint(f string, v any) string { return fmt.Sprintf(f, v) }

func TestErrorsNeverEchoInput(t *testing.T) {
	inputs := []string{
		testCode + "https://sp2p.io/r#" + testCode, // code pasted flush against a URL
		testCode + "://x",
		"https://sp2p.io/r#" + testCode + "junk!",
		"ftp://sp2p.io/r#" + testCode,
		"https://u:" + testSeed + "@sp2p.io/r#" + testCode,
		"https://sp2p.io/" + testSeed + "#" + testCode,
		"sp2p://sp2p.io/r?x=" + testSeed,
		testID + "-" + testSeed + "!",
		"abc23xy0-" + testSeed,
	}
	for _, in := range inputs {
		_, err := Parse(in, def)
		if err == nil {
			continue
		}
		if strings.Contains(err.Error(), testSeed) || strings.Contains(err.Error(), testID) {
			t.Errorf("error echoes input: %v", err)
		}
	}
}

func TestIsDefaultServerDefaultPorts(t *testing.T) {
	https, err := Parse("https://sp2p.io:443/r#"+testCode, "")
	if err != nil {
		t.Fatal(err)
	}
	for in, want := range map[string]bool{
		"https://sp2p.io":     true,
		"https://sp2p.io:443": true,
		"http://sp2p.io":      false,
		"http://sp2p.io:443":  false,
		"https://sp2p.io:80":  false,
	} {
		if got := https.IsDefaultServer(in); got != want {
			t.Errorf("IsDefaultServer(%q) = %v, want %v", in, got, want)
		}
	}
	plain, err := Parse("http://localhost:80/r#"+testCode, "")
	if err != nil {
		t.Fatal(err)
	}
	if !plain.IsDefaultServer("http://localhost") || plain.IsDefaultServer("https://localhost") {
		t.Error("http default port handling")
	}
}

func TestAppURLRoundTrip(t *testing.T) {
	for _, in := range []string{
		"http://127.0.0.1:8080/r#" + testCode,
		"http://[::1]:8080/r#" + testCode,
		"http://localhost/r#" + testPQCode,
		"https://sp2p.io/r#" + testCode,
		"https://host.example:8443/r#" + testCode,
	} {
		l, err := Parse(in, "")
		if err != nil {
			t.Fatalf("Parse(%q): %v", in, err)
		}
		app, ok := l.AppURL()
		if !ok || !strings.HasPrefix(app, "sp2p://") {
			t.Fatalf("AppURL(%q) = %q, %v", in, app, ok)
		}
		back, err := Parse(app, "")
		if err != nil {
			t.Fatalf("Parse(AppURL): %v", err)
		}
		if !back.Equal(l) || back.Server() != l.Server() || back.ShareURL() != l.ShareURL() {
			t.Errorf("round trip changed the link: %q -> %q", l.ShareURL(), back.ShareURL())
		}
	}
}

// Links that sp2p:// cannot represent must say so instead of changing scheme.
func TestAppURLRefusesUnrepresentableLinks(t *testing.T) {
	for name, tc := range map[string]struct{ in, def string }{
		"https loopback ip":   {"https://127.0.0.1:8443/r#" + testCode, ""},
		"https localhost":     {"https://localhost/r#" + testCode, ""},
		"http default server": {testCode, "http://192.168.1.5:8080"},
	} {
		l, err := Parse(tc.in, tc.def)
		if err != nil {
			t.Fatalf("%s: Parse: %v", name, err)
		}
		if app, ok := l.AppURL(); ok {
			t.Errorf("%s: AppURL = %q, want not representable", name, app)
		}
	}
}
