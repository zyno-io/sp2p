// SPDX-License-Identifier: MIT

package selftest

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"testing"
	"time"

	"github.com/zyno-io/sp2p/internal/server"
)

func TestParseFlags(t *testing.T) {
	o, err := ParseFlags([]string{"--server", "http://127.0.0.1:1", "--peer", "/bin/sp2p", "--report", "r.json", "--size", "2MiB", "--timeout", "30s"}, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	if o.Server != "http://127.0.0.1:1" || o.Peer != "/bin/sp2p" || o.Report != "r.json" || o.Size != 2<<20 || o.Timeout != 30*time.Second {
		t.Fatalf("got %+v", o)
	}
	for _, bad := range [][]string{
		{},
		{"--server", "ftp://x"},
		{"--server", "http://x", "--size", "lots"},
		{"--server", "http://x", "--size", "0"},
		{"--server", "http://x", "--timeout", "0s"},
		{"--server", "http://x", "extra"},
	} {
		if _, err := ParseFlags(bad, io.Discard); err == nil {
			t.Errorf("ParseFlags(%v) succeeded", bad)
		}
	}
}

func TestParseSize(t *testing.T) {
	for in, want := range map[string]int64{"1": 1, "8MiB": 8 << 20, "512KiB": 512 << 10, "1GiB": 1 << 30, " 3MiB ": 3 << 20} {
		if got, err := ParseSize(in); err != nil || got != want {
			t.Errorf("ParseSize(%q) = %d, %v", in, got, err)
		}
	}
}

func startServer(t *testing.T) string {
	t.Helper()
	srv, err := server.New(server.Config{Addr: ":0", BaseURL: "http://localhost", ConfigDir: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	hs := httptest.NewServer(http.HandlerFunc(srv.Handler().ServeHTTP))
	t.Cleanup(hs.Close)
	return hs.URL
}

// The app-app cases run against an in-process server; the CLI cases need a
// built CLI and run in CI and scripts/selftest.sh.
func TestRunAppAppCases(t *testing.T) {
	if testing.Short() {
		t.Skip("short mode")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	rep := Run(ctx, Options{Server: startServer(t), Size: 1 << 20, Timeout: time.Minute, Version: "test"})
	byName := map[string]CaseResult{}
	for _, c := range rep.Cases {
		byName[c.Name] = c
		t.Logf("%s ok=%v ms=%d method=%s relayed=%v err=%s", c.Name, c.OK, c.Ms, c.Method, c.Relayed, c.Error)
	}
	for _, name := range []string{"app-app-file", "app-app-folder", "app-app-tcp", "cancel"} {
		if c := byName[name]; !c.OK || c.Skipped {
			t.Errorf("%s: %+v", name, c)
		}
	}
	for _, name := range []string{"app-cli", "cli-app"} {
		if c := byName[name]; !c.Skipped {
			t.Errorf("%s should be skipped without --peer: %+v", name, c)
		}
	}
	if byName["app-app-tcp"].Method != "tcp" {
		t.Errorf("tcp lane case used %q", byName["app-app-tcp"].Method)
	}
	// WebRTC needs working ICE between the two peers, which some development
	// machines (VPNs, local-network privacy prompts) do not give; CI does, so
	// there it is strict. A success must always have used the forced lane.
	rtc, found := byName["app-app-webrtc"]
	switch {
	case !found:
		t.Error("app-app-webrtc case missing from the report")
	case rtc.OK && rtc.Method != "webrtc":
		t.Errorf("webrtc lane case used %q", rtc.Method)
	case !rtc.OK && os.Getenv("CI") != "":
		t.Errorf("webrtc lane case failed on CI: %s", rtc.Error)
	case !rtc.OK:
		t.Logf("webrtc lane unavailable here (not CI): %s", rtc.Error)
	}
	if byName["app-app-file"].Bytes != 1<<20 {
		t.Errorf("bytes = %d", byName["app-app-file"].Bytes)
	}
}
