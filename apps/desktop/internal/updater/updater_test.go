// SPDX-License-Identifier: MIT

package updater

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type fakeVerifier struct {
	err   error
	calls atomic.Int32
}

func (f *fakeVerifier) Verify(_ context.Context, file, version string) (string, error) {
	f.calls.Add(1)
	if f.err != nil {
		return "", f.err
	}
	if _, err := os.Stat(file); err != nil {
		return "", err
	}
	return file, nil
}

type fakeApplier struct {
	cannot    error
	applyErr  error
	mu        sync.Mutex
	applied   []string
	relaunch  []bool
	discarded []string
}

func (f *fakeApplier) CanApply() error { return f.cannot }
func (f *fakeApplier) Apply(staged string, relaunch bool) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.applyErr != nil {
		return f.applyErr
	}
	f.applied = append(f.applied, staged)
	f.relaunch = append(f.relaunch, relaunch)
	return nil
}
func (f *fakeApplier) Discard(s string) {
	f.mu.Lock()
	f.discarded = append(f.discarded, s)
	f.mu.Unlock()
}

type fixture struct {
	t        *testing.T
	srv      *httptest.Server
	payload  []byte
	version  string
	status   int
	checks   atomic.Int32
	dls      atomic.Int32
	lastUA   atomic.Value
	sumOverr string
	dir      string
	v        *fakeVerifier
	a        *fakeApplier
	now      time.Time
	changes  []Status
}

func newFixture(t *testing.T, payload string) *fixture {
	f := &fixture{t: t, payload: []byte(payload), version: "0.2.0", status: 200, dir: t.TempDir(),
		v: &fakeVerifier{}, a: &fakeApplier{}, now: time.Unix(1_700_000_000, 0)}
	mux := http.NewServeMux()
	mux.HandleFunc("/api/desktop/update", func(w http.ResponseWriter, r *http.Request) {
		f.checks.Add(1)
		f.lastUA.Store(r.Header.Get("User-Agent"))
		if r.URL.Query().Get("os") != "darwin" {
			http.Error(w, "bad os", 400)
			return
		}
		if f.status != 200 {
			http.Error(w, "x", f.status)
			return
		}
		sum := sha256.Sum256(f.payload)
		hexSum := hex.EncodeToString(sum[:])
		if f.sumOverr != "" {
			hexSum = f.sumOverr
		}
		fmt.Fprintf(w, `{"version":%q,"url":%q,"sha256":%q}`, f.version, f.srv.URL+"/file", hexSum)
	})
	mux.HandleFunc("/file", func(w http.ResponseWriter, r *http.Request) {
		f.dls.Add(1)
		_, _ = w.Write(f.payload)
	})
	f.srv = httptest.NewServer(mux)
	t.Cleanup(f.srv.Close)
	return f
}

func (f *fixture) updater(running string) *Updater {
	return New(Config{
		Server: f.srv.URL, Version: running, GOOS: "darwin", StateDir: f.dir,
		Verifier: f.v, Applier: f.a, AllowHTTP: true, Now: func() time.Time { return f.now },
		Env:      func(string) string { return "" },
		OnChange: func(s Status) { f.changes = append(f.changes, s) },
	})
}

func TestTickDownloadsVerifiesAndApplies(t *testing.T) {
	f := newFixture(t, "installer-bytes")
	u := f.updater("0.1.0")
	if err := u.Tick(t.Context()); err != nil {
		t.Fatal(err)
	}
	if st := u.Status(); st.Ready != "0.2.0" || st.Available != "0.2.0" || st.Error != "" {
		t.Fatalf("status = %+v", st)
	}
	if ua, _ := f.lastUA.Load().(string); ua != "sp2p-desktop/0.1.0" {
		t.Errorf("User-Agent = %q", ua)
	}
	u.RequestRelaunch()
	if err := u.ApplyReady(); err != nil {
		t.Fatal(err)
	}
	if len(f.a.applied) != 1 || !f.a.relaunch[0] {
		t.Fatalf("applied %v relaunch %v", f.a.applied, f.a.relaunch)
	}
	// A second apply is a no-op.
	_ = u.ApplyReady()
	if len(f.a.applied) != 1 {
		t.Error("applied twice")
	}
}

func TestApplyOnQuitWithoutRelaunch(t *testing.T) {
	f := newFixture(t, "x")
	u := f.updater("0.1.0")
	_ = u.Tick(t.Context())
	if err := u.ApplyReady(); err != nil || len(f.a.relaunch) != 1 || f.a.relaunch[0] {
		t.Fatalf("err %v relaunch %v", err, f.a.relaunch)
	}
}

func TestCheckThrottleAcrossRestarts(t *testing.T) {
	f := newFixture(t, "x")
	f.version = "0.1.0" // nothing newer: no download
	if err := f.updater("0.1.0").Tick(t.Context()); err != nil {
		t.Fatal(err)
	}
	if f.checks.Load() != 1 {
		t.Fatalf("checks = %d", f.checks.Load())
	}
	// "Restart" 5 hours later: a new Updater reads the cache file.
	f.now = f.now.Add(5 * time.Hour)
	_ = f.updater("0.1.0").Tick(t.Context())
	if f.checks.Load() != 1 {
		t.Errorf("re-checked within 6h: %d", f.checks.Load())
	}
	f.now = f.now.Add(2 * time.Hour)
	_ = f.updater("0.1.0").Tick(t.Context())
	if f.checks.Load() != 2 {
		t.Errorf("did not re-check after 6h: %d", f.checks.Load())
	}
}

func TestCachedResultStillDownloadsAfterRestart(t *testing.T) {
	f := newFixture(t, "x")
	f.v.err = errors.New("boom") // first run: not ready
	_ = f.updater("0.1.0").Tick(t.Context())
	f.v.err = nil
	u := f.updater("0.1.0")
	f.now = f.now.Add(time.Hour)
	if err := u.Tick(t.Context()); err != nil {
		t.Fatal(err)
	}
	if f.checks.Load() != 1 {
		t.Errorf("checks = %d, want 1 (cached)", f.checks.Load())
	}
	if u.Status().Ready != "0.2.0" {
		t.Errorf("status %+v", u.Status())
	}
}

func TestServerChangeInvalidatesCache(t *testing.T) {
	f := newFixture(t, "x")
	f.version = "0.1.0"
	_ = f.updater("0.1.0").Tick(t.Context())
	other := f.updater("0.1.0")
	other.cfg.Server = f.srv.URL + "/" // different string, same host
	_ = other.Tick(t.Context())
	if f.checks.Load() != 2 {
		t.Errorf("checks = %d, want 2", f.checks.Load())
	}
}

func TestRefusesDowngradeAndSameVersion(t *testing.T) {
	for _, offered := range []string{"0.9.0", "1.0.0"} {
		f := newFixture(t, "x")
		f.version = offered
		u := f.updater("1.0.0")
		if err := u.Tick(t.Context()); err != nil {
			t.Fatal(err)
		}
		if f.dls.Load() != 0 || u.Status() != (Status{}) {
			t.Errorf("offered %s: downloaded=%d status=%+v", offered, f.dls.Load(), u.Status())
		}
	}
}

func TestDoesNotReplacePendingWithOlder(t *testing.T) {
	f := newFixture(t, "x")
	f.version = "0.3.0"
	u := f.updater("0.1.0")
	_ = u.Tick(t.Context())
	f.version = "0.2.0"
	f.now = f.now.Add(7 * time.Hour)
	_ = u.Tick(t.Context())
	if u.Status().Ready != "0.3.0" {
		t.Errorf("status %+v", u.Status())
	}
}

func TestNewerSupersedesPendingAndKeepsOneFile(t *testing.T) {
	f := newFixture(t, "one")
	u := f.updater("0.1.0")
	_ = u.Tick(t.Context())
	f.payload, f.version = []byte("two"), "0.3.0"
	f.now = f.now.Add(7 * time.Hour)
	if err := u.Tick(t.Context()); err != nil {
		t.Fatal(err)
	}
	if u.Status().Ready != "0.3.0" {
		t.Fatalf("status %+v", u.Status())
	}
	entries, _ := os.ReadDir(filepath.Join(f.dir, "updates"))
	if len(entries) != 1 || !strings.Contains(entries[0].Name(), "0.3.0") {
		t.Errorf("updates dir = %v", entries)
	}
}

func TestChecksumMismatchRejected(t *testing.T) {
	f := newFixture(t, "payload")
	f.sumOverr = strings.Repeat("0", 64)
	u := f.updater("0.1.0")
	if err := u.Tick(t.Context()); err != nil {
		t.Fatal(err)
	}
	st := u.Status()
	if st.Ready != "" || st.Error == "" || st.Available != "0.2.0" {
		t.Errorf("status %+v", st)
	}
	if f.v.calls.Load() != 0 {
		t.Error("verifier ran on a download with the wrong checksum")
	}
	if entries, _ := os.ReadDir(filepath.Join(f.dir, "updates")); len(entries) != 0 {
		t.Errorf("leftover files: %v", entries)
	}
	_ = u.ApplyReady()
	if len(f.a.applied) != 0 {
		t.Error("applied a rejected update")
	}
	// The same bad version is not retried in this process.
	f.now = f.now.Add(7 * time.Hour)
	_ = u.Tick(t.Context())
	if f.dls.Load() != 1 {
		t.Errorf("downloads = %d, want 1", f.dls.Load())
	}
}

func TestSizeCap(t *testing.T) {
	f := newFixture(t, strings.Repeat("a", 2048))
	u := f.updater("0.1.0")
	u.cfg.MaxSize = 1024
	if err := u.Tick(t.Context()); err != nil {
		t.Fatal(err)
	}
	if st := u.Status(); st.Ready != "" || st.Error == "" {
		t.Errorf("status %+v", st)
	}
	if f.v.calls.Load() != 0 {
		t.Error("verifier ran on an oversized download")
	}
}

func TestSizeCapWithoutContentLength(t *testing.T) {
	big := strings.Repeat("a", 4096)
	mux := http.NewServeMux()
	var base string
	mux.HandleFunc("/api/desktop/update", func(w http.ResponseWriter, r *http.Request) {
		sum := sha256.Sum256([]byte(big))
		fmt.Fprintf(w, `{"version":"0.2.0","url":%q,"sha256":%q}`, base+"/file", hex.EncodeToString(sum[:]))
	})
	mux.HandleFunc("/file", func(w http.ResponseWriter, r *http.Request) {
		w.(http.Flusher).Flush() // chunked: no Content-Length
		_, _ = w.Write([]byte(big))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	base = srv.URL
	v := &fakeVerifier{}
	u := New(Config{Server: srv.URL, Version: "0.1.0", GOOS: "darwin", StateDir: t.TempDir(), Verifier: v,
		Applier: &fakeApplier{}, AllowHTTP: true, MaxSize: 1024, Env: func(string) string { return "" }})
	_ = u.Tick(t.Context())
	if u.Status().Ready != "" || v.calls.Load() != 0 || u.Status().Error == "" {
		t.Errorf("status %+v verifier calls %d", u.Status(), v.calls.Load())
	}
}

func TestVerificationFailureMeansNoApply(t *testing.T) {
	f := newFixture(t, "payload")
	f.v.err = errors.New("bad signature")
	u := f.updater("0.1.0")
	_ = u.Tick(t.Context())
	st := u.Status()
	if st.Ready != "" || st.Error == "" {
		t.Fatalf("status %+v", st)
	}
	u.RequestRelaunch()
	if err := u.ApplyReady(); err != nil || len(f.a.applied) != 0 {
		t.Errorf("err %v applied %v", err, f.a.applied)
	}
	if entries, _ := os.ReadDir(filepath.Join(f.dir, "updates")); len(entries) != 0 {
		t.Errorf("download not deleted: %v", entries)
	}
}

func TestApplyFailureDiscards(t *testing.T) {
	f := newFixture(t, "payload")
	u := f.updater("0.1.0")
	_ = u.Tick(t.Context())
	f.a.applyErr = errors.New("disk full")
	if err := u.ApplyReady(); err == nil {
		t.Fatal("want error")
	}
	if len(f.a.discarded) == 0 {
		t.Error("staged payload not discarded")
	}
}

func TestDisabledNeverTouchesNetwork(t *testing.T) {
	f := newFixture(t, "x")
	for name, mod := range map[string]func(*Config){
		"dev":     func(c *Config) { c.Version = "dev" },
		"empty":   func(c *Config) { c.Version = "" },
		"env":     func(c *Config) { c.Env = func(string) string { return "1" } },
		"linux":   func(c *Config) { c.GOOS = "linux" },
		"noapply": func(c *Config) { c.Applier = nil },
	} {
		cfg := Config{Server: f.srv.URL, Version: "0.1.0", GOOS: "darwin", StateDir: f.dir, Verifier: f.v,
			Applier: f.a, AllowHTTP: true, Env: func(string) string { return "" }}
		mod(&cfg)
		u := New(cfg)
		if !u.Disabled() {
			t.Errorf("%s: not disabled", name)
		}
		u.Start()
		if err := u.Tick(t.Context()); err != nil {
			t.Errorf("%s: %v", name, err)
		}
		u.Stop()
	}
	if f.checks.Load() != 0 {
		t.Errorf("disabled updater made %d requests", f.checks.Load())
	}
}

func TestCannotApplyOnlyAnnounces(t *testing.T) {
	f := newFixture(t, "x")
	f.a.cannot = errors.New("translocated")
	u := f.updater("0.1.0")
	if err := u.Tick(t.Context()); err != nil {
		t.Fatal(err)
	}
	if st := u.Status(); st.Available != "0.2.0" || st.Ready != "" {
		t.Errorf("status %+v", st)
	}
	if f.dls.Load() != 0 {
		t.Error("downloaded although the install cannot self-update")
	}
}

func TestNoReleaseAnd5xx(t *testing.T) {
	f := newFixture(t, "x")
	f.status = 404
	u := f.updater("0.1.0")
	if err := u.Tick(t.Context()); err != nil || u.Status() != (Status{}) {
		t.Errorf("404: err %v status %+v", err, u.Status())
	}
	f2 := newFixture(t, "x")
	f2.status = 500
	if err := f2.updater("0.1.0").Tick(t.Context()); err == nil {
		t.Error("500 should be retried with backoff")
	}
	if _, err := os.Stat(filepath.Join(f2.dir, "update.json")); err == nil {
		t.Error("failed check was cached")
	}
}

func TestRejectsHTTPDownloadURLInProduction(t *testing.T) {
	f := newFixture(t, "x")
	u := f.updater("0.1.0")
	u.cfg.AllowHTTP = false
	_ = u.Tick(t.Context())
	if f.dls.Load() != 0 || u.Status().Ready != "" {
		t.Errorf("downloaded over http: %d %+v", f.dls.Load(), u.Status())
	}
}

func TestReusesVerifiedDownloadAfterRestart(t *testing.T) {
	f := newFixture(t, "payload")
	f.v.err = errors.New("flaky") // first run downloads, verification fails -> file deleted
	_ = f.updater("0.1.0").Tick(t.Context())
	f.v.err = nil
	_ = f.updater("0.1.0").Tick(t.Context())
	if f.dls.Load() != 2 {
		t.Errorf("downloads = %d", f.dls.Load())
	}
	// Now ready: a restarted updater reuses the file without downloading.
	_ = f.updater("0.1.0").Tick(t.Context())
	if f.dls.Load() != 2 {
		t.Errorf("redownloaded: %d", f.dls.Load())
	}
}
