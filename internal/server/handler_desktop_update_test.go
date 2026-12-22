// SPDX-License-Identifier: MIT

package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

const (
	testDmgSum = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	testExeSum = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
)

// desktopFixture serves a GitHub releases listing and checksum files, and
// counts requests to each.
type desktopFixture struct {
	srv         *httptest.Server
	apiHits     atomic.Int32
	sumsHits    atomic.Int32
	sumsStatus  atomic.Int32
	sumsBody    atomic.Value // string
	releasesFor func(base string) []githubRelease
}

func newDesktopFixture(t *testing.T, releasesFor func(base string) []githubRelease) *desktopFixture {
	t.Helper()
	f := &desktopFixture{releasesFor: releasesFor}
	f.sumsStatus.Store(http.StatusOK)
	f.sumsBody.Store(testDmgSum + "  sp2p-desktop_darwin_universal.dmg\n" + testExeSum + " *sp2p-desktop_windows_amd64.exe\n")
	mux := http.NewServeMux()
	mux.HandleFunc("/releases", func(w http.ResponseWriter, r *http.Request) {
		f.apiHits.Add(1)
		_ = json.NewEncoder(w).Encode(f.releasesFor(f.srv.URL))
	})
	mux.HandleFunc("/dl/", func(w http.ResponseWriter, r *http.Request) {
		f.sumsHits.Add(1)
		if code := int(f.sumsStatus.Load()); code != http.StatusOK {
			http.Error(w, "nope", code)
			return
		}
		_, _ = w.Write([]byte(f.sumsBody.Load().(string)))
	})
	f.srv = httptest.NewServer(mux)
	t.Cleanup(f.srv.Close)
	return f
}

func desktopAsset(base, tag, name string) githubAsset {
	return githubAsset{Name: name, BrowserDownloadURL: base + "/dl/" + tag + "/" + name}
}

func fullDesktopRelease(base, tag string) githubRelease {
	return githubRelease{TagName: tag, Assets: []githubAsset{
		desktopAsset(base, tag, "sp2p-desktop_darwin_universal.dmg"),
		desktopAsset(base, tag, "sp2p-desktop_windows_amd64.exe"),
		desktopAsset(base, tag, "checksums-desktop.txt"),
	}}
}

func (f *desktopFixture) resolver(t *testing.T) *ReleaseResolver {
	t.Helper()
	r := newResolverWithURL(f.srv.URL + "/releases")
	if err := r.refresh(t.Context()); err != nil {
		t.Fatal(err)
	}
	return r
}

func getUpdate(t *testing.T, h http.Handler, query string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, "/api/desktop/update"+query, nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func TestDesktopUpdate_OK(t *testing.T) {
	f := newDesktopFixture(t, func(base string) []githubRelease {
		return []githubRelease{fullDesktopRelease(base, "desktop-v0.1.1"), fullDesktopRelease(base, "desktop-v0.1.0")}
	})
	h := NewDesktopUpdateHandler(f.resolver(t))

	for _, c := range []struct{ os, ver, sum, asset string }{
		{"darwin", "0.1.1", testDmgSum, "sp2p-desktop_darwin_universal.dmg"},
		{"windows", "0.1.1", testExeSum, "sp2p-desktop_windows_amd64.exe"},
	} {
		rec := getUpdate(t, h, "?os="+c.os)
		if rec.Code != http.StatusOK {
			t.Fatalf("%s: status %d", c.os, rec.Code)
		}
		if cc := rec.Header().Get("Cache-Control"); cc != "public, max-age=300" {
			t.Errorf("%s: Cache-Control = %q", c.os, cc)
		}
		var got DesktopUpdate
		if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
			t.Fatal(err)
		}
		want := DesktopUpdate{Version: c.ver, URL: f.srv.URL + "/dl/desktop-v0.1.1/" + c.asset, SHA256: c.sum}
		if got != want {
			t.Errorf("%s: got %+v, want %+v", c.os, got, want)
		}
	}
}

func TestDesktopUpdate_SelectionSkipsDraftPrereleaseAndMissingAsset(t *testing.T) {
	f := newDesktopFixture(t, func(base string) []githubRelease {
		draft := fullDesktopRelease(base, "desktop-v0.4.0")
		draft.Draft = true
		pre := fullDesktopRelease(base, "desktop-v0.3.0")
		pre.Prerelease = true
		// Newest published release has only the Windows installer.
		winOnly := githubRelease{TagName: "desktop-v0.2.0", Assets: []githubAsset{
			desktopAsset(base, "desktop-v0.2.0", "sp2p-desktop_windows_amd64.exe"),
			desktopAsset(base, "desktop-v0.2.0", "checksums-desktop.txt"),
		}}
		cli := fullDesktopRelease(base, "v9.9.9") // not a desktop tag
		return []githubRelease{draft, pre, cli, winOnly, fullDesktopRelease(base, "desktop-v0.1.0")}
	})
	h := NewDesktopUpdateHandler(f.resolver(t))

	var win, mac DesktopUpdate
	if rec := getUpdate(t, h, "?os=windows"); rec.Code != 200 {
		t.Fatalf("windows status %d", rec.Code)
	} else {
		_ = json.Unmarshal(rec.Body.Bytes(), &win)
	}
	if rec := getUpdate(t, h, "?os=darwin"); rec.Code != 200 {
		t.Fatalf("darwin status %d", rec.Code)
	} else {
		_ = json.Unmarshal(rec.Body.Bytes(), &mac)
	}
	if win.Version != "0.2.0" {
		t.Errorf("windows version = %q, want 0.2.0", win.Version)
	}
	if mac.Version != "0.1.0" {
		t.Errorf("darwin version = %q, want 0.1.0", mac.Version)
	}
}

func TestDesktopUpdate_NotFoundAndBadRequest(t *testing.T) {
	f := newDesktopFixture(t, func(base string) []githubRelease {
		return []githubRelease{{TagName: "v1.0.0", Assets: []githubAsset{desktopAsset(base, "v1.0.0", "sp2p_linux_amd64.tar.gz")}}}
	})
	h := NewDesktopUpdateHandler(f.resolver(t))

	for _, q := range []string{"?os=darwin", "?os=windows"} {
		if rec := getUpdate(t, h, q); rec.Code != http.StatusNotFound {
			t.Errorf("%s: status %d, want 404", q, rec.Code)
		}
	}
	for _, q := range []string{"", "?os=linux", "?os=", "?os=DARWIN"} {
		if rec := getUpdate(t, h, q); rec.Code != http.StatusBadRequest {
			t.Errorf("%q: status %d, want 400", q, rec.Code)
		}
	}
	// No resolver (dev mode): known OS is 404.
	if rec := getUpdate(t, NewDesktopUpdateHandler(nil), "?os=darwin"); rec.Code != http.StatusNotFound {
		t.Errorf("nil resolver: status %d, want 404", rec.Code)
	}
	// Wrong method.
	req := httptest.NewRequest(http.MethodPost, "/api/desktop/update?os=darwin", nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusMethodNotAllowed {
		t.Errorf("POST: status %d, want 405", rec.Code)
	}
}

func TestDesktopUpdate_ChecksumNotKnownThenRetried(t *testing.T) {
	f := newDesktopFixture(t, func(base string) []githubRelease {
		return []githubRelease{fullDesktopRelease(base, "desktop-v0.1.1")}
	})
	f.sumsStatus.Store(http.StatusInternalServerError)
	r := f.resolver(t)
	h := NewDesktopUpdateHandler(r)
	if rec := getUpdate(t, h, "?os=darwin"); rec.Code != http.StatusNotFound {
		t.Fatalf("status %d, want 404 while the checksum is unknown", rec.Code)
	}

	// A later refresh retries and succeeds.
	f.sumsStatus.Store(http.StatusOK)
	if err := r.refresh(t.Context()); err != nil {
		t.Fatal(err)
	}
	if rec := getUpdate(t, h, "?os=darwin"); rec.Code != http.StatusOK {
		t.Fatalf("status %d, want 200 after retry", rec.Code)
	}
}

func TestDesktopUpdate_ChecksumMissingForAsset(t *testing.T) {
	f := newDesktopFixture(t, func(base string) []githubRelease {
		return []githubRelease{fullDesktopRelease(base, "desktop-v0.1.1")}
	})
	f.sumsBody.Store(testExeSum + "  sp2p-desktop_windows_amd64.exe\n")
	h := NewDesktopUpdateHandler(f.resolver(t))
	if rec := getUpdate(t, h, "?os=darwin"); rec.Code != http.StatusNotFound {
		t.Errorf("darwin: status %d, want 404", rec.Code)
	}
	if rec := getUpdate(t, h, "?os=windows"); rec.Code != http.StatusOK {
		t.Errorf("windows: status %d, want 200", rec.Code)
	}
}

func TestDesktopUpdate_CachedNoNewFetches(t *testing.T) {
	f := newDesktopFixture(t, func(base string) []githubRelease {
		return []githubRelease{fullDesktopRelease(base, "desktop-v0.1.1")}
	})
	r := f.resolver(t)
	h := NewDesktopUpdateHandler(r)
	api, sums := f.apiHits.Load(), f.sumsHits.Load()
	if sums != 1 {
		t.Fatalf("checksums fetched %d times at first refresh, want 1", sums)
	}
	for range 5 {
		getUpdate(t, h, "?os=darwin")
		getUpdate(t, h, "?os=windows")
	}
	if f.apiHits.Load() != api || f.sumsHits.Load() != sums {
		t.Errorf("requests triggered fetches: api %d→%d, sums %d→%d", api, f.apiHits.Load(), sums, f.sumsHits.Load())
	}
	// A later refresh re-lists releases but does not refetch checksums for a known tag.
	if err := r.refresh(t.Context()); err != nil {
		t.Fatal(err)
	}
	if f.sumsHits.Load() != sums {
		t.Errorf("checksums refetched for a cached tag")
	}
}

func TestParseChecksums(t *testing.T) {
	a := strings.Repeat("a", 64)
	b := strings.Repeat("B", 64)
	got := parseChecksums([]byte(a + "  one.dmg\r\n" + b + " *two.exe\n\nnot a line\n" + "zz" + a[2:] + "  bad-hex\n" + a[:60] + "  short\n"))
	if len(got) != 2 || got["one.dmg"] != a || got["two.exe"] != strings.ToLower(b) {
		t.Errorf("got %v", got)
	}
}

func TestFetchChecksums_SizeCap(t *testing.T) {
	big := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(strings.Repeat("x", maxChecksumsSize+1)))
	}))
	defer big.Close()
	r := NewReleaseResolver()
	if _, err := r.fetchChecksums(t.Context(), big.URL); err == nil {
		t.Error("expected an error for an oversized checksums file")
	}
}
