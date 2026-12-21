// SPDX-License-Identifier: MIT

package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// newTestGitHubAPI creates a mock GitHub releases API server returning the given releases.
func newTestGitHubAPI(t *testing.T, releases []githubRelease) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(releases)
	}))
}

// newResolverWithURL creates a ReleaseResolver pointed at a custom API URL.
func newResolverWithURL(apiURL string) *ReleaseResolver {
	r := NewReleaseResolver()
	r.apiURL = apiURL
	return r
}

func TestReleaseResolver_ResolvesFromNewestRelease(t *testing.T) {
	releases := []githubRelease{
		{
			TagName: "v0.2.0",
			Assets: []githubAsset{
				{Name: "sp2p_linux_amd64.tar.gz", BrowserDownloadURL: "https://github.com/zyno-io/sp2p/releases/download/v0.2.0/sp2p_linux_amd64.tar.gz"},
				{Name: "sp2p_darwin_arm64.tar.gz", BrowserDownloadURL: "https://github.com/zyno-io/sp2p/releases/download/v0.2.0/sp2p_darwin_arm64.tar.gz"},
			},
		},
		{
			TagName: "v0.1.0",
			Assets: []githubAsset{
				{Name: "sp2p_linux_amd64.tar.gz", BrowserDownloadURL: "https://github.com/zyno-io/sp2p/releases/download/v0.1.0/sp2p_linux_amd64.tar.gz"},
			},
		},
	}

	api := newTestGitHubAPI(t, releases)
	defer api.Close()

	r := newResolverWithURL(api.URL)
	got, err := r.ResolveAssetURL(t.Context(), "sp2p_linux_amd64.tar.gz")
	if err != nil {
		t.Fatal(err)
	}
	want := "https://github.com/zyno-io/sp2p/releases/download/v0.2.0/sp2p_linux_amd64.tar.gz"
	if got != want {
		t.Fatalf("got %s, want %s", got, want)
	}
}

func TestReleaseResolver_ScopedRelease(t *testing.T) {
	// Newest release only has Windows assets; Linux asset should come from older release.
	releases := []githubRelease{
		{
			TagName: "v0.1.1-cli-windows",
			Assets: []githubAsset{
				{Name: "sp2p_windows_amd64.zip", BrowserDownloadURL: "https://github.com/zyno-io/sp2p/releases/download/v0.1.1-cli-windows/sp2p_windows_amd64.zip"},
			},
		},
		{
			TagName: "v0.1.0",
			Assets: []githubAsset{
				{Name: "sp2p_linux_amd64.tar.gz", BrowserDownloadURL: "https://github.com/zyno-io/sp2p/releases/download/v0.1.0/sp2p_linux_amd64.tar.gz"},
				{Name: "sp2p_windows_amd64.zip", BrowserDownloadURL: "https://github.com/zyno-io/sp2p/releases/download/v0.1.0/sp2p_windows_amd64.zip"},
				{Name: "sp2p_amd64.deb", BrowserDownloadURL: "https://github.com/zyno-io/sp2p/releases/download/v0.1.0/sp2p_amd64.deb"},
			},
		},
	}

	api := newTestGitHubAPI(t, releases)
	defer api.Close()

	r := newResolverWithURL(api.URL)

	// Windows should resolve to the scoped release (newest).
	got, _ := r.ResolveAssetURL(t.Context(), "sp2p_windows_amd64.zip")
	if got != "https://github.com/zyno-io/sp2p/releases/download/v0.1.1-cli-windows/sp2p_windows_amd64.zip" {
		t.Fatalf("windows asset: got %s", got)
	}

	// Linux should resolve to the older release.
	got, _ = r.ResolveAssetURL(t.Context(), "sp2p_linux_amd64.tar.gz")
	if got != "https://github.com/zyno-io/sp2p/releases/download/v0.1.0/sp2p_linux_amd64.tar.gz" {
		t.Fatalf("linux asset: got %s", got)
	}

	// Deb should resolve to the older release.
	got, _ = r.ResolveAssetURL(t.Context(), "sp2p_amd64.deb")
	if got != "https://github.com/zyno-io/sp2p/releases/download/v0.1.0/sp2p_amd64.deb" {
		t.Fatalf("deb asset: got %s", got)
	}
}

func TestReleaseResolver_SkipsPrereleaseAndDraft(t *testing.T) {
	releases := []githubRelease{
		{
			TagName:    "v0.3.0-rc1",
			Prerelease: true,
			Assets: []githubAsset{
				{Name: "sp2p_linux_amd64.tar.gz", BrowserDownloadURL: "https://example.com/rc1/sp2p_linux_amd64.tar.gz"},
			},
		},
		{
			TagName: "v0.3.0-draft",
			Draft:   true,
			Assets: []githubAsset{
				{Name: "sp2p_darwin_arm64.tar.gz", BrowserDownloadURL: "https://example.com/draft/sp2p_darwin_arm64.tar.gz"},
			},
		},
		{
			TagName: "v0.2.0",
			Assets: []githubAsset{
				{Name: "sp2p_linux_amd64.tar.gz", BrowserDownloadURL: "https://example.com/v0.2.0/sp2p_linux_amd64.tar.gz"},
				{Name: "sp2p_darwin_arm64.tar.gz", BrowserDownloadURL: "https://example.com/v0.2.0/sp2p_darwin_arm64.tar.gz"},
			},
		},
	}

	api := newTestGitHubAPI(t, releases)
	defer api.Close()

	r := newResolverWithURL(api.URL)

	// Linux should skip the prerelease and resolve to v0.2.0.
	got, _ := r.ResolveAssetURL(t.Context(), "sp2p_linux_amd64.tar.gz")
	if got != "https://example.com/v0.2.0/sp2p_linux_amd64.tar.gz" {
		t.Fatalf("expected v0.2.0 (not prerelease), got %s", got)
	}

	// Darwin should skip the draft and resolve to v0.2.0.
	got, _ = r.ResolveAssetURL(t.Context(), "sp2p_darwin_arm64.tar.gz")
	if got != "https://example.com/v0.2.0/sp2p_darwin_arm64.tar.gz" {
		t.Fatalf("expected v0.2.0 (not draft), got %s", got)
	}
}

func TestReleaseResolver_CacheHit(t *testing.T) {
	var fetchCount atomic.Int32
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fetchCount.Add(1)
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode([]githubRelease{
			{
				TagName: "v0.1.0",
				Assets: []githubAsset{
					{Name: "sp2p_linux_amd64.tar.gz", BrowserDownloadURL: "https://example.com/sp2p_linux_amd64.tar.gz"},
				},
			},
		})
	}))
	defer api.Close()

	r := newResolverWithURL(api.URL)

	// First call triggers fetch.
	r.ResolveAssetURL(t.Context(), "sp2p_linux_amd64.tar.gz")
	// Second call should use cache.
	r.ResolveAssetURL(t.Context(), "sp2p_linux_amd64.tar.gz")

	if fetchCount.Load() != 1 {
		t.Fatalf("expected 1 fetch, got %d", fetchCount.Load())
	}
}

func TestReleaseResolver_CacheTTLExpiry(t *testing.T) {
	var fetchCount atomic.Int32
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fetchCount.Add(1)
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode([]githubRelease{
			{
				TagName: "v0.1.0",
				Assets: []githubAsset{
					{Name: "sp2p_linux_amd64.tar.gz", BrowserDownloadURL: "https://example.com/asset"},
				},
			},
		})
	}))
	defer api.Close()

	r := newResolverWithURL(api.URL)

	// First fetch.
	r.ResolveAssetURL(t.Context(), "sp2p_linux_amd64.tar.gz")
	if fetchCount.Load() != 1 {
		t.Fatalf("expected 1 fetch after first call, got %d", fetchCount.Load())
	}

	// Expire the cache by backdating fetchedAt.
	r.mu.Lock()
	r.fetchedAt = time.Now().Add(-releaseCacheTTL - time.Second)
	r.mu.Unlock()

	// Should trigger a new fetch.
	r.ResolveAssetURL(t.Context(), "sp2p_linux_amd64.tar.gz")
	if fetchCount.Load() != 2 {
		t.Fatalf("expected 2 fetches after TTL expiry, got %d", fetchCount.Load())
	}
}

func TestReleaseResolver_FallbackOnAPIError(t *testing.T) {
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer api.Close()

	r := newResolverWithURL(api.URL)
	got, err := r.ResolveAssetURL(t.Context(), "sp2p_linux_amd64.tar.gz")
	if err != nil {
		t.Fatal(err)
	}
	want := githubReleaseBaseURL + "/sp2p_linux_amd64.tar.gz"
	if got != want {
		t.Fatalf("fallback URL:\n  got  %s\n  want %s", got, want)
	}
}

func TestReleaseResolver_FallbackOnUnreachable(t *testing.T) {
	// Point to a server that immediately closes.
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	api.Close() // close immediately

	r := newResolverWithURL(api.URL)
	got, err := r.ResolveAssetURL(t.Context(), "sp2p_darwin_arm64.tar.gz")
	if err != nil {
		t.Fatal(err)
	}
	want := githubReleaseBaseURL + "/sp2p_darwin_arm64.tar.gz"
	if got != want {
		t.Fatalf("fallback URL:\n  got  %s\n  want %s", got, want)
	}
}

func TestReleaseResolver_FallbackForUnknownAsset(t *testing.T) {
	releases := []githubRelease{
		{
			TagName: "v0.1.0",
			Assets: []githubAsset{
				{Name: "sp2p_linux_amd64.tar.gz", BrowserDownloadURL: "https://example.com/asset"},
			},
		},
	}
	api := newTestGitHubAPI(t, releases)
	defer api.Close()

	r := newResolverWithURL(api.URL)
	got, err := r.ResolveAssetURL(t.Context(), "sp2p_nonexistent.tar.gz")
	if err != nil {
		t.Fatal(err)
	}
	want := githubReleaseBaseURL + "/sp2p_nonexistent.tar.gz"
	if got != want {
		t.Fatalf("got %s, want %s", got, want)
	}
}

func TestReleaseResolver_ConcurrentAccess(t *testing.T) {
	releases := []githubRelease{
		{
			TagName: "v0.1.0",
			Assets: []githubAsset{
				{Name: "sp2p_linux_amd64.tar.gz", BrowserDownloadURL: "https://example.com/linux"},
				{Name: "sp2p_darwin_arm64.tar.gz", BrowserDownloadURL: "https://example.com/darwin"},
			},
		},
	}
	api := newTestGitHubAPI(t, releases)
	defer api.Close()

	r := newResolverWithURL(api.URL)

	var wg sync.WaitGroup
	for i := 0; i < 20; i++ {
		wg.Add(1)
		asset := "sp2p_linux_amd64.tar.gz"
		if i%2 == 0 {
			asset = "sp2p_darwin_arm64.tar.gz"
		}
		go func(name string) {
			defer wg.Done()
			_, err := r.ResolveAssetURL(t.Context(), name)
			if err != nil {
				t.Errorf("concurrent resolve: %v", err)
			}
		}(asset)
	}
	wg.Wait()
}

func TestReleaseResolver_LatestVersionForPlatform(t *testing.T) {
	releases := []githubRelease{
		{
			TagName: "v0.1.1-cli-windows",
			Assets: []githubAsset{
				{Name: "sp2p_windows_amd64.zip", BrowserDownloadURL: "https://example.com/windows"},
			},
		},
		{
			TagName: "v0.1.0",
			Assets: []githubAsset{
				{Name: "sp2p_linux_amd64.tar.gz", BrowserDownloadURL: "https://example.com/linux"},
				{Name: "sp2p_darwin_arm64.tar.gz", BrowserDownloadURL: "https://example.com/darwin"},
				{Name: "sp2p_windows_amd64.zip", BrowserDownloadURL: "https://example.com/windows-old"},
			},
		},
	}

	api := newTestGitHubAPI(t, releases)
	defer api.Close()

	r := newResolverWithURL(api.URL)
	// Populate cache via ResolveAssetURL.
	r.ResolveAssetURL(t.Context(), "sp2p_linux_amd64.tar.gz")

	tests := []struct {
		os, arch string
		want     string
	}{
		{"linux", "amd64", "0.1.0"},
		{"darwin", "arm64", "0.1.0"},
		{"windows", "amd64", "0.1.1-cli-windows"},
		{"freebsd", "amd64", ""},  // unknown platform
		{"linux", "arm64", ""},    // no asset for this combo
	}
	for _, tt := range tests {
		got := r.LatestVersionForPlatform(tt.os, tt.arch)
		if got != tt.want {
			t.Errorf("LatestVersionForPlatform(%s, %s) = %q, want %q", tt.os, tt.arch, got, tt.want)
		}
	}
}

func TestReleaseResolver_StaleCacheOnRefreshFailure(t *testing.T) {
	var callCount atomic.Int32
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := callCount.Add(1)
		if n == 1 {
			// First call succeeds.
			w.Header().Set("Content-Type", "application/json")
			json.NewEncoder(w).Encode([]githubRelease{
				{
					TagName: "v0.2.0",
					Assets: []githubAsset{
						{Name: "sp2p_linux_amd64.tar.gz", BrowserDownloadURL: "https://example.com/v0.2.0/linux"},
					},
				},
			})
		} else {
			// Subsequent calls fail.
			w.WriteHeader(http.StatusInternalServerError)
		}
	}))
	defer api.Close()

	r := newResolverWithURL(api.URL)

	// First call populates the cache.
	got, err := r.ResolveAssetURL(t.Context(), "sp2p_linux_amd64.tar.gz")
	if err != nil {
		t.Fatal(err)
	}
	if got != "https://example.com/v0.2.0/linux" {
		t.Fatalf("first call: got %s", got)
	}

	// Expire the cache.
	r.mu.Lock()
	r.fetchedAt = time.Now().Add(-releaseCacheTTL - time.Second)
	r.mu.Unlock()

	// Second call should use stale cache (not the hardcoded fallback URL).
	got, err = r.ResolveAssetURL(t.Context(), "sp2p_linux_amd64.tar.gz")
	if err != nil {
		t.Fatal(err)
	}
	if got != "https://example.com/v0.2.0/linux" {
		t.Fatalf("stale cache fallback: got %s, want stale cached URL", got)
	}

	// LatestVersionForPlatform should also return the stale version.
	if v := r.LatestVersionForPlatform("linux", "amd64"); v != "0.2.0" {
		t.Fatalf("stale version: got %q, want %q", v, "0.2.0")
	}
}

func TestReleaseResolver_BackgroundPolling(t *testing.T) {
	var fetchCount atomic.Int32
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fetchCount.Add(1)
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode([]githubRelease{
			{
				TagName: "v0.3.0",
				Assets: []githubAsset{
					{Name: "sp2p_linux_amd64.tar.gz", BrowserDownloadURL: "https://example.com/linux"},
				},
			},
		})
	}))
	defer api.Close()

	r := newResolverWithURL(api.URL)
	r.Start()
	defer r.Stop()

	// Wait briefly for the initial background fetch.
	time.Sleep(200 * time.Millisecond)

	if fetchCount.Load() < 1 {
		t.Fatal("expected at least 1 background fetch")
	}

	// Cache should be warm — LatestVersionForPlatform should return the version.
	if v := r.LatestVersionForPlatform("linux", "amd64"); v != "0.3.0" {
		t.Fatalf("after background poll: got %q, want %q", v, "0.3.0")
	}
}

func TestReleaseResolver_LatestDesktopVersion(t *testing.T) {
	releases := []githubRelease{
		{TagName: "desktop-v0.3.0", Prerelease: true, Assets: []githubAsset{
			{Name: "sp2p-desktop_darwin_universal.dmg", BrowserDownloadURL: "https://example.com/pre"},
		}},
		{TagName: "desktop-v0.2.0", Draft: true, Assets: []githubAsset{
			{Name: "sp2p-desktop_windows_amd64.exe", BrowserDownloadURL: "https://example.com/draft"},
		}},
		{TagName: "desktop-v0.1.5", Assets: []githubAsset{
			{Name: "sp2p-desktop_darwin_universal.dmg", BrowserDownloadURL: "https://example.com/dmg"},
			{Name: "sp2p-desktop_windows_amd64.exe", BrowserDownloadURL: "https://example.com/exe"},
		}},
		{TagName: "v0.9.0", Assets: []githubAsset{
			{Name: "sp2p_linux_amd64.tar.gz", BrowserDownloadURL: "https://example.com/linux"},
		}},
	}
	api := newTestGitHubAPI(t, releases)
	defer api.Close()

	r := newResolverWithURL(api.URL)
	r.ResolveAssetURL(t.Context(), "sp2p_linux_amd64.tar.gz")

	for os, want := range map[string]string{"darwin": "0.1.5", "windows": "0.1.5", "linux": "", "": ""} {
		if got := r.LatestDesktopVersion(os); got != want {
			t.Errorf("LatestDesktopVersion(%q) = %q, want %q", os, got, want)
		}
	}
	if got := r.LatestVersionForPlatform("linux", "amd64"); got != "0.9.0" {
		t.Errorf("CLI version = %q, want 0.9.0", got)
	}
	// Desktop release must not leak into CLI lookups.
	if got := r.LatestVersionForPlatform("darwin", "arm64"); got != "" {
		t.Errorf("CLI darwin version = %q, want empty", got)
	}
}

func TestSignalHandler_VersionForPlatform_Desktop(t *testing.T) {
	api := newTestGitHubAPI(t, []githubRelease{
		{TagName: "desktop-v1.2.3", Assets: []githubAsset{
			{Name: "sp2p-desktop_darwin_universal.dmg", BrowserDownloadURL: "https://example.com/dmg"},
		}},
		{TagName: "v0.9.0", Assets: []githubAsset{
			{Name: "sp2p_darwin_arm64.tar.gz", BrowserDownloadURL: "https://example.com/cli"},
		}},
	})
	defer api.Close()
	r := newResolverWithURL(api.URL)
	r.ResolveAssetURL(t.Context(), "sp2p_darwin_arm64.tar.gz")

	h := &SignalHandler{releases: r, serverVersion: "9.9.9"}
	if got := h.versionForPlatform("darwin", "arm64", "desktop"); got != "1.2.3" {
		t.Errorf("desktop darwin = %q, want 1.2.3", got)
	}
	if got := h.versionForPlatform("windows", "amd64", "desktop"); got != "" {
		t.Errorf("desktop windows (no asset) = %q, want empty", got)
	}
	if got := h.versionForPlatform("darwin", "arm64", "ios"); got != "" {
		t.Errorf("ios = %q, want empty", got)
	}
	if got := h.versionForPlatform("darwin", "arm64", ""); got != "0.9.0" {
		t.Errorf("cli = %q, want 0.9.0", got)
	}
	nh := &SignalHandler{serverVersion: "9.9.9"}
	if got := nh.versionForPlatform("darwin", "arm64", "desktop"); got != "" {
		t.Errorf("nil resolver desktop = %q, want empty", got)
	}
}
