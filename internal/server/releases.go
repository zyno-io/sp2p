// SPDX-License-Identifier: MIT

package server

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"sync"
	"time"
)

const (
	githubReleasesURL  = "https://api.github.com/repos/zyno-io/sp2p/releases"
	releaseCacheTTL    = 1 * time.Minute
	releaseHTTPTimeout = 10 * time.Second

	// maxChecksumsSize caps a checksums-desktop.txt download.
	maxChecksumsSize = 64 << 10

	desktopTagPrefix      = "desktop-v"
	desktopChecksumsAsset = "checksums-desktop.txt"
)

// desktopAssets maps a client OS to the desktop installer's release asset.
var desktopAssets = map[string]string{
	"darwin":  "sp2p-desktop_darwin_universal.dmg",
	"windows": "sp2p-desktop_windows_amd64.exe",
}

// desktopRelease is the newest published desktop release that has an asset.
type desktopRelease struct {
	tag          string
	version      string
	assetName    string
	url          string
	checksumsURL string // "" if the release has no checksums asset
}

// DesktopUpdate is what the desktop app's updater needs for one OS.
type DesktopUpdate struct {
	Version string `json:"version"`
	URL     string `json:"url"`
	SHA256  string `json:"sha256"`
}

// githubRelease is a subset of the GitHub API release response.
type githubRelease struct {
	TagName    string        `json:"tag_name"`
	Prerelease bool          `json:"prerelease"`
	Draft      bool          `json:"draft"`
	Assets     []githubAsset `json:"assets"`
}

// githubAsset is a subset of the GitHub API asset response.
type githubAsset struct {
	Name               string `json:"name"`
	BrowserDownloadURL string `json:"browser_download_url"`
}

// resolvedAsset holds the download URL and version for a cached asset.
type resolvedAsset struct {
	url     string
	version string // tag_name with "desktop-v" or "v" prefix stripped
}

// ReleaseResolver fetches the GitHub releases list and resolves asset download
// URLs by scanning all releases (not just "latest"). This handles scoped releases
// (e.g. v0.1.1-cli-windows) that only contain a subset of platform assets.
// Draft and prerelease entries are excluded to match /releases/latest semantics.
//
// Call Start to begin periodic background polling and Stop to cancel it.
// On refresh failure, the previous cache is preserved as a stale fallback.
type ReleaseResolver struct {
	client *http.Client
	apiURL string // overridable for testing

	mu         sync.RWMutex
	cache      map[string]resolvedAsset     // assetName → resolved asset
	desktop    map[string]desktopRelease    // client OS → newest desktop release
	checksums  map[string]map[string]string // release tag → asset name → sha256 hex
	fetchedAt  time.Time
	refreshing bool // prevents concurrent refresh from any caller

	stopCh   chan struct{}
	stopOnce sync.Once
}

// NewReleaseResolver creates a new release resolver.
func NewReleaseResolver() *ReleaseResolver {
	return &ReleaseResolver{
		client: &http.Client{Timeout: releaseHTTPTimeout},
		apiURL: githubReleasesURL,
	}
}

// Start begins periodic background polling of GitHub releases.
// The first fetch happens immediately in the background.
func (r *ReleaseResolver) Start() {
	r.stopCh = make(chan struct{})
	go r.poll()
}

// Stop cancels background polling. Safe to call multiple times.
func (r *ReleaseResolver) Stop() {
	r.stopOnce.Do(func() {
		close(r.stopCh)
	})
}

func (r *ReleaseResolver) poll() {
	// Initial fetch.
	ctx, cancel := context.WithTimeout(context.Background(), releaseHTTPTimeout)
	if err := r.refresh(ctx); err != nil {
		slog.Warn("release resolver: initial refresh failed", "error", err)
	}
	cancel()

	ticker := time.NewTicker(releaseCacheTTL)
	defer ticker.Stop()
	for {
		select {
		case <-r.stopCh:
			return
		case <-ticker.C:
			ctx, cancel := context.WithTimeout(context.Background(), releaseHTTPTimeout)
			if err := r.refresh(ctx); err != nil {
				slog.Warn("release resolver: periodic refresh failed", "error", err)
			}
			cancel()
		}
	}
}

// ResolveAssetURL returns the download URL for the given asset name by scanning
// GitHub releases from newest to oldest. Results are cached with a 1-minute TTL.
// On refresh failure, stale cache entries are used. Falls back to the standard
// /releases/latest/download/ URL only if no cached data exists.
func (r *ReleaseResolver) ResolveAssetURL(ctx context.Context, assetName string) (string, error) {
	// Check fresh cache.
	r.mu.RLock()
	if r.cache != nil && time.Since(r.fetchedAt) < releaseCacheTTL {
		if a, ok := r.cache[assetName]; ok {
			r.mu.RUnlock()
			return a.url, nil
		}
		r.mu.RUnlock()
		// Asset not in cache — return fallback.
		return r.fallbackURL(assetName), nil
	}
	r.mu.RUnlock()

	// Cache expired or empty — attempt refresh (concurrent calls are deduplicated).
	if err := r.refresh(ctx); err != nil {
		slog.Warn("release resolver: refresh failed", "error", err)
	}

	// Check cache (fresh or stale).
	r.mu.RLock()
	defer r.mu.RUnlock()
	if r.cache != nil {
		if a, ok := r.cache[assetName]; ok {
			return a.url, nil
		}
	}
	return r.fallbackURL(assetName), nil
}

// LatestVersionForPlatform returns the latest release version that has an asset
// for the given OS/arch combination, or empty string if unknown.
func (r *ReleaseResolver) LatestVersionForPlatform(clientOS, clientArch string) string {
	ext := ".tar.gz"
	if clientOS == "windows" {
		ext = ".zip"
	}
	assetName := fmt.Sprintf("sp2p_%s_%s%s", clientOS, clientArch, ext)

	r.mu.RLock()
	defer r.mu.RUnlock()
	if a, ok := r.cache[assetName]; ok {
		return a.version
	}
	return ""
}

// LatestDesktopVersion returns the latest desktop app release version for the
// given OS, or empty string if unknown. Desktop releases are tagged
// desktop-vX.Y.Z and carry their own assets, so they never affect CLI versions.
func (r *ReleaseResolver) LatestDesktopVersion(clientOS string) string {
	var assetName string
	switch clientOS {
	case "darwin":
		assetName = "sp2p-desktop_darwin_universal.dmg"
	case "windows":
		assetName = "sp2p-desktop_windows_amd64.exe"
	default:
		return ""
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.cache[assetName].version
}

// DesktopUpdate returns the newest published desktop release for the given OS
// with its installer's SHA-256, from cached data only. ok is false when the OS
// is unknown, there is no such release, or its checksum is not known yet.
func (r *ReleaseResolver) DesktopUpdate(clientOS string) (DesktopUpdate, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	d, ok := r.desktop[clientOS]
	if !ok {
		return DesktopUpdate{}, false
	}
	sum, ok := r.checksums[d.tag][d.assetName]
	if !ok {
		return DesktopUpdate{}, false
	}
	return DesktopUpdate{Version: d.version, URL: d.url, SHA256: sum}, true
}

// parseChecksums parses sha256sum output ("<hex>  name" or "<hex> *name").
// Malformed lines are skipped.
func parseChecksums(data []byte) map[string]string {
	out := map[string]string{}
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimRight(line, "\r")
		sum, name, ok := strings.Cut(line, " ")
		if !ok || len(sum) != 64 {
			continue
		}
		if b, err := hex.DecodeString(sum); err != nil || len(b) != 32 {
			continue
		}
		name = strings.TrimPrefix(name, " ")
		name = strings.TrimPrefix(name, "*")
		if name == "" {
			continue
		}
		out[name] = strings.ToLower(sum)
	}
	return out
}

// fetchChecksums downloads and parses one checksums file (at most 64 KiB).
func (r *ReleaseResolver) fetchChecksums(ctx context.Context, url string) (map[string]string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, fmt.Errorf("create request: %w", err)
	}
	resp, err := r.client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("fetch checksums: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("checksums download returned %d", resp.StatusCode)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxChecksumsSize+1))
	if err != nil {
		return nil, fmt.Errorf("read checksums: %w", err)
	}
	if len(data) > maxChecksumsSize {
		return nil, fmt.Errorf("checksums file larger than %d bytes", maxChecksumsSize)
	}
	return parseChecksums(data), nil
}

// refreshChecksums fetches checksums for each selected desktop release that
// has none cached yet (once per tag) and drops entries for other tags. A
// failed fetch is retried on the next refresh. These are plain asset downloads,
// not GitHub API calls.
func (r *ReleaseResolver) refreshChecksums(ctx context.Context, desktop map[string]desktopRelease) {
	r.mu.RLock()
	have := r.checksums
	r.mu.RUnlock()

	next := map[string]map[string]string{}
	for _, d := range desktop {
		if _, done := next[d.tag]; done {
			continue
		}
		if m, ok := have[d.tag]; ok {
			next[d.tag] = m
			continue
		}
		if d.checksumsURL == "" {
			continue
		}
		fctx, cancel := context.WithTimeout(ctx, releaseHTTPTimeout)
		m, err := r.fetchChecksums(fctx, d.checksumsURL)
		cancel()
		if err != nil {
			slog.Warn("release resolver: desktop checksums fetch failed", "tag", d.tag, "error", err)
			continue
		}
		next[d.tag] = m
	}
	r.mu.Lock()
	r.checksums = next
	r.mu.Unlock()
}

// releaseVersion derives the version from a release tag ("desktop-v" or "v" prefix).
func releaseVersion(tag string) string {
	if v, ok := strings.CutPrefix(tag, "desktop-v"); ok {
		return v
	}
	return strings.TrimPrefix(tag, "v")
}

// refresh fetches the releases list from GitHub and rebuilds the cache.
// For each asset name, the first (newest) non-prerelease, non-draft release wins.
// Fetches up to 100 releases in a single request.
// On failure, the existing cache is preserved (not cleared).
// Concurrent calls are deduplicated via the refreshing flag.
func (r *ReleaseResolver) refresh(ctx context.Context) error {
	r.mu.Lock()
	if r.refreshing {
		r.mu.Unlock()
		return nil // another goroutine is already refreshing
	}
	r.refreshing = true
	r.mu.Unlock()

	defer func() {
		r.mu.Lock()
		r.refreshing = false
		r.mu.Unlock()
	}()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, r.apiURL+"?per_page=100", nil)
	if err != nil {
		return fmt.Errorf("create request: %w", err)
	}
	req.Header.Set("Accept", "application/vnd.github+json")

	resp, err := r.client.Do(req)
	if err != nil {
		return fmt.Errorf("fetch releases: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("github API returned %d", resp.StatusCode)
	}

	var releases []githubRelease
	if err := json.NewDecoder(resp.Body).Decode(&releases); err != nil {
		return fmt.Errorf("decode releases: %w", err)
	}

	cache := make(map[string]resolvedAsset)
	desktop := make(map[string]desktopRelease)
	// Releases are returned newest-first by GitHub.
	// First occurrence of each asset name wins (newest release).
	for _, rel := range releases {
		if rel.Draft || rel.Prerelease {
			continue
		}
		version := releaseVersion(rel.TagName)
		if strings.HasPrefix(rel.TagName, desktopTagPrefix) {
			var sumsURL string
			for _, asset := range rel.Assets {
				if asset.Name == desktopChecksumsAsset {
					sumsURL = asset.BrowserDownloadURL
				}
			}
			for clientOS, name := range desktopAssets {
				if _, exists := desktop[clientOS]; exists {
					continue
				}
				for _, asset := range rel.Assets {
					if asset.Name == name {
						desktop[clientOS] = desktopRelease{
							tag: rel.TagName, version: version, assetName: name,
							url: asset.BrowserDownloadURL, checksumsURL: sumsURL,
						}
					}
				}
			}
		}
		for _, asset := range rel.Assets {
			if _, exists := cache[asset.Name]; !exists {
				cache[asset.Name] = resolvedAsset{
					url:     asset.BrowserDownloadURL,
					version: version,
				}
			}
		}
	}

	r.mu.Lock()
	r.cache = cache
	r.desktop = desktop
	r.fetchedAt = time.Now()
	r.mu.Unlock()

	// Not bound to ctx's remaining time: the listing above is already cached.
	r.refreshChecksums(context.WithoutCancel(ctx), desktop)

	slog.Info("release resolver: cache refreshed", "assets", len(cache))
	return nil
}

// fallbackURL returns the standard GitHub latest-release URL for the asset.
func (r *ReleaseResolver) fallbackURL(assetName string) string {
	return fmt.Sprintf("%s/%s", githubReleaseBaseURL, assetName)
}
