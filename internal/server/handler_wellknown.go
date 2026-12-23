// SPDX-License-Identifier: MIT

package server

import (
	"encoding/json"
	"fmt"
	"net/http"
	"regexp"
	"strings"
)

// AppLinksConfig configures Universal Links (iOS/macOS), App Links (Android)
// and the iOS Smart App Banner. Every field is optional; with the zero value
// the well-known files answer 404 and no banner is injected.
type AppLinksConfig struct {
	AppleAppIDs       []string // "TEAMID.bundle.id" values for applinks
	AppleAppClipIDs   []string // "TEAMID.bundle.id.Clip" values for appclips
	AppleAppStoreID   string   // numeric App Store ID, enables the Smart App Banner
	AndroidPackage    string   // Android application ID
	AndroidListed     bool     // the app is public on Google Play: link to it on /r
	AndroidCertSHA256 []string // signing certificate fingerprints, "AA:BB:..." (32 bytes)
}

var (
	appleAppIDPattern    = regexp.MustCompile(`^[A-Z0-9]{10}\.[A-Za-z0-9][A-Za-z0-9.-]*$`)
	appStoreIDPattern    = regexp.MustCompile(`^[0-9]{1,20}$`)
	androidPkgPattern    = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_]*(\.[A-Za-z][A-Za-z0-9_]*)+$`)
	certFingerprintRegex = regexp.MustCompile(`^[0-9A-F]{2}(:[0-9A-F]{2}){31}$`)
)

// cleanList trims entries and drops empty ones.
func cleanList(in []string) []string {
	var out []string
	for _, v := range in {
		if v = strings.TrimSpace(v); v != "" {
			out = append(out, v)
		}
	}
	return out
}

// normalize trims and validates the configuration.
func (c *AppLinksConfig) normalize() error {
	c.AppleAppIDs = cleanList(c.AppleAppIDs)
	c.AppleAppClipIDs = cleanList(c.AppleAppClipIDs)
	c.AndroidCertSHA256 = cleanList(c.AndroidCertSHA256)
	c.AppleAppStoreID = strings.TrimSpace(c.AppleAppStoreID)
	c.AndroidPackage = strings.TrimSpace(c.AndroidPackage)

	for _, id := range c.AppleAppIDs {
		if !appleAppIDPattern.MatchString(id) {
			return fmt.Errorf("invalid apple app ID %q: expected TEAMID.bundle.id (10-character team ID)", id)
		}
	}
	for _, id := range c.AppleAppClipIDs {
		if !appleAppIDPattern.MatchString(id) {
			return fmt.Errorf("invalid apple app clip ID %q: expected TEAMID.bundle.id.Clip (10-character team ID)", id)
		}
	}
	if len(c.AppleAppClipIDs) > 0 && len(c.AppleAppIDs) == 0 {
		return fmt.Errorf("apple app clip IDs require apple app IDs")
	}
	if c.AppleAppStoreID != "" && !appStoreIDPattern.MatchString(c.AppleAppStoreID) {
		return fmt.Errorf("invalid apple app store ID %q: expected digits only", c.AppleAppStoreID)
	}
	if c.AndroidPackage != "" && !androidPkgPattern.MatchString(c.AndroidPackage) {
		return fmt.Errorf("invalid android package %q", c.AndroidPackage)
	}
	for _, fp := range c.AndroidCertSHA256 {
		if !certFingerprintRegex.MatchString(fp) {
			return fmt.Errorf("invalid android cert SHA-256 fingerprint %q: expected 32 colon-separated uppercase hex bytes (AA:BB:...)", fp)
		}
	}
	if c.AndroidListed && c.AndroidPackage == "" {
		return fmt.Errorf("an android play listing needs an android package")
	}
	if len(c.AndroidCertSHA256) > 0 && c.AndroidPackage == "" {
		return fmt.Errorf("android cert fingerprints require an android package")
	}
	return nil
}

// WellKnownHandler serves the app-association files.
type WellKnownHandler struct {
	aasa      []byte // nil: not configured
	assetlink []byte // nil: not configured
}

// NewWellKnownHandler builds the handler from a validated config.
func NewWellKnownHandler(cfg AppLinksConfig) (*WellKnownHandler, error) {
	h := &WellKnownHandler{}
	if len(cfg.AppleAppIDs) > 0 {
		doc := map[string]any{
			"applinks": map[string]any{
				"details": []any{map[string]any{
					"appIDs":     cfg.AppleAppIDs,
					"components": []any{map[string]string{"/": "/r"}},
				}},
			},
		}
		if len(cfg.AppleAppClipIDs) > 0 {
			doc["appclips"] = map[string]any{"apps": cfg.AppleAppClipIDs}
		}
		b, err := json.Marshal(doc)
		if err != nil {
			return nil, err
		}
		h.aasa = b
	}
	if cfg.AndroidPackage != "" && len(cfg.AndroidCertSHA256) > 0 {
		doc := []any{map[string]any{
			"relation": []string{"delegate_permission/common.handle_all_urls"},
			"target": map[string]any{
				"namespace":                "android_app",
				"package_name":             cfg.AndroidPackage,
				"sha256_cert_fingerprints": cfg.AndroidCertSHA256,
			},
		}}
		b, err := json.Marshal(doc)
		if err != nil {
			return nil, err
		}
		h.assetlink = b
	}
	return h, nil
}

func serveWellKnownJSON(w http.ResponseWriter, r *http.Request, body []byte) {
	if body == nil || (r.Method != http.MethodGet && r.Method != http.MethodHead) {
		http.NotFound(w, r)
		return
	}
	setSecurityHeaders(w)
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "public, max-age=3600")
	if r.Method == http.MethodHead {
		return
	}
	w.Write(body)
}

// ServeAppleAppSiteAssociation serves /.well-known/apple-app-site-association.
func (h *WellKnownHandler) ServeAppleAppSiteAssociation(w http.ResponseWriter, r *http.Request) {
	serveWellKnownJSON(w, r, h.aasa)
}

// ServeAssetLinks serves /.well-known/assetlinks.json.
func (h *WellKnownHandler) ServeAssetLinks(w http.ResponseWriter, r *http.Request) {
	serveWellKnownJSON(w, r, h.assetlink)
}

// Register mounts the handlers on mux.
func (h *WellKnownHandler) Register(mux *http.ServeMux) {
	mux.HandleFunc("/.well-known/apple-app-site-association", h.ServeAppleAppSiteAssociation)
	mux.HandleFunc("/.well-known/assetlinks.json", h.ServeAssetLinks)
}
