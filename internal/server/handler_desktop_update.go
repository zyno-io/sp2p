// SPDX-License-Identifier: MIT

package server

import (
	"encoding/json"
	"net/http"
)

// DesktopUpdateHandler serves GET /api/desktop/update?os=darwin|windows: the
// newest desktop release for the OS with its installer's SHA-256. It reads only
// the release resolver's cache, so a request never reaches GitHub.
type DesktopUpdateHandler struct {
	releases *ReleaseResolver
}

// NewDesktopUpdateHandler creates the handler. releases may be nil (dev mode),
// in which case every known OS answers 404.
func NewDesktopUpdateHandler(releases *ReleaseResolver) *DesktopUpdateHandler {
	return &DesktopUpdateHandler{releases: releases}
}

func (h *DesktopUpdateHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	clientOS := r.URL.Query().Get("os")
	if _, ok := desktopAssets[clientOS]; !ok {
		w.Header().Set("Cache-Control", "no-store")
		http.Error(w, "unknown os", http.StatusBadRequest)
		return
	}
	var (
		u  DesktopUpdate
		ok bool
	)
	if h.releases != nil {
		u, ok = h.releases.DesktopUpdate(clientOS)
	}
	if !ok {
		w.Header().Set("Cache-Control", "no-store")
		http.Error(w, "no desktop release", http.StatusNotFound)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "public, max-age=300")
	_ = json.NewEncoder(w).Encode(u)
}
