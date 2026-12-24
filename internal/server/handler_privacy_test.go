// SPDX-License-Identifier: MIT

package server

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"testing/fstest"
)

func TestPrivacyPageOnlyOnPublicService(t *testing.T) {
	for _, tc := range []struct {
		baseURL string
		want    int
	}{
		{"https://sp2p.io", http.StatusOK},
		{"https://sp2p.io/", http.StatusOK},
		{"https://files.example.com", http.StatusNotFound},
		{"https://sp2p.io.example.com", http.StatusNotFound},
		{"", http.StatusNotFound},
	} {
		h := NewWebHandler(nil, "test", "", tc.baseURL)
		h.useFS(fstest.MapFS{"privacy.html": {Data: []byte("<h1>Privacy Policy</h1>")}})
		rec := httptest.NewRecorder()
		h.ServePrivacyPage(rec, httptest.NewRequest(http.MethodGet, "/privacy", nil))
		if rec.Code != tc.want {
			t.Errorf("base URL %q: status %d, want %d", tc.baseURL, rec.Code, tc.want)
		}
		if got := strings.Contains(rec.Body.String(), "Privacy Policy"); got != (tc.want == http.StatusOK) {
			t.Errorf("base URL %q: policy served = %v", tc.baseURL, got)
		}
		if rec.Header().Get("Content-Security-Policy") == "" {
			t.Errorf("base URL %q: no security headers", tc.baseURL)
		}
	}
}
