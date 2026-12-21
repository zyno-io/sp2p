// SPDX-License-Identifier: MIT

package main

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestRuntimeGuard(t *testing.T) {
	var gotBody string
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		gotBody = string(b)
		w.WriteHeader(http.StatusTeapot)
	})
	h := runtimeGuard(next)

	cases := []struct {
		name, path, body string
		header           map[string]string
		want             int
	}{
		{"binding call", "/wails/runtime", `{"object":0,"method":1,"args":{}}`, nil, http.StatusTeapot},
		{"events", "/wails/runtime", `{"object":3,"method":0}`, nil, http.StatusTeapot},
		{"window drop", "/wails/runtime", `{"object":6,"method":50,"args":{"filenames":["/x"]}}`, nil, http.StatusTeapot},
		{"clipboard", "/wails/runtime", `{"object":1,"method":1}`, nil, http.StatusForbidden},
		{"dialog", "/wails/runtime", `{"object":5,"method":3}`, nil, http.StatusForbidden},
		{"duplicate key, last wins", "/wails/runtime", `{"object":0,"object":1,"method":1}`, nil, http.StatusForbidden},
		{"case-folded key", "/wails/runtime", `{"Object":1,"method":1}`, nil, http.StatusForbidden},
		{"no object", "/wails/runtime", `{"method":1}`, nil, http.StatusForbidden},
		{"bad json", "/wails/runtime", `{`, nil, http.StatusForbidden},
		{"query fallback", "/wails/runtime?object=1&method=1", ``, nil, http.StatusForbidden},
		{"chunked", "/wails/runtime", `{"obj`, map[string]string{"x-wails-chunk-id": "c1"}, http.StatusForbidden},
		{"oversized", "/wails/runtime", `{"object":0,"args":"` + strings.Repeat("a", maxRuntimeBody) + `"}`, nil, http.StatusForbidden},
		{"asset", "/index.html", ``, nil, http.StatusTeapot},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			gotBody = ""
			req := httptest.NewRequest(http.MethodPost, c.path, strings.NewReader(c.body))
			for k, v := range c.header {
				req.Header.Set(k, v)
			}
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)
			if rec.Code != c.want {
				t.Fatalf("status = %d, want %d", rec.Code, c.want)
			}
			if c.want == http.StatusTeapot && gotBody != c.body {
				t.Fatalf("next saw body %q, want %q", gotBody, c.body)
			}
		})
	}
}
