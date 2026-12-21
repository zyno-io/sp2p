// SPDX-License-Identifier: MIT

package main

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
)

// Wails runtime object IDs (application/messageprocessor.go, Wails v3.1.0).
const (
	wailsClipboardObject = 1
	wailsDialogObject    = 5
)

// maxRuntimeBody bounds how much of a runtime call the guard reads. Real calls
// from this app are far smaller; larger ones are refused.
const maxRuntimeBody = 4 << 20

// runtimeGuard refuses page-script calls into the Wails runtime objects this
// app never uses from JavaScript (F12). Clipboard would let script read a
// share link the app copied; Dialog would let it open native pickers. The app
// reads and writes the clipboard and shows its dialogs from Go only.
//
// It sits in front of Wails' own /wails/runtime handler. Chunked calls and
// calls carried in the query string (a WebKitGTK fallback) are refused
// outright, because the guard cannot see their object ID; this app never makes
// such calls on macOS or Windows.
func runtimeGuard(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/wails/runtime" {
			next.ServeHTTP(w, r)
			return
		}
		if r.Header.Get("x-wails-chunk-id") != "" || r.URL.RawQuery != "" {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		body, err := io.ReadAll(io.LimitReader(r.Body, maxRuntimeBody+1))
		_ = r.Body.Close()
		if err != nil || len(body) > maxRuntimeBody {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		var req struct {
			Object *int `json:"object"`
		}
		if json.Unmarshal(body, &req) != nil || req.Object == nil {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		switch *req.Object {
		case wailsClipboardObject, wailsDialogObject:
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		r.Body = io.NopCloser(bytes.NewReader(body))
		r.ContentLength = int64(len(body))
		next.ServeHTTP(w, r)
	})
}
