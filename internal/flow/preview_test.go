// SPDX-License-Identifier: MIT

package flow

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/zyno-io/sp2p/internal/crypto"
	"github.com/zyno-io/sp2p/internal/link"
	"github.com/zyno-io/sp2p/internal/server"
)

func previewFixture(t *testing.T, legacy bool) (*server.SessionManager, *server.Session, *httptest.Server, func(id, seed string) *link.Link, string, []byte) {
	t.Helper()
	sm := server.NewSessionManager(10, 10)
	t.Cleanup(sm.Stop)
	sess, err := sm.Create(nil, "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(server.NewFileInfoHandler(sm))
	t.Cleanup(ts.Close)
	seedEnc, seedRaw, err := crypto.GenerateTransferSeed(legacy)
	if err != nil {
		t.Fatal(err)
	}
	mk := func(id, seed string) *link.Link {
		l, err := link.Parse(ts.URL+"/r#"+id+"-"+seed, "")
		if err != nil {
			t.Fatal(err)
		}
		return l
	}
	return sm, sess, ts, mk, seedEnc, seedRaw
}

func setPreview(t *testing.T, s *server.Session, seed []byte, plaintext string) {
	t.Helper()
	blob, err := crypto.EncryptFileInfo(seed, []byte(plaintext))
	if err != nil {
		t.Fatal(err)
	}
	s.SetFileInfo(base64.StdEncoding.EncodeToString(blob))
}

func TestFetchPreview(t *testing.T) {
	for _, legacy := range []bool{true, false} {
		t.Run(fmt.Sprintf("legacy=%v", legacy), func(t *testing.T) {
			_, sess, _, mk, seedEnc, seedRaw := previewFixture(t, legacy)
			l := mk(sess.ID, seedEnc)

			if _, err := FetchPreview(context.Background(), l, nil); !errors.Is(err, ErrPreviewUnavailable) {
				t.Fatalf("no preview yet: %v", err)
			}
			// The sender sends its full metadata, including fields we ignore.
			setPreview(t, sess, seedRaw, `{"name":"photos","size":987654321,"type":"x","isFolder":true,"streamMode":true,"fileCount":42}`)
			p, err := FetchPreview(context.Background(), l, nil)
			if err != nil {
				t.Fatal(err)
			}
			if *p != (Preview{Name: "photos", Size: 987654321, IsFolder: true, FileCount: 42}) {
				t.Fatalf("preview = %+v", *p)
			}
		})
	}
}

func TestFetchPreviewErrors(t *testing.T) {
	_, sess, _, mk, seedEnc, seedRaw := previewFixture(t, true)

	t.Run("unknown session is offline", func(t *testing.T) {
		if _, err := FetchPreview(context.Background(), mk("23456789", seedEnc), nil); !errors.Is(err, ErrSenderOffline) {
			t.Fatalf("got %v", err)
		}
	})
	t.Run("wrong seed is invalid", func(t *testing.T) {
		setPreview(t, sess, seedRaw, `{"name":"a","size":1}`)
		otherEnc, _, _ := crypto.GenerateTransferSeed(true)
		if _, err := FetchPreview(context.Background(), mk(sess.ID, otherEnc), nil); !errors.Is(err, ErrPreviewInvalid) {
			t.Fatalf("got %v", err)
		}
	})
	for name, plain := range map[string]string{
		"negative size":   `{"name":"a","size":-1}`,
		"huge count":      `{"name":"a","size":1,"fileCount":99999999999}`,
		"negative count":  `{"name":"a","size":1,"fileCount":-2}`,
		"size over int64": `{"name":"a","size":18446744073709551615}`,
		"wrong type":      `{"name":5,"size":1}`,
		"trailing data":   `{"name":"a","size":1} {}`,
		"not json":        `nope`,
		"long name":       `{"name":"` + strings.Repeat("a", 5000) + `","size":1}`,
		"fractional size": `{"name":"a","size":1.5}`,
		"array":           `[]`,
	} {
		t.Run(name, func(t *testing.T) {
			setPreview(t, sess, seedRaw, plain)
			_, err := FetchPreview(context.Background(), mk(sess.ID, seedEnc), nil)
			if !errors.Is(err, ErrPreviewMalformed) {
				t.Fatalf("got %v", err)
			}
		})
	}
	t.Run("names are reduced to the last segment", func(t *testing.T) {
		for in, want := range map[string]string{
			`a/b`:       "b",
			`dir/f.txt`: "f.txt",
			`a\\b`:      "b",
			`/`:         "",
			`\\`:        "",
			`.`:         "",
			`..`:        "",
			`./`:        "",
			``:          "",
			`a\u0000b`:  "ab",
			`x/..`:      "",
		} {
			setPreview(t, sess, seedRaw, `{"name":"`+in+`","size":1}`)
			p, err := FetchPreview(context.Background(), mk(sess.ID, seedEnc), nil)
			if err != nil {
				t.Fatalf("%q: %v", in, err)
			}
			if p.Name != want {
				t.Errorf("name %q = %q, want %q", in, p.Name, want)
			}
		}
	})
	t.Run("name is sanitized", func(t *testing.T) {
		setPreview(t, sess, seedRaw, `{"name":"a\u001b[31m\u202eb","size":0}`)
		p, err := FetchPreview(context.Background(), mk(sess.ID, seedEnc), nil)
		if err != nil {
			t.Fatal(err)
		}
		if strings.ContainsAny(p.Name, "\x1b\u202e") {
			t.Fatalf("unsanitized name %q", p.Name)
		}
	})
}

func TestFetchPreviewTransportCases(t *testing.T) {
	serve := func(h http.HandlerFunc) *link.Link {
		ts := httptest.NewServer(h)
		t.Cleanup(ts.Close)
		l, err := link.Parse(ts.URL+"/r#23456789-3kTMd92mB1x0Qw7RZeYh5A", "")
		if err != nil {
			t.Fatal(err)
		}
		return l
	}
	t.Run("oversized body", func(t *testing.T) {
		l := serve(func(w http.ResponseWriter, r *http.Request) {
			fmt.Fprintf(w, `{"data":"%s"}`, strings.Repeat("A", maxPreviewBody))
		})
		if _, err := FetchPreview(context.Background(), l, nil); err == nil || !strings.Contains(err.Error(), "too large") {
			t.Fatalf("got %v", err)
		}
	})
	t.Run("server error", func(t *testing.T) {
		l := serve(func(w http.ResponseWriter, r *http.Request) { http.Error(w, "boom", 500) })
		if _, err := FetchPreview(context.Background(), l, nil); err == nil || errors.Is(err, ErrSenderOffline) {
			t.Fatalf("got %v", err)
		}
	})
	t.Run("rate limited", func(t *testing.T) {
		l := serve(func(w http.ResponseWriter, r *http.Request) { http.Error(w, "slow down", 429) })
		if _, err := FetchPreview(context.Background(), l, nil); err == nil || !strings.Contains(err.Error(), "429") {
			t.Fatalf("got %v", err)
		}
	})
	t.Run("bad base64", func(t *testing.T) {
		l := serve(func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, `{"data":"!!!"}`) })
		if _, err := FetchPreview(context.Background(), l, nil); !errors.Is(err, ErrPreviewMalformed) {
			t.Fatalf("got %v", err)
		}
	})
	t.Run("redirects are not followed", func(t *testing.T) {
		l := serve(func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, "http://127.0.0.1:1/x", http.StatusFound)
		})
		if _, err := FetchPreview(context.Background(), l, nil); err == nil || errors.Is(err, ErrSenderOffline) {
			t.Fatalf("got %v", err)
		}
	})
	t.Run("plain 404 is retried once", func(t *testing.T) {
		var hits atomic.Int32
		l := serve(func(w http.ResponseWriter, r *http.Request) { hits.Add(1); http.NotFound(w, r) })
		if _, err := FetchPreview(context.Background(), l, nil); !errors.Is(err, ErrSenderOffline) || hits.Load() != 2 {
			t.Fatalf("got %v after %d hits", err, hits.Load())
		}
	})
	t.Run("preview-unavailable 404 is not retried", func(t *testing.T) {
		var hits atomic.Int32
		l := serve(func(w http.ResponseWriter, r *http.Request) { hits.Add(1); http.Error(w, previewUnavailableBody, 404) })
		if _, err := FetchPreview(context.Background(), l, nil); !errors.Is(err, ErrPreviewUnavailable) || hits.Load() != 1 {
			t.Fatalf("got %v after %d hits", err, hits.Load())
		}
	})
	t.Run("old server plain 404 is offline", func(t *testing.T) {
		l := serve(http.NotFound)
		if _, err := FetchPreview(context.Background(), l, nil); !errors.Is(err, ErrSenderOffline) {
			t.Fatalf("got %v", err)
		}
	})
	t.Run("canceled context", func(t *testing.T) {
		l := serve(http.NotFound)
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		if _, err := FetchPreview(ctx, l, nil); err == nil || errors.Is(err, ErrSenderOffline) {
			t.Fatalf("got %v", err)
		}
	})
	t.Run("nil link", func(t *testing.T) {
		if _, err := FetchPreview(context.Background(), nil, nil); err == nil {
			t.Fatal("want error")
		}
	})
	t.Run("error never contains the seed", func(t *testing.T) {
		l := serve(func(w http.ResponseWriter, r *http.Request) { http.Error(w, "boom", 500) })
		_, err := FetchPreview(context.Background(), l, nil)
		if err == nil || strings.Contains(err.Error(), "3kTMd92") {
			t.Fatalf("got %v", err)
		}
	})
}
