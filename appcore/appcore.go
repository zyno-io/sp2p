// SPDX-License-Identifier: MIT

// Package appcore is the Go API that the first-party sp2p apps call: the
// desktop app (Wails, plain Go) and the mobile apps (gomobile bindings for
// Swift and Kotlin). First-party sp2p apps only. No API stability guarantees.
//
// The exported API is restricted to what gomobile can bind: signed integers,
// float64, bool, string, []byte, error, exported struct pointers, and
// interfaces whose methods use those types.
//
// Limitation: the receiver does not rejoin on its own when the sender's
// connection drops mid-pairing beyond what the flow already retries; the
// browser receiver has this and the apps can add it later.
package appcore

import (
	"context"
	"strings"
	"time"

	"github.com/zyno-io/sp2p/internal/flow"
	"github.com/zyno-io/sp2p/internal/link"
	"github.com/zyno-io/sp2p/internal/signal"
)

// version is set with -ldflags "-X github.com/zyno-io/sp2p/appcore.version=...".
var version = "dev"

// DefaultServerURL is used when Options.ServerURL is empty.
const DefaultServerURL = "https://sp2p.io"

const previewTimeout = 20 * time.Second

// CoreVersion returns the version of the core module ("dev" if unset).
func CoreVersion() string { return version }

// Options configures sends, receives, and preview fetches.
type Options struct {
	ServerURL     string // https base URL; "" = https://sp2p.io
	ClientApp     string // "desktop", "ios", or "android"
	ClientVersion string // app version; mobile passes "" (no update prompts)
	CacheDir      string // for temp files if ever needed; may be ""
	AllowRelay    bool   // use a TURN relay without prompting
	Parallel      int64  // 0 = auto

	transport string // test hook: "" (auto), "tcp", or "webrtc"
}

// NewOptions returns Options with defaults.
func NewOptions() *Options { return &Options{} }

// serverBase returns the validated http(s) base URL without a trailing slash.
func (o *Options) serverBase() (string, error) {
	base := DefaultServerURL
	if o != nil && strings.TrimSpace(o.ServerURL) != "" {
		base = strings.TrimRight(strings.TrimSpace(o.ServerURL), "/")
	}
	if !strings.HasPrefix(base, "https://") && !strings.HasPrefix(base, "http://") {
		return "", newError(CodeInvalidRequest, "server URL must start with https:// or http://")
	}
	return base, nil
}

func (o *Options) clientApp() string {
	if o == nil {
		return ""
	}
	return signal.NormalizeClientApp(o.ClientApp)
}

func (o *Options) clientVersion() string {
	if o == nil {
		return ""
	}
	return o.ClientVersion
}

func (o *Options) parallel() int {
	if o == nil || o.Parallel < 0 || o.Parallel > 6 {
		return 0
	}
	return int(o.Parallel)
}

func (o *Options) transportMode() string {
	if o == nil {
		return ""
	}
	return o.transport
}

func (o *Options) relayOK() bool { return o != nil && o.AllowRelay }

// Link is a parsed transfer link.
type Link struct{ l *link.Link }

// ParseLink parses a full link (https://host/r#code, sp2p://host/r#code,
// sp2p://host/r?c=code) or a bare "id-seed" code, which uses defaultServer.
func ParseLink(input, defaultServer string) (*Link, error) {
	l, err := link.Parse(input, defaultServer)
	if err != nil {
		return nil, newError(CodeInvalidLink, err.Error())
	}
	return &Link{l: l}, nil
}

// ServerURL returns the link's http(s) base URL.
func (l *Link) ServerURL() string { return l.l.Server() }

// Host returns the link's host, with any explicit port.
func (l *Link) Host() string { return l.l.Host() }

// SessionID returns the session identifier (not secret).
func (l *Link) SessionID() string { return l.l.SessionID() }

// PostQuantum reports whether the link uses the hybrid post-quantum suite.
func (l *Link) PostQuantum() bool { return l.l.PostQuantum() }

// ShareURL returns the full https link, including the secret code.
func (l *Link) ShareURL() string { return l.l.ShareURL() }

// IsDefaultServer reports whether the link points at defaultServer.
func (l *Link) IsDefaultServer(defaultServer string) bool { return l.l.IsDefaultServer(defaultServer) }

// Preview is the sender's summary of what is being shared.
type Preview struct {
	Name      string // display name, sanitized; "" if the sender gave none
	Size      int64
	IsFolder  bool
	FileCount int64

	sessionID string // the link the preview was fetched for; set by FetchPreview
}

// FetchPreview downloads and decrypts the sender's preview, with a 20 second
// overall timeout. A sender_offline error is soft: the sender may still be
// reachable (older servers return it for live links without a preview).
func FetchPreview(o *Options, l *Link) (*Preview, error) {
	if l == nil || l.l == nil {
		return nil, newError(CodeInvalidRequest, "missing link")
	}
	ctx, cancel := context.WithTimeout(context.Background(), previewTimeout)
	defer cancel()
	p, err := fetchPreview(ctx, l.l)
	if err != nil {
		return nil, mapError(err, false)
	}
	return p, nil
}

func fetchPreview(ctx context.Context, l *link.Link) (*Preview, error) {
	p, err := flow.FetchPreview(ctx, l, nil)
	if err != nil {
		return nil, err
	}
	return &Preview{Name: p.Name, Size: p.Size, IsFolder: p.IsFolder, FileCount: p.FileCount, sessionID: l.SessionID()}, nil
}
