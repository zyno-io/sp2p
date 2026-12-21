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
	"sync/atomic"
	"time"

	"github.com/zyno-io/sp2p/internal/conn"
	"github.com/zyno-io/sp2p/internal/flow"
	"github.com/zyno-io/sp2p/internal/link"
	"github.com/zyno-io/sp2p/internal/safetext"
	"github.com/zyno-io/sp2p/internal/semver"
	"github.com/zyno-io/sp2p/internal/signal"
)

// version is set with -ldflags "-X github.com/zyno-io/sp2p/appcore.version=...".
var version = "dev"

// DefaultServerURL is used when Options.ServerURL is empty.
const DefaultServerURL = "https://sp2p.io"

const previewTimeout = 20 * time.Second

// IsNewerVersion reports whether candidate is a newer release than current
// (semantic versions). It is false if either version is empty, "dev" or
// unparsable, so IsNewerVersion("0.0.0", v) also tells whether v is a usable
// version at all. Apps use it to keep the highest version they were told about.
func IsNewerVersion(current, candidate string) bool { return semver.IsNewer(current, candidate) }

// SafeText escapes control, format (including bidi overrides) and
// line-separator characters so text the app did not write, such as a file
// name or path, can be shown without being able to reorder or hide its
// characters. Ordinary Unicode is kept.
func SafeText(s string) string { return safetext.Sanitize(s) }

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

	transport string // "" (auto), "tcp", or "webrtc"; see SetTransport
}

// SetTransport restricts the connection lanes: "auto" (the default; TCP and
// WebRTC race), "tcp" or "webrtc". Any other value fails with invalid_request
// and leaves the setting unchanged. Forcing a lane is for tests and
// diagnostics; a forced lane cannot connect where only the other one can.
func (o *Options) SetTransport(t string) error {
	switch t {
	case "", "auto":
		o.transport = conn.TransportAuto
	case "tcp":
		o.transport = conn.TransportTCP
	case "webrtc":
		o.transport = conn.TransportWebRTC
	default:
		return newError(CodeInvalidRequest, "transport must be auto, tcp or webrtc")
	}
	return nil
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
// reachable (older servers return it for live links without a preview). Use
// NewPreviewFetch to be able to cancel it.
func FetchPreview(o *Options, l *Link) (*Preview, error) {
	return NewPreviewFetch(o, l).Run()
}

// PreviewFetch is a cancellable preview fetch. Run blocks (call it from a
// background thread); Cancel may be called from any other thread.
type PreviewFetch struct {
	l      *link.Link
	ctx    context.Context
	cancel context.CancelFunc
	ran    atomic.Bool
}

// NewPreviewFetch prepares a preview fetch. It does no I/O until Run. A nil
// link makes Run fail with invalid_request.
func NewPreviewFetch(o *Options, l *Link) *PreviewFetch {
	ctx, cancel := context.WithCancel(context.Background())
	f := &PreviewFetch{ctx: ctx, cancel: cancel}
	if l != nil {
		f.l = l.l
	}
	return f
}

// Run fetches the preview. It may be called once: a second call fails with
// invalid_request. It uses the same 20 second timeout as FetchPreview. It
// returns code cancelled after Cancel, including a Cancel that came first.
func (f *PreviewFetch) Run() (*Preview, error) {
	if f.ran.Swap(true) {
		return nil, newError(CodeInvalidRequest, "preview fetch already run")
	}
	defer f.cancel()
	if f.l == nil {
		return nil, newError(CodeInvalidRequest, "missing link")
	}
	ctx, cancel := context.WithTimeout(f.ctx, previewTimeout)
	defer cancel()
	p, err := fetchPreview(ctx, f.l)
	if err != nil {
		return nil, mapError(err, f.ctx.Err() != nil)
	}
	return p, nil
}

// Cancel aborts Run. It is idempotent and safe from any goroutine.
func (f *PreviewFetch) Cancel() { f.cancel() }

func fetchPreview(ctx context.Context, l *link.Link) (*Preview, error) {
	p, err := flow.FetchPreview(ctx, l, nil)
	if err != nil {
		return nil, err
	}
	return &Preview{Name: p.Name, Size: p.Size, IsFolder: p.IsFolder, FileCount: p.FileCount, sessionID: l.SessionID()}, nil
}
