// SPDX-License-Identifier: MIT

package service

import (
	"runtime"

	"github.com/zyno-io/sp2p/appcore"
)

// UI is the facade bound to JavaScript. It exposes only methods that are safe
// to call from the webview: nothing here takes a file path, and receive codes
// never cross it (links are opaque IDs). Expected failures are returned in
// results and state, never as errors.
type UI struct{ s *Service }

// AppInfo describes the app.
func (u *UI) AppInfo() AppInfo {
	return u.s.appInfo(u.s.cfg.AppVersion, appcore.CoreVersion(), runtime.GOOS)
}

// Snapshot returns the whole state. The first call also reports that the
// frontend is ready.
func (u *UI) Snapshot() Snapshot { return u.s.snapshot() }

// OpenLink previews typed or pasted text.
func (u *UI) OpenLink(input string) OpenResult { return u.s.OpenLink(input, SrcInput) }

// RetryPreview fetches a link's preview again.
func (u *UI) RetryPreview(linkID string) { u.s.RetryPreview(linkID) }

// AcceptLink accepts a previewed link. previewRev must be the PreviewRev the
// user saw.
func (u *UI) AcceptLink(linkID string, previewRev int64) AcceptResult {
	return u.s.AcceptLink(linkID, previewRev)
}

// DeclineLink drops a link that has not been accepted.
func (u *UI) DeclineLink(linkID string) { u.s.DeclineLink(linkID) }

// Cancel stops a transfer; for a send waiting for a receiver it is "Stop
// sharing".
func (u *UI) Cancel(transferID string) { u.s.Cancel(transferID) }

// AnswerRelay answers a relay prompt.
func (u *UI) AnswerRelay(transferID string, allow bool) { u.s.AnswerRelay(transferID, allow) }

// Approve answers an approval prompt for an incoming transfer.
func (u *UI) Approve(transferID string, allow bool) { u.s.Approve(transferID, allow) }

// Dismiss removes a finished transfer or a dead link.
func (u *UI) Dismiss(id string) { u.s.Dismiss(id) }
