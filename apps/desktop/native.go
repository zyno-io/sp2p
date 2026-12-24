// SPDX-License-Identifier: MIT

package main

import (
	"runtime"
	"strings"

	"github.com/wailsapp/wails/v3/pkg/application"

	"github.com/zyno-io/sp2p/apps/desktop/internal/platform"
	"github.com/zyno-io/sp2p/apps/desktop/internal/service"
	"github.com/zyno-io/sp2p/apps/desktop/internal/updater"
)

// Native is bound to JavaScript next to the service's UI facade. Everything
// that needs the OS (pickers, clipboard, the file manager) lives here, and all
// of it goes by opaque IDs: the bound methods never take a path or return
// clipboard text. Wails' own runtime also exposes Clipboard and Dialog objects
// to page script; runtimeGuard (runtimeguard.go) refuses those calls (F12).
// Page script could still forge a window file drop, so this relies on the CSP
// and on rendering data with textContent to keep script out of the webview.
type Native struct {
	app *application.App
	svc *service.Service
	upd *updater.Updater
}

func (n *Native) window() application.Window {
	if w, ok := n.app.Window.GetByName("main"); ok {
		return w
	}
	return nil
}

// PickFilesAndSend shows a multi-file picker and sends the selection as one
// send.
func (n *Native) PickFilesAndSend() {
	d := n.app.Dialog.OpenFile().
		CanChooseFiles(true).
		CanChooseDirectories(false).
		SetTitle("Choose files to send")
	if w := n.window(); w != nil {
		d.AttachToWindow(w)
	}
	paths, err := d.PromptForMultipleSelection()
	if err != nil || len(paths) == 0 {
		return
	}
	_, _ = n.svc.SendPaths(paths, service.SrcPicker)
}

// PickFolderAndSend shows a folder picker and sends the folder.
func (n *Native) PickFolderAndSend() {
	d := n.app.Dialog.OpenFile().
		CanChooseFiles(false).
		CanChooseDirectories(true).
		CanCreateDirectories(false).
		SetTitle("Choose a folder to send")
	if w := n.window(); w != nil {
		d.AttachToWindow(w)
	}
	dir, err := d.PromptForSingleSelection()
	if err != nil || dir == "" {
		return
	}
	_, _ = n.svc.SendPaths([]string{dir}, service.SrcPicker)
}

// PickDestination chooses where a link's transfer is saved.
func (n *Native) PickDestination(linkID string) {
	d := n.app.Dialog.OpenFile().
		CanChooseFiles(false).
		CanChooseDirectories(true).
		CanCreateDirectories(true).
		SetTitle("Save to")
	if w := n.window(); w != nil {
		d.AttachToWindow(w)
	}
	dir, err := d.PromptForSingleSelection()
	if err != nil || dir == "" {
		return
	}
	_ = n.svc.SetDestination(linkID, dir)
}

// PasteLink reads the clipboard and opens it as a link. The text never
// reaches JavaScript.
func (n *Native) PasteLink() service.OpenResult {
	text, ok := n.app.Clipboard.Text()
	if !ok || text == "" {
		return service.OpenResult{ErrorCode: "invalid_link", ErrorMessage: "The clipboard has no text."}
	}
	return n.svc.OpenLink(text, service.SrcPaste)
}

// CopyLink puts a send's share link on the clipboard.
func (n *Native) CopyLink(transferID string) {
	if url, ok := n.svc.ShareURL(transferID); ok {
		n.app.Clipboard.SetText(url)
	}
}

// Reveal shows a finished receive in Finder or Explorer.
func (n *Native) Reveal(transferID string) {
	if path, ok := n.svc.SavedPath(transferID); ok {
		_ = platform.Reveal(path)
	}
}

// updateAssets maps GOOS to the desktop installer's release asset name. The
// server redirects /dl/<asset> to the newest desktop release.
var updateAssets = map[string]string{
	"darwin":  "sp2p-desktop_darwin_universal.dmg",
	"windows": "sp2p-desktop_windows_amd64.exe",
}

// updateURL builds the download URL for the update banner, or "" on an
// unsupported OS. It is built here, never taken from JavaScript.
func updateURL(server, goos string) string {
	asset, ok := updateAssets[goos]
	if !ok || server == "" {
		return ""
	}
	return strings.TrimRight(server, "/") + "/dl/" + asset
}

// OpenUpdate opens the default server's download for this OS in the browser.
func (n *Native) OpenUpdate() {
	if u := updateURL(n.svc.DefaultServer(), runtime.GOOS); u != "" {
		_ = n.app.Browser.OpenURL(u)
	}
}

// OpenPrivacy opens the privacy policy in the browser. It is always the public
// service's page: the policy covers the app whichever server is the default.
func (n *Native) OpenPrivacy() {
	_ = n.app.Browser.OpenURL("https://sp2p.io/privacy")
}

// RestartToUpdate quits and relaunches into the update the updater has staged.
// It returns "ok" (the app is quitting; OnShutdown applies the update),
// "busy" (a transfer or share link is live) or "unavailable" (nothing ready).
func (n *Native) RestartToUpdate() string {
	if n.upd == nil || !n.upd.Ready() {
		return "unavailable"
	}
	if n.svc.Busy() {
		return "busy"
	}
	n.upd.RequestRelaunch()
	n.app.Quit()
	return "ok"
}
