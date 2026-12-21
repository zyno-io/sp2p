// SPDX-License-Identifier: MIT

package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/wailsapp/wails/v3/pkg/application"

	"github.com/zyno-io/sp2p/appcore"
	"github.com/zyno-io/sp2p/apps/desktop/internal/service"
)

// maxDropPathsShown caps how many paths the drop confirmation lists.
const maxDropPathsShown = 5

// confirmDrop asks, in a native dialog, before a window drop becomes a send
// (F12). Page script can post a forged WindowFilesDropped with any paths, and
// on macOS real drops travel through the page too, so Go cannot tell the two
// apart; only the user can. Cancel is the default button, so a forged drop
// timed to land under an Enter keypress does nothing.
//
// Open With, Dock drops and Send To arrive as OS events or process arguments,
// which page script cannot fake, so they skip this prompt.
func confirmDrop(app *application.App, win application.Window, svc *service.Service, paths []string) {
	title, message := dropPrompt(paths, homeDir())
	d := app.Dialog.Question().SetTitle(title).SetMessage(message)
	send := d.AddButton("Send")
	send.OnClick(func() {
		// Callbacks can run on the UI thread; the send itself must not.
		go func() { _, _ = svc.SendPaths(paths, service.SrcDrop) }()
	})
	cancel := d.AddButton("Cancel")
	d.SetDefaultButton(cancel)
	d.SetCancelButton(cancel)
	if win != nil {
		d.AttachToWindow(win)
	}
	d.Show()
}

// dropPrompt builds the confirmation's title and message: every path in full
// (home shown as ~), escaped for display, up to maxDropPathsShown.
func dropPrompt(paths []string, home string) (title, message string) {
	if len(paths) == 1 {
		title = "Send this item?"
	} else {
		title = fmt.Sprintf("Send these %d items?", len(paths))
	}
	var b strings.Builder
	for i, p := range paths {
		if i == maxDropPathsShown {
			fmt.Fprintf(&b, "…and %d more\n", len(paths)-maxDropPathsShown)
			break
		}
		b.WriteString(appcore.SafeText(displayPath(p, home)))
		b.WriteByte('\n')
	}
	b.WriteString("\nSP2P will create a link. Anyone who has the link can download what you send.")
	return title, b.String()
}

// displayPath shortens a path under home to ~/...
func displayPath(p, home string) string {
	if home == "" {
		return p
	}
	if rel, err := filepath.Rel(home, p); err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		if rel == "." {
			return "~"
		}
		return "~" + string(filepath.Separator) + rel
	}
	return p
}

func homeDir() string {
	h, _ := os.UserHomeDir()
	return h
}
