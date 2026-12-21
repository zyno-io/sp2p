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

// maxDropItems is the most items one window drop may carry. The confirmation
// lists every item, because page script picks the order and anything hidden
// behind "and N more" would be sent unseen; larger sends go through the
// pickers, which page script cannot drive.
const maxDropItems = 15

// confirmDrop asks, in a native dialog, before a window drop becomes a send
// (F12). Page script can post a forged WindowFilesDropped with any paths, and
// on macOS real drops travel through the page too, so Go cannot tell the two
// apart; only the user can. Cancel is the default button, so a forged drop
// timed to land under an Enter keypress does nothing.
//
// Open With, Dock drops and Send To arrive as OS events or process arguments,
// which page script cannot fake, so they skip this prompt.
func confirmDrop(app *application.App, win application.Window, svc *service.Service, dropped []string) {
	paths, problem := checkDrop(dropped)
	if problem == "" && !safeQuestionDialog() {
		problem = "SP2P can't ask for confirmation on this system, so it doesn't send dropped items. Use Choose files or Choose folder instead."
	}
	if problem != "" {
		d := app.Dialog.Info().SetTitle("Nothing was sent").SetMessage(problem)
		if win != nil {
			d.AttachToWindow(win)
		}
		d.Show()
		return
	}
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

// checkDrop validates a drop before it is shown: at most maxDropItems
// entries, each absolute (a relative one would resolve against the working
// directory, so what is shown would not be what is sent). It returns the
// cleaned paths that are both shown and sent, or a message for the user.
func checkDrop(dropped []string) ([]string, string) {
	if len(dropped) > maxDropItems {
		return nil, fmt.Sprintf("You can drop up to %d items at a time. To send more, put them in a folder, or use Choose files or Choose folder.", maxDropItems)
	}
	paths := make([]string, 0, len(dropped))
	for _, p := range dropped {
		if !filepath.IsAbs(p) {
			return nil, "The dropped items could not be read."
		}
		paths = append(paths, filepath.Clean(p))
	}
	return paths, ""
}

// dropPrompt builds the confirmation's title and message: every path in full
// (home shown as ~), escaped for display.
func dropPrompt(paths []string, home string) (title, message string) {
	if len(paths) == 1 {
		title = "Send this item?"
	} else {
		title = fmt.Sprintf("Send these %d items?", len(paths))
	}
	var b strings.Builder
	for _, p := range paths {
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
