// SPDX-License-Identifier: MIT

package main

import (
	"fmt"
	"path/filepath"
	"strings"
	"testing"
)

func TestDropPromptSingle(t *testing.T) {
	home := filepath.FromSlash("/home/u")
	title, msg := dropPrompt([]string{filepath.FromSlash("/home/u/.ssh")}, home)
	if title != "Send this item?" {
		t.Fatalf("title = %q", title)
	}
	if want := filepath.FromSlash("~/.ssh") + "\n"; !strings.HasPrefix(msg, want) {
		t.Fatalf("message = %q, want prefix %q", msg, want)
	}
	if !strings.Contains(msg, "Anyone who has the link") {
		t.Fatalf("message lacks the link warning: %q", msg)
	}
}

func TestDropPromptListsEveryPathEscaped(t *testing.T) {
	var paths []string
	for i := 0; i < maxDropItems; i++ {
		paths = append(paths, filepath.FromSlash(fmt.Sprintf("/data/f%02d", i)))
	}
	paths[0] = filepath.FromSlash("/data/a\u202Etxt.exe")
	title, msg := dropPrompt(paths, "")
	if title != fmt.Sprintf("Send these %d items?", maxDropItems) {
		t.Fatalf("title = %q", title)
	}
	if strings.ContainsRune(msg, '\u202E') || !strings.Contains(msg, `\u202e`) {
		t.Fatalf("bidi override not escaped: %q", msg)
	}
	for _, p := range paths[1:] {
		if !strings.Contains(msg, p+"\n") {
			t.Fatalf("message hides %q: %q", p, msg)
		}
	}
}

func TestCheckDrop(t *testing.T) {
	root := t.TempDir() // absolute on every OS, drive letter included
	abs := root + string(filepath.Separator) + filepath.FromSlash("x/../y")
	got, problem := checkDrop([]string{abs})
	if problem != "" || len(got) != 1 || got[0] != filepath.Join(root, "y") {
		t.Fatalf("checkDrop(abs) = %q, %q", got, problem)
	}
	for _, bad := range [][]string{{"."}, {".ssh"}, {abs, "rel/x"}} {
		if got, problem := checkDrop(bad); problem == "" || got != nil {
			t.Errorf("checkDrop(%q) accepted a relative path: %q", bad, got)
		}
	}
	many := make([]string, maxDropItems+1)
	for i := range many {
		many[i] = filepath.Join(root, fmt.Sprintf("f%d", i))
	}
	if got, problem := checkDrop(many); problem == "" || got != nil {
		t.Errorf("checkDrop accepted %d items", len(many))
	}
	if _, problem := checkDrop(many[:maxDropItems]); problem != "" {
		t.Errorf("checkDrop refused %d items: %s", maxDropItems, problem)
	}
}

func TestDisplayPath(t *testing.T) {
	home := filepath.FromSlash("/home/u")
	for in, want := range map[string]string{
		"/home/u":        "~",
		"/home/u/a/b":    "~/a/b",
		"/home/user2/x":  "/home/user2/x",
		"/etc/passwd":    "/etc/passwd",
		"/home/u/../etc": "/etc",
	} {
		got := displayPath(filepath.FromSlash(in), home)
		if in == "/home/u/../etc" {
			// Rel cleans the path; anything outside home stays absolute.
			if strings.HasPrefix(got, "~") {
				t.Errorf("displayPath(%q) = %q, escaped home", in, got)
			}
			continue
		}
		if got != filepath.FromSlash(want) {
			t.Errorf("displayPath(%q) = %q, want %q", in, got, want)
		}
	}
}
