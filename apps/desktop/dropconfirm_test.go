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

func TestDropPromptCapsAndEscapes(t *testing.T) {
	var paths []string
	for i := 0; i < 7; i++ {
		paths = append(paths, filepath.FromSlash(fmt.Sprintf("/data/f%d", i)))
	}
	paths[0] = filepath.FromSlash("/data/a\u202Etxt.exe")
	title, msg := dropPrompt(paths, "")
	if title != "Send these 7 items?" {
		t.Fatalf("title = %q", title)
	}
	if strings.ContainsRune(msg, '\u202E') || !strings.Contains(msg, `\u202e`) {
		t.Fatalf("bidi override not escaped: %q", msg)
	}
	if strings.Contains(msg, "f5") || !strings.Contains(msg, "…and 2 more") {
		t.Fatalf("list not capped at %d: %q", maxDropPathsShown, msg)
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
