// SPDX-License-Identifier: MIT

package platform

import (
	"path/filepath"
	"testing"
)

func TestDownloadsDirNonEmpty(t *testing.T) {
	if DownloadsDir() == "" {
		t.Fatal("DownloadsDir is empty")
	}
}

func TestFreeSpacePositive(t *testing.T) {
	n, err := FreeSpace(t.TempDir())
	if err != nil {
		t.Fatalf("FreeSpace: %v", err)
	}
	if n == 0 {
		t.Fatal("FreeSpace is 0 on a temp dir")
	}
}

func TestFreeSpaceMissingDir(t *testing.T) {
	if _, err := FreeSpace(filepath.Join(t.TempDir(), "nope")); err == nil {
		t.Fatal("expected an error for a missing directory")
	}
}

func TestRevealRejectsRelativePath(t *testing.T) {
	if err := Reveal("relative/path"); err == nil {
		t.Fatal("expected an error for a relative path")
	}
}
