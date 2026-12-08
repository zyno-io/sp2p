// SPDX-License-Identifier: MIT

package archive

import (
	"archive/tar"
	"bytes"
	"io"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestStreamingTarReaderFileSizeChanges(t *testing.T) {
	// Use more data than the copy buffer so the writer cannot read the entire
	// file before it blocks waiting for the payload to be consumed.
	contents := bytes.Repeat([]byte("data"), 64<<10)
	for _, change := range []struct {
		name string
		size int64
	}{
		{name: "grow", size: 512 << 10},
		{name: "shrink", size: 2},
	} {
		t.Run(change.name, func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, "changing.txt")
			if err := os.WriteFile(path, contents, 0o644); err != nil {
				t.Fatal(err)
			}
			r, err := NewStreamingTarReader([]string{dir})
			if err != nil {
				t.Fatal(err)
			}
			defer r.Close()
			tr := tar.NewReader(r)
			header, err := tr.Next()
			if err != nil {
				t.Fatal(err)
			}
			if header.Size != int64(len(contents)) {
				t.Fatalf("entry size = %d, want %d", header.Size, len(contents))
			}
			if err := os.Truncate(path, change.size); err != nil {
				t.Fatal(err)
			}
			data, err := io.ReadAll(tr)
			if change.size < header.Size {
				if err == nil || !strings.Contains(err.Error(), "changing.txt") || !strings.Contains(err.Error(), "changed size while reading") {
					t.Fatalf("expected a short source file error, got %v", err)
				}
				return
			}
			if err != nil || !bytes.Equal(data, contents) {
				t.Fatalf("reading archive entry: got %d bytes, %v, want %d original bytes", len(data), err, len(contents))
			}
			if _, err := tr.Next(); err != io.EOF {
				t.Fatalf("expected end of TAR, got %v", err)
			}
			if _, err := io.Copy(io.Discard, r); err != nil {
				t.Fatalf("expected a clean archive end, got %v", err)
			}
		})
	}
}

func TestTarAndUntar(t *testing.T) {
	// Create a temp directory with test files.
	srcDir := t.TempDir()
	os.MkdirAll(filepath.Join(srcDir, "testdir", "sub"), 0o755)
	os.WriteFile(filepath.Join(srcDir, "testdir", "file1.txt"), []byte("hello"), 0o644)
	os.WriteFile(filepath.Join(srcDir, "testdir", "sub", "file2.txt"), []byte("world"), 0o644)

	// Create tar reader.
	tarReader, _, err := NewTarReader([]string{filepath.Join(srcDir, "testdir")})
	if err != nil {
		t.Fatal(err)
	}
	defer tarReader.Close()

	// Extract to a new directory.
	destDir := t.TempDir()
	if err := Untar(tarReader, destDir); err != nil {
		t.Fatal(err)
	}

	// Verify extracted files.
	data, err := os.ReadFile(filepath.Join(destDir, "testdir", "file1.txt"))
	if err != nil {
		t.Fatal(err)
	}
	if string(data) != "hello" {
		t.Fatalf("expected 'hello', got '%s'", data)
	}

	data, err = os.ReadFile(filepath.Join(destDir, "testdir", "sub", "file2.txt"))
	if err != nil {
		t.Fatal(err)
	}
	if string(data) != "world" {
		t.Fatalf("expected 'world', got '%s'", data)
	}
}

func TestTarAndUntarSkipsSockets(t *testing.T) {
	srcDir := t.TempDir()
	source := filepath.Join(srcDir, "source")
	if err := os.Mkdir(source, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(source, "file.txt"), []byte("contents"), 0o644); err != nil {
		t.Fatal(err)
	}

	socketPath := filepath.Join(source, "service.sock")
	listener, err := net.Listen("unix", socketPath)
	if err != nil {
		t.Skipf("Unix sockets are unavailable: %v", err)
	}
	defer listener.Close()

	tarReader, _, err := NewTarReader([]string{source})
	if err != nil {
		t.Fatal(err)
	}
	defer tarReader.Close()

	destDir := t.TempDir()
	if err := Untar(tarReader, destDir); err != nil {
		t.Fatal(err)
	}

	data, err := os.ReadFile(filepath.Join(destDir, "source", "file.txt"))
	if err != nil {
		t.Fatal(err)
	}
	if string(data) != "contents" {
		t.Fatalf("expected %q, got %q", "contents", data)
	}
	if _, err := os.Lstat(filepath.Join(destDir, "source", "service.sock")); !os.IsNotExist(err) {
		t.Fatalf("socket was archived: %v", err)
	}
}

func TestValidateTarPath(t *testing.T) {
	tests := []struct {
		path        string
		wantErr     bool
		windowsOnly bool // meaningful only under Windows' volume/separator rules
	}{
		{"file.txt", false, false},
		{"dir/file.txt", false, false},
		{"/absolute/path", true, false},
		{"../escape", true, false},
		{"dir/../escape", true, false},
		// A Windows receiver: filepath.IsAbs requires a volume name, so
		// these forms only reach the volume/rooted-form checks added
		// alongside this test — see validateTarPath.
		{`C:x`, true, true},
		{`\x`, true, true},
		{`\\srv\share\x`, true, true},
		// Reserved device names and alternate data streams on Windows.
		{"NUL", true, true},
		{"dir/con", true, true},
		// Windows no longer reserves device names with an extension.
		{"dir/con.txt", false, false},
		{"COM1", true, true},
		{"file.txt:stream", true, true},
		{"", true, false},
	}

	for _, tt := range tests {
		if tt.windowsOnly && runtime.GOOS != "windows" {
			continue
		}
		err := validateTarPath(tt.path)
		if (err != nil) != tt.wantErr {
			t.Errorf("validateTarPath(%q): got err=%v, wantErr=%v", tt.path, err, tt.wantErr)
		}
	}
}
