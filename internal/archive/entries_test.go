// SPDX-License-Identifier: MIT

package archive

import (
	"archive/tar"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

type trackedSource struct {
	data   []byte
	closed *bool
	opened *[]string
	name   string
}

func (s trackedSource) open() (io.ReadCloser, error) {
	*s.opened = append(*s.opened, s.name)
	return &closeRecorder{Reader: bytes.NewReader(s.data), closed: s.closed}, nil
}

type closeRecorder struct {
	io.Reader
	closed *bool
}

func (c *closeRecorder) Close() error { *c.closed = true; return nil }

func memEntry(name string, data []byte, mod time.Time) Entry {
	return Entry{Name: name, Size: int64(len(data)), ModTime: mod, Open: func() (io.ReadCloser, error) {
		return io.NopCloser(bytes.NewReader(data)), nil
	}}
}

func TestEntriesRoundTripThroughExtractor(t *testing.T) {
	mod := time.Date(2024, 5, 6, 7, 8, 9, 0, time.UTC)
	entries := []Entry{
		memEntry("top.txt", []byte("top"), mod),
		memEntry("dir/sub/deep.bin", bytes.Repeat([]byte{7}, 1500), mod),
		memEntry("dir/mid.txt", []byte("mid"), mod.Add(time.Hour)),
		memEntry("empty", nil, mod),
	}
	r, info, err := NewTarReaderFromEntries(entries)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	var buf bytes.Buffer
	if _, err := io.Copy(&buf, r); err != nil {
		t.Fatal(err)
	}
	if uint64(buf.Len()) != info.Size {
		t.Fatalf("stream is %d bytes, TarInfo.Size = %d", buf.Len(), info.Size)
	}
	if info.FileCount != 4 {
		t.Fatalf("FileCount = %d, want 4", info.FileCount)
	}

	// Headers carry names and mtimes.
	tr := tar.NewReader(bytes.NewReader(buf.Bytes()))
	mods := map[string]time.Time{}
	for {
		h, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		mods[h.Name] = h.ModTime
	}
	for name, want := range map[string]time.Time{"top.txt": mod, "dir/sub/deep.bin": mod, "dir/mid.txt": mod.Add(time.Hour), "dir": mod, "dir/sub": mod} {
		got, ok := mods[name]
		if !ok || !got.Equal(want) {
			t.Errorf("%s: mtime %v (present=%v), want %v", name, got, ok, want)
		}
	}

	dest := t.TempDir()
	staged, err := Extract(bytes.NewReader(buf.Bytes()), dest)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := staged.CommitAs("share"); err != nil {
		t.Fatal(err)
	}
	for name, want := range map[string]string{
		"top.txt":          "top",
		"dir/sub/deep.bin": string(bytes.Repeat([]byte{7}, 1500)),
		"dir/mid.txt":      "mid",
		"empty":            "",
	} {
		got, err := os.ReadFile(filepath.Join(dest, "share", filepath.FromSlash(name)))
		if err != nil || string(got) != want {
			t.Errorf("%s: %q, %v", name, got, err)
		}
	}
}

func TestEntriesSizeMismatch(t *testing.T) {
	for _, tc := range []struct {
		name       string
		declared   int64
		actual     int
		wantSubstr string
	}{
		{"short", 100, 40, "yielded 40 bytes, declared 100"},
		{"long", 10, 5000, "more than the declared 10"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			closed := false
			var opened []string
			src := trackedSource{data: make([]byte, tc.actual), closed: &closed, opened: &opened, name: "bad.bin"}
			r, _, err := NewTarReaderFromEntries([]Entry{{Name: "d/bad.bin", Size: tc.declared, Open: src.open}})
			if err != nil {
				t.Fatal(err)
			}
			defer r.Close()
			_, err = io.Copy(io.Discard, r)
			if err == nil || !strings.Contains(err.Error(), `"d/bad.bin"`) || !strings.Contains(err.Error(), tc.wantSubstr) {
				t.Fatalf("err = %v, want mention of d/bad.bin and %q", err, tc.wantSubstr)
			}
			if !closed {
				t.Error("source not closed")
			}
		})
	}
}

func TestEntriesOpenError(t *testing.T) {
	boom := errors.New("permission revoked")
	r, _, err := NewTarReaderFromEntries([]Entry{{Name: "x.txt", Size: 3, Open: func() (io.ReadCloser, error) { return nil, boom }}})
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	_, err = io.Copy(io.Discard, r)
	if !errors.Is(err, boom) || !strings.Contains(err.Error(), `"x.txt"`) {
		t.Fatalf("err = %v, want wrapped open error naming x.txt", err)
	}
}

func TestEntriesLazyOpenOrderAndOnce(t *testing.T) {
	var opened []string
	var closedFlags [3]bool
	names := []string{"a", "b/c", "d"}
	entries := make([]Entry, len(names))
	for i, n := range names {
		src := trackedSource{data: []byte(n), closed: &closedFlags[i], opened: &opened, name: n}
		entries[i] = Entry{Name: n, Size: int64(len(n)), Open: src.open}
	}
	r, _, err := NewTarReaderFromEntries(entries)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	if len(opened) != 0 {
		t.Fatalf("opened %v before reading", opened)
	}
	if _, err := io.Copy(io.Discard, r); err != nil {
		t.Fatal(err)
	}
	if strings.Join(opened, ",") != "a,b/c,d" {
		t.Fatalf("open order = %v", opened)
	}
	for i, c := range closedFlags {
		if !c {
			t.Errorf("entry %d not closed", i)
		}
	}
}

func TestEntriesValidation(t *testing.T) {
	ok := func(name string) Entry { return memEntry(name, []byte("x"), time.Time{}) }
	// Unique names, so only the count check can reject them.
	tooMany := make([]Entry, maxEntries+1)
	for i := range tooMany {
		tooMany[i] = ok(fmt.Sprintf("f%d", i))
	}
	// Files alone fit, but files plus implied directories exceed the cap.
	tooManyWithDirs := make([]Entry, maxEntries-1)
	for i := range tooManyWithDirs {
		tooManyWithDirs[i] = ok(fmt.Sprintf("d%d/f", i))
	}
	cases := map[string][]Entry{
		"empty list":          nil,
		"empty name":          {ok("")},
		"absolute":            {ok("/etc/passwd")},
		"dotdot":              {ok("../x")},
		"dotdot middle":       {ok("a/../b")},
		"unclean":             {ok("a//b")},
		"trailing slash":      {ok("a/")},
		"dot":                 {ok("./a")},
		"nul":                 {ok("a\x00b")},
		"backslash":           {ok(`a\b`)},
		"duplicate":           {ok("a"), ok("a")},
		"file then dir":       {ok("a"), ok("a/b")},
		"dir then file":       {ok("a/b"), ok("a")},
		"negative size":       {{Name: "a", Size: -1, Open: ok("a").Open}},
		"nil open":            {{Name: "a", Size: 1}},
		"too many with dirs":  tooManyWithDirs,
		"fold case file":      {ok("Readme"), ok("README")},
		"fold dir vs file":    {ok("docs"), ok("Docs/x")},
		"fold dir prefix":     {ok("Dir/x"), ok("dir/y2")},
		"fold nfc":            {ok("caf\u00e9"), ok("cafe\u0301")},
		"fold dir file":       {ok("Dir/x"), ok("dir")},
		"win CON":             {ok("con")},
		"win ext":             {ok("dir/Nul.txt")},
		"win aux dir":         {ok("AUX/x")},
		"win COM1":            {ok("com1.log")},
		"win LPT9":            {ok("LPT9")},
		"win CONIN$":          {ok("conin$")},
		"win CONOUT$":         {ok("CONOUT$.txt")},
		"win COM superscript": {ok("COM\u00b9")},
		"win LPT superscript": {ok("lpt\u00b3.log")},
		"win lt":              {ok("a<b")},
		"win colon":           {ok("a:b")},
		"win quote":           {ok(`a"b`)},
		"win pipe":            {ok("a|b")},
		"win question":        {ok("a?b")},
		"win star":            {ok("a*b")},
		"win control":         {ok("a\x1fb")},
		"win trailing dot":    {ok("dir./x")},
		"win trailing sp":     {ok("a ")},
		"too many":            tooMany,
		"too deep":            {ok(strings.Repeat("d/", maxPathDepth) + "f")},
		"too long":            {ok(strings.Repeat("a", maxPathLen+1))},
	}
	for name, entries := range cases {
		t.Run(name, func(t *testing.T) {
			if r, _, err := NewTarReaderFromEntries(entries); err == nil {
				r.Close()
				t.Fatal("accepted invalid entries")
			}
		})
	}
	// Names that merely resemble reserved ones are fine.
	r, _, err := NewTarReaderFromEntries([]Entry{ok("console"), ok("COM10"), ok("com0"), ok("a.b")})
	if err != nil {
		t.Fatalf("valid names rejected: %v", err)
	}
	r.Close()
}

func TestEntriesLargeCount(t *testing.T) {
	const n = 20000
	entries := make([]Entry, n)
	for i := range entries {
		entries[i] = memEntry(fmt.Sprintf("d%d/f%d", i%50, i), []byte("hi"), time.Unix(1700000000, 0))
	}
	r, info, err := NewTarReaderFromEntries(entries)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	cw := &headerCounter{}
	if _, err := io.Copy(cw, r); err != nil {
		t.Fatal(err)
	}
	if cw.bytes != info.Size || info.FileCount != n {
		t.Fatalf("stream %d bytes / %d files; info %d / %d", cw.bytes, info.FileCount, info.Size, info.FileCount)
	}
}

func TestTarReadersHonorACancelledContext(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "a"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := NewTarReaderContext(ctx, []string{dir}); !errors.Is(err, context.Canceled) {
		t.Errorf("NewTarReaderContext err = %v", err)
	}
	entries := []Entry{{Name: "a.txt", Size: 1, Open: func() (io.ReadCloser, error) {
		return io.NopCloser(strings.NewReader("x")), nil
	}}}
	if _, _, err := NewTarReaderFromEntriesContext(ctx, entries); !errors.Is(err, context.Canceled) {
		t.Errorf("NewTarReaderFromEntriesContext err = %v", err)
	}
	// The same inputs work with a live context.
	if r, _, err := NewTarReaderFromEntriesContext(context.Background(), entries); err != nil {
		t.Errorf("live context: %v", err)
	} else {
		r.Close()
	}
}
