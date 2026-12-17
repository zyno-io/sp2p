// SPDX-License-Identifier: MIT

package archive

import (
	"archive/tar"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"golang.org/x/text/cases"
	"golang.org/x/text/unicode/norm"

	"github.com/zyno-io/sp2p/internal/fileutil"
)

// TarReader streams files and directories as a tar archive.
type TarReader struct {
	pr        *io.PipeReader
	startOnce sync.Once
	start     func()
}

// NewTarReader scans the selected paths and streams the resulting archive.
// The metadata and the stream use the same entries and headers.
func NewTarReader(paths []string) (*TarReader, TarInfo, error) {
	return NewTarReaderContext(context.Background(), paths)
}

// NewTarReaderContext is NewTarReader with a context checked between scanned
// entries, so a scan of a large tree can be cancelled. ctx only bounds the
// scan, not the streaming afterwards.
func NewTarReaderContext(ctx context.Context, paths []string) (*TarReader, TarInfo, error) {
	var sources []tarSource
	var info TarInfo
	for _, path := range paths {
		source, err := scanTarSource(ctx, path, &info)
		if err != nil {
			return nil, TarInfo{}, err
		}
		sources = append(sources, source)
	}
	if err := info.addBytes(1024); err != nil { // end-of-archive marker
		return nil, TarInfo{}, err
	}

	reader := newTarReader(func(tw *tar.Writer) error {
		for _, source := range sources {
			if err := source.writeTo(tw); err != nil {
				return err
			}
		}
		return nil
	})
	return reader, info, nil
}

// Entry is one item of an archive built without filesystem paths, such as an
// item handed over by a mobile share sheet.
type Entry struct {
	Name    string    // archive path, "/"-separated, relative; may contain subdirectories
	Size    int64     // exact byte length Open must yield
	ModTime time.Time // modification time recorded in the archive
	// Open is called lazily, once, when the entry is written. The reader is
	// always closed.
	Open func() (io.ReadCloser, error)
}

// NewTarReaderFromEntries streams entries as a tar archive. Like NewTarReader
// it reports the exact archive size up front. Parent directories implied by
// nested names get directory headers. Names are validated up front; sources are
// opened only as each entry is written, and a source yielding a different
// number of bytes than Size fails the archive, naming the entry.
func NewTarReaderFromEntries(entries []Entry) (*TarReader, TarInfo, error) {
	return NewTarReaderFromEntriesContext(context.Background(), entries)
}

// NewTarReaderFromEntriesContext is NewTarReaderFromEntries with a context
// checked between entries.
func NewTarReaderFromEntriesContext(ctx context.Context, entries []Entry) (*TarReader, TarInfo, error) {
	if len(entries) == 0 {
		return nil, TarInfo{}, errors.New("no archive entries")
	}
	if len(entries) > maxEntries {
		return nil, TarInfo{}, fmt.Errorf("too many archive entries: %d (max %d)", len(entries), maxEntries)
	}

	type item struct {
		header tar.Header
		entry  *Entry // nil for directories
	}
	var items []item
	var info TarInfo
	files := make(map[string]bool, len(entries))
	dirs := make(map[string]string) // folded -> spelling used
	total := 0
	// Names that differ only by case or Unicode normalization collide on
	// case-insensitive and normalizing filesystems, so compare folded forms.
	folder := cases.Fold()

	add := func(it item) error {
		total++
		if total > maxEntries {
			return fmt.Errorf("too many archive entries including directories (max %d)", maxEntries)
		}
		var counter headerCounter
		tw := tar.NewWriter(&counter)
		if err := tw.WriteHeader(&it.header); err != nil {
			return fmt.Errorf("encoding tar header for %q: %w", it.header.Name, err)
		}
		if err := info.addBytes(counter.bytes + (uint64(it.header.Size)+511)&^uint64(511)); err != nil {
			return err
		}
		if it.entry != nil {
			info.FileCount++
		}
		items = append(items, it)
		return nil
	}

	for i := range entries {
		if err := ctx.Err(); err != nil {
			return nil, TarInfo{}, err
		}
		e := &entries[i]
		if err := validateEntryName(e.Name); err != nil {
			return nil, TarInfo{}, err
		}
		if e.Size < 0 {
			return nil, TarInfo{}, fmt.Errorf("archive entry %q has negative size", e.Name)
		}
		if e.Open == nil {
			return nil, TarInfo{}, fmt.Errorf("archive entry %q has no Open function", e.Name)
		}
		key := foldName(folder, e.Name)
		if files[key] || dirs[key] != "" {
			return nil, TarInfo{}, fmt.Errorf("duplicate or conflicting archive entry %q", e.Name)
		}
		files[key] = true

		// Implicit parent directories, outermost first.
		parts := strings.Split(e.Name, "/")
		for j := 1; j < len(parts); j++ {
			dir := strings.Join(parts[:j], "/")
			dkey := foldName(folder, dir)
			if files[dkey] {
				return nil, TarInfo{}, fmt.Errorf("archive entry %q conflicts with file %q", e.Name, dir)
			}
			if spelled, seen := dirs[dkey]; seen {
				if spelled != dir {
					return nil, TarInfo{}, fmt.Errorf("archive entry %q: directory %q collides with %q when case or Unicode form is ignored", e.Name, dir, spelled)
				}
				continue
			}
			dirs[dkey] = dir
			h := tar.Header{Typeflag: tar.TypeDir, Name: dir, Mode: 0o755, ModTime: e.ModTime}
			if err := add(item{header: h}); err != nil {
				return nil, TarInfo{}, err
			}
		}
		h := tar.Header{Typeflag: tar.TypeReg, Name: e.Name, Mode: 0o644, Size: e.Size, ModTime: e.ModTime}
		if err := add(item{header: h, entry: e}); err != nil {
			return nil, TarInfo{}, err
		}
	}
	if err := info.addBytes(1024); err != nil { // end-of-archive marker
		return nil, TarInfo{}, err
	}

	reader := newTarReader(func(tw *tar.Writer) error {
		for i := range items {
			it := &items[i]
			if it.entry == nil {
				if err := tw.WriteHeader(&it.header); err != nil {
					return fmt.Errorf("archiving %q: %w", it.header.Name, err)
				}
				continue
			}
			if err := writeFromEntry(tw, &it.header, it.entry); err != nil {
				return fmt.Errorf("archiving %q: %w", it.header.Name, err)
			}
		}
		return nil
	})
	return reader, info, nil
}

func writeFromEntry(tw *tar.Writer, header *tar.Header, e *Entry) (retErr error) {
	rc, err := e.Open()
	if err != nil {
		return fmt.Errorf("opening source: %w", err)
	}
	defer func() {
		if err := rc.Close(); retErr == nil && err != nil {
			retErr = fmt.Errorf("closing source: %w", err)
		}
	}()
	if err := tw.WriteHeader(header); err != nil {
		return err
	}
	// Read one byte past Size so oversized sources are detected.
	n, err := io.Copy(tw, io.LimitReader(rc, header.Size+1))
	if errors.Is(err, tar.ErrWriteTooLong) || (err == nil && n > header.Size) {
		return fmt.Errorf("source yielded more than the declared %d bytes", header.Size)
	}
	if err != nil {
		return err
	}
	if n < header.Size {
		return fmt.Errorf("source yielded %d bytes, declared %d", n, header.Size)
	}
	return nil
}

func validateEntryName(name string) error {
	switch {
	case name == "":
		return errors.New("archive entry has an empty name")
	case strings.ContainsAny(name, "\x00\\"):
		return fmt.Errorf("archive entry name %q contains a NUL or backslash", name)
	case strings.HasPrefix(name, "/"):
		return fmt.Errorf("archive entry name %q is absolute", name)
	case path.Clean(name) != name:
		return fmt.Errorf("archive entry name %q is not clean", name)
	case len(name) > maxPathLen:
		return fmt.Errorf("archive entry name too long: %d bytes (max %d)", len(name), maxPathLen)
	}
	for _, part := range strings.Split(name, "/") {
		if part == ".." || part == "." {
			return fmt.Errorf("archive entry name %q has a %q segment", name, part)
		}
	}
	if pathDepth(name) > maxPathDepth {
		return fmt.Errorf("archive entry name %q too deep (max depth %d)", name, maxPathDepth)
	}
	for _, part := range strings.Split(name, "/") {
		if err := validateWindowsSegment(part); err != nil {
			return fmt.Errorf("archive entry name %q: %w", name, err)
		}
	}
	return validateTarPath(name)
}

// foldName returns name's NFC form with case folded, for collision checks.
func foldName(f cases.Caser, name string) string {
	return norm.NFC.String(f.String(norm.NFC.String(name)))
}

var windowsReserved = map[string]bool{"CON": true, "PRN": true, "AUX": true, "NUL": true}

// validateWindowsSegment rejects path segments that cannot be created on
// Windows, so one archive extracts the same everywhere.
// isWindowsDeviceDigit reports whether s is a COM/LPT device number Windows
// reserves: 1-9 or a superscript 1, 2 or 3.
func isWindowsDeviceDigit(s string) bool {
	switch s {
	case "1", "2", "3", "4", "5", "6", "7", "8", "9", "\u00b9", "\u00b2", "\u00b3":
		return true
	}
	return false
}

func validateWindowsSegment(seg string) error {
	for _, r := range seg {
		if r < 0x20 || strings.ContainsRune(`<>:"|?*`, r) {
			return fmt.Errorf("segment %q contains a character not allowed on Windows", seg)
		}
	}
	if strings.HasSuffix(seg, ".") || strings.HasSuffix(seg, " ") {
		return fmt.Errorf("segment %q ends with a dot or space", seg)
	}
	stem, _, _ := strings.Cut(seg, ".")
	stem = strings.ToUpper(strings.TrimRight(stem, " "))
	if windowsReserved[stem] {
		return fmt.Errorf("segment %q is a reserved Windows device name", seg)
	}
	if stem == "CONIN$" || stem == "CONOUT$" {
		return fmt.Errorf("segment %q is a reserved Windows device name", seg)
	}
	if n, ok := strings.CutPrefix(stem, "COM"); ok && isWindowsDeviceDigit(n) {
		return fmt.Errorf("segment %q is a reserved Windows device name", seg)
	}
	if n, ok := strings.CutPrefix(stem, "LPT"); ok && isWindowsDeviceDigit(n) {
		return fmt.Errorf("segment %q is a reserved Windows device name", seg)
	}
	return nil
}

// NewStreamingTarReader walks the selected paths as the archive is read.
// It validates the selected roots up front and reads entry metadata on demand.
func NewStreamingTarReader(paths []string) (*TarReader, error) {
	inputs := make([]tarInput, 0, len(paths))
	for _, path := range paths {
		st, err := os.Stat(path)
		if err != nil {
			return nil, err
		}
		inputs = append(inputs, tarInput{path: path, isDir: st.IsDir()})
	}
	return newTarReader(func(tw *tar.Writer) error {
		// Reuse one buffer across files and send larger writes through the pipe.
		copyBuffer := make([]byte, 256*1024)
		for _, input := range inputs {
			if err := input.streamTo(tw, copyBuffer); err != nil {
				return err
			}
		}
		return nil
	}), nil
}

func newTarReader(writeEntries func(*tar.Writer) error) *TarReader {
	pr, pw := io.Pipe()
	return &TarReader{pr: pr, start: func() {
		go func() {
			tw := tar.NewWriter(pw)
			err := writeEntries(tw)
			if err == nil {
				err = tw.Close()
			}
			pw.CloseWithError(err)
		}()
	}}
}

func (t *TarReader) Read(p []byte) (int, error) {
	t.startOnce.Do(func() {
		t.start()
		t.start = nil
	})
	return t.pr.Read(p)
}

func (t *TarReader) Close() error {
	t.startOnce.Do(func() { t.start = nil })
	return t.pr.Close()
}

// TarInfo holds pre-computed tar stream statistics.
type TarInfo struct {
	Size      uint64 // exact byte length of the tar stream
	FileCount int    // number of regular files
}

func (info *TarInfo) addBytes(n uint64) error {
	if n > ^uint64(0)-info.Size {
		return fmt.Errorf("archive size overflows uint64")
	}
	info.Size += n
	return nil
}

type tarSource struct {
	root    string // empty for a standalone file
	entries []tarEntry
}

type tarInput struct {
	path  string
	isDir bool
}

type tarEntry struct {
	path   string // relative to the source root for directory entries
	header tar.Header
}

func makeTarEntry(path, name string, st os.FileInfo) (tarEntry, error) {
	header, err := tar.FileInfoHeader(st, "")
	if err != nil {
		return tarEntry{}, fmt.Errorf("creating tar header for %q: %w", name, err)
	}
	header.Name = filepath.ToSlash(name)
	return tarEntry{path: path, header: *header}, nil
}

type headerCounter struct{ bytes uint64 }

func (c *headerCounter) Write(p []byte) (int, error) {
	c.bytes += uint64(len(p))
	return len(p), nil
}

func scanTarSource(ctx context.Context, path string, info *TarInfo) (tarSource, error) {
	var source tarSource
	st, err := os.Stat(path)
	if err != nil {
		return source, err
	}
	base := filepath.Base(path)
	addEntry := func(path, name string, st os.FileInfo) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		// Only regular files and directories. Skip links, sockets, and devices.
		if !st.Mode().IsRegular() && !st.IsDir() {
			return nil
		}
		entry, err := makeTarEntry(path, name, st)
		if err != nil {
			return err
		}

		// Count the serialized header, including any PAX extension blocks.
		var counter headerCounter
		tw := tar.NewWriter(&counter)
		if err := tw.WriteHeader(&entry.header); err != nil {
			return fmt.Errorf("encoding tar header for %q: %w", name, err)
		}
		paddedSize := (uint64(entry.header.Size) + 511) &^ uint64(511)
		if err := info.addBytes(counter.bytes + paddedSize); err != nil {
			return err
		}
		if st.Mode().IsRegular() {
			info.FileCount++
		}
		source.entries = append(source.entries, entry)
		return nil
	}
	if !st.IsDir() {
		err := addEntry(path, base, st)
		return source, err
	}

	source.root = path
	err = walkTarDirectory(path, addEntry)
	return source, err
}

func walkTarDirectory(path string, visit func(rel, name string, st os.FileInfo) error) error {
	base := filepath.Base(path)
	return filepath.Walk(path, func(entryPath string, st os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		if entryPath == path {
			return nil // skip the root directory entry
		}
		rel, err := filepath.Rel(path, entryPath)
		if err != nil {
			return err
		}
		return visit(rel, filepath.Join(base, rel), st)
	})
}

func (input tarInput) streamTo(tw *tar.Writer, copyBuffer []byte) error {
	open := os.Open
	writeEntry := func(path, name string, st os.FileInfo) error {
		if !st.Mode().IsRegular() && !st.IsDir() {
			return nil
		}
		entry, err := makeTarEntry(path, name, st)
		if err != nil {
			return err
		}
		return entry.writeTo(tw, open, copyBuffer)
	}
	if !input.isDir {
		st, err := os.Stat(input.path)
		if err != nil {
			return err
		}
		if st.IsDir() {
			return fmt.Errorf("source %q became a directory", input.path)
		}
		return writeEntry(input.path, filepath.Base(input.path), st)
	}

	root, err := os.OpenRoot(input.path)
	if err != nil {
		return err
	}
	defer root.Close()
	open = root.Open
	return walkTarDirectory(input.path, writeEntry)
}

func (source tarSource) writeTo(tw *tar.Writer) error {
	if len(source.entries) == 0 {
		return nil
	}
	open := os.Open
	if source.root != "" {
		// Keep file reads within the selected directory if paths are replaced
		// between the scan and the transfer.
		root, err := os.OpenRoot(source.root)
		if err != nil {
			return err
		}
		defer root.Close()
		open = root.Open
	}
	for i := range source.entries {
		entry := &source.entries[i]
		if err := entry.writeTo(tw, open, nil); err != nil {
			return err
		}
	}
	return nil
}

func (entry *tarEntry) writeTo(tw *tar.Writer, open func(string) (*os.File, error), streamBuffer []byte) error {
	if err := entry.write(tw, open, streamBuffer); err != nil {
		return fmt.Errorf("archiving %q: %w", entry.header.Name, err)
	}
	return nil
}

// A non-nil streamBuffer selects streaming mode and is shared by its entries.
func (entry *tarEntry) write(tw *tar.Writer, open func(string) (*os.File, error), streamBuffer []byte) (retErr error) {
	if entry.header.Typeflag == tar.TypeDir {
		return tw.WriteHeader(&entry.header)
	}

	f, err := open(entry.path)
	if err != nil {
		return err
	}
	defer func() {
		if err := f.Close(); retErr == nil {
			retErr = err
		}
	}()

	st, err := f.Stat()
	if err != nil {
		return err
	}
	if !st.Mode().IsRegular() {
		return fmt.Errorf("source is no longer a regular file")
	}
	header := &entry.header
	var data io.Reader = f
	if streamBuffer != nil {
		header, err = tar.FileInfoHeader(st, "")
		if err != nil {
			return err
		}
		header.Name = entry.header.Name
		// The file header commits this length. Any bytes appended later are
		// outside this entry; a short read still aborts the archive.
		data = io.LimitReader(f, header.Size)
	} else if st.Size() != header.Size {
		return fmt.Errorf("source file changed size after scanning (was %d bytes, now %d)", entry.header.Size, st.Size())
	}

	if err := tw.WriteHeader(header); err != nil {
		return err
	}
	n, err := io.CopyBuffer(tw, data, streamBuffer)
	if errors.Is(err, tar.ErrWriteTooLong) || (err == nil && n != header.Size) {
		return fmt.Errorf("source file changed size while reading (expected %d bytes)", header.Size)
	}
	return err
}

const (
	// maxEntries is the maximum number of entries in a tar archive.
	maxEntries = 1_000_000
	// maxPathLen is the maximum length of a tar entry path.
	maxPathLen = 4096
	// maxPathDepth is the maximum directory depth of a tar entry path.
	maxPathDepth = 100
)

// StagedExtraction holds a completed extraction in a staging directory.
// Call Commit to move files to the final destination, or Rollback to clean up.
type StagedExtraction struct {
	StagingDir string // temp dir containing extracted files
	DestDir    string // final destination (absolute, symlinks resolved)
}

// CommitAs atomically publishes an extraction under a new directory.
func (s *StagedExtraction) CommitAs(name string) (string, error) {
	if name == "" || name == "." || name == ".." || filepath.Base(name) != name {
		return "", fmt.Errorf("invalid archive output name")
	}
	dest := filepath.Join(s.DestDir, name)
	src := s.StagingDir
	entries, err := os.ReadDir(src)
	if err != nil {
		return "", fmt.Errorf("reading staging directory: %w", err)
	}
	if len(entries) == 1 && entries[0].Name() == name && entries[0].IsDir() {
		src = filepath.Join(src, name)
	}
	if err := fileutil.RenameNoReplace(src, dest); err != nil {
		return "", fmt.Errorf("publishing archive: %w", err)
	}
	if src != s.StagingDir {
		if err := os.Remove(s.StagingDir); err != nil {
			staging := s.StagingDir
			s.StagingDir = ""
			return dest, fmt.Errorf("published %s but could not remove empty staging %s: %w", dest, staging, err)
		}
	}
	s.StagingDir = "" // publication transfers ownership
	return dest, nil
}

// Extract reads a tar stream into a staging directory without moving to dest.
// Call Commit() on the result to finalize, or Rollback() to clean up.
func Extract(r io.Reader, destDir string, byteLimit ...uint64) (_ *StagedExtraction, retErr error) {
	tr := tar.NewReader(r)
	limit := uint64(1 << 40)
	if len(byteLimit) > 0 && byteLimit[0] != 0 {
		limit = byteLimit[0]
	}
	var expanded uint64

	absDest, err := filepath.Abs(destDir)
	if err != nil {
		return nil, err
	}
	// Resolve symlinks in destDir itself so comparisons work on systems
	// where temp directories are behind symlinks (e.g. macOS /var -> /private/var).
	absDest, err = filepath.EvalSymlinks(absDest)
	if err != nil {
		return nil, err
	}

	// Extract into a private temp directory to prevent TOCTOU races.
	// The temp dir is created with 0700 permissions so only the owner can access it,
	// eliminating symlink-based attacks between check and use.
	tmpDir, err := os.MkdirTemp(absDest, ".sp2p-extract-*")
	if err != nil {
		return nil, fmt.Errorf("creating temp extraction dir: %w", err)
	}

	staged := &StagedExtraction{StagingDir: tmpDir, DestDir: absDest}
	defer func() {
		if retErr != nil {
			retErr = errors.Join(retErr, staged.Rollback())
		}
	}()

	var entryCount int

	for {
		header, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			staged.Rollback()
			return nil, fmt.Errorf("reading tar: %w", err)
		}

		entryCount++
		if entryCount > maxEntries {
			staged.Rollback()
			return nil, fmt.Errorf("tar archive exceeds maximum entry count (%d)", maxEntries)
		}

		// Security validation.
		if err := validateTarPath(header.Name); err != nil {
			staged.Rollback()
			return nil, fmt.Errorf("unsafe tar entry: %w", err)
		}
		if len(header.Name) > maxPathLen {
			staged.Rollback()
			return nil, fmt.Errorf("tar entry path too long: %d bytes (max %d)", len(header.Name), maxPathLen)
		}
		if pathDepth(header.Name) > maxPathDepth {
			staged.Rollback()
			return nil, fmt.Errorf("tar entry path too deep: %q (max depth %d)", header.Name, maxPathDepth)
		}

		// Build target inside the private temp dir.
		target := filepath.Join(tmpDir, header.Name)

		// Verify the target is within tmpDir.
		if !strings.HasPrefix(target, tmpDir+string(os.PathSeparator)) && target != tmpDir {
			staged.Rollback()
			return nil, fmt.Errorf("tar entry %q escapes destination directory", header.Name)
		}

		switch header.Typeflag {
		case tar.TypeDir:
			if err := os.MkdirAll(target, 0o755); err != nil {
				staged.Rollback()
				return nil, err
			}
		case tar.TypeReg:
			if header.Size < 0 || uint64(header.Size) > limit-expanded {
				staged.Rollback()
				return nil, fmt.Errorf("archive exceeds expanded output limit (%d bytes)", limit)
			}
			expanded += uint64(header.Size)
			if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
				staged.Rollback()
				return nil, err
			}
			// Sanitize file mode: strip setuid/setgid/sticky bits, cap at 0755.
			mode := os.FileMode(header.Mode) & 0o755
			// O_EXCL prevents following symlinks and ensures exclusive creation.
			f, err := os.OpenFile(target, os.O_CREATE|os.O_WRONLY|os.O_EXCL, mode)
			if err != nil {
				staged.Rollback()
				return nil, err
			}
			_, copyErr := io.Copy(f, tr)
			closeErr := f.Close()
			if copyErr != nil {
				staged.Rollback()
				return nil, copyErr
			}
			if closeErr != nil {
				staged.Rollback()
				return nil, fmt.Errorf("closing %s: %w", header.Name, closeErr)
			}
		default:
			// Skip symlinks, hardlinks, devices, etc.
			continue
		}
	}

	return staged, nil
}

// Commit moves extracted files from staging to destination.
func (s *StagedExtraction) Commit() error {
	entries, err := os.ReadDir(s.StagingDir)
	if err != nil {
		return fmt.Errorf("reading extracted entries: %w", err)
	}
	if len(entries) > 1 {
		return fmt.Errorf("multi-root archives require an explicit destination via CommitAs")
	}
	if len(entries) == 1 {
		entry := entries[0]
		if err := fileutil.RenameNoReplace(filepath.Join(s.StagingDir, entry.Name()), filepath.Join(s.DestDir, entry.Name())); err != nil {
			return fmt.Errorf("publishing archive without replacement: %w", err)
		}
	}
	// Remove the now-empty staging dir.
	os.Remove(s.StagingDir)
	s.StagingDir = ""
	return nil
}

// Rollback removes the staging directory and all its contents.
func (s *StagedExtraction) Rollback() error {
	if s.StagingDir != "" {
		if err := os.RemoveAll(s.StagingDir); err != nil {
			return fmt.Errorf("cleanup failed; recover staging at %s: %w", s.StagingDir, err)
		}
		s.StagingDir = ""
	}
	return nil
}

// Untar extracts a tar stream to a directory.
// It validates all paths for safety (no absolute paths, no traversal).
// Extraction uses a private temp directory to prevent TOCTOU races.
func Untar(r io.Reader, destDir string) error {
	staged, err := Extract(r, destDir)
	if err != nil {
		return err
	}
	if err := staged.Commit(); err != nil {
		return errors.Join(err, staged.Rollback())
	}
	return nil
}

func pathDepth(name string) int {
	return len(strings.Split(filepath.ToSlash(name), "/"))
}

func validateTarPath(name string) error {
	// filepath.IsAbs alone is not enough on Windows: it requires a volume
	// name, so a POSIX-style rooted path like "/etc/passwd" reports false
	// there and would otherwise slip through unvalidated on a Windows
	// receiver. Reject any rooted form (a leading "/" once slash-normalized,
	// which also catches a leading "\" and a UNC "\\server\share\..." path)
	// and any path carrying a Windows volume name (e.g. "C:foo"), the latter
	// a no-op on POSIX where filepath.VolumeName always returns "".
	slash := filepath.ToSlash(name)
	if filepath.IsAbs(name) || filepath.VolumeName(name) != "" || strings.HasPrefix(slash, "/") {
		return fmt.Errorf("absolute path: %s", name)
	}
	for _, part := range strings.Split(slash, "/") {
		if part == ".." {
			return fmt.Errorf("path traversal: %s", name)
		}
	}
	// On Windows this also rejects reserved device names (NUL, CON, COM1...),
	// which would silently discard or redirect file data, and any colon
	// (alternate data streams). On POSIX it only adds rejecting "".
	if !filepath.IsLocal(name) {
		return fmt.Errorf("unsafe path: %s", name)
	}
	return nil
}
