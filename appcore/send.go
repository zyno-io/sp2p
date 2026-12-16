// SPDX-License-Identifier: MIT

package appcore

import (
	"fmt"
	"io"
	"mime"
	"os"
	"path"
	"strings"
	"sync"
	"time"

	"github.com/zyno-io/sp2p/internal/archive"
	"github.com/zyno-io/sp2p/internal/flow"
	"github.com/zyno-io/sp2p/internal/signal"
	"github.com/zyno-io/sp2p/internal/transfer"
)

// maxRearms is how many times a sender re-arms its link after a failed pairing.
const maxRearms = 5

// compressLevel is the zstd level apps use (the CLI default).
const compressLevel = 3

// Opener hands over an OS file descriptor for one entry. The core owns the
// descriptor from that point and closes it. It is called lazily, once, when
// the entry is read.
type Opener interface {
	Open() (int64, error)
}

// SendRequest describes what to send: filesystem paths, or app-provided
// entries, never both.
type SendRequest struct {
	paths   []string
	entries []entry
	name    string
}

type entry struct {
	name    string
	size    int64
	modUnix int64
	opener  Opener
}

// NewSendRequest returns an empty request.
func NewSendRequest() *SendRequest { return &SendRequest{} }

// AddPath adds a filesystem path (file or folder).
func (r *SendRequest) AddPath(p string) { r.paths = append(r.paths, p) }

// AddEntry adds an app-provided item. name is relative and may contain "/";
// size must be the exact byte count opener yields.
func (r *SendRequest) AddEntry(name string, size, modUnix int64, opener Opener) {
	r.entries = append(r.entries, entry{name: name, size: size, modUnix: modUnix, opener: opener})
}

// SetName overrides the display (and archive) name.
func (r *SendRequest) SetName(n string) { r.name = n }

// StartSend registers a share link and sends to the first receiver that
// pairs. The link stays valid across failed pairings (up to a few re-arms).
// The Listener receives OnLink once the link is ready.
func StartSend(o *Options, r *SendRequest, l Listener) (*Transfer, error) {
	base, err := o.serverBase()
	if err != nil {
		return nil, err
	}
	if r == nil || (len(r.paths) == 0 && len(r.entries) == 0) {
		return nil, newError(CodeInvalidRequest, "nothing to send")
	}
	if len(r.paths) > 0 && len(r.entries) > 0 {
		return nil, newError(CodeInvalidRequest, "send either paths or entries, not both")
	}
	meta, reader, cleanup, err := r.prepare()
	if err != nil {
		return nil, err
	}

	t, ctx := newTransfer(l)
	h := &handler{t: t}
	cfg := flow.SendConfig{
		ServerURL:     signal.WebSocketURL(base),
		BaseURL:       base,
		Meta:          meta,
		Reader:        reader,
		RelayOK:       o.relayOK(),
		ClientVersion: o.clientVersion(),
		ClientApp:     o.clientApp(),
		CompressLevel: compressLevel,
		Transport:     o.transportMode(),
		Parallel:      o.parallel(),
		MaxRearms:     maxRearms,
	}
	go func() {
		defer cleanup()
		t.finish(flow.Send(ctx, cfg, h), "")
	}()
	return t, nil
}

func (r *SendRequest) prepare() (*transfer.Metadata, io.Reader, func(), error) {
	if len(r.paths) > 0 {
		for _, p := range r.paths {
			if p == "" || p == "-" {
				return nil, nil, nil, newError(CodeInvalidRequest, "invalid path")
			}
		}
		meta, reader, cleanup, err := flow.PrepareInput(r.paths, "", false)
		if err != nil {
			return nil, nil, nil, &coreError{code: CodeInvalidRequest, msg: err.Error(), err: err}
		}
		if r.name != "" {
			meta.Name = r.name
		}
		return meta, reader, cleanup, nil
	}
	return r.prepareEntries()
}

func (r *SendRequest) prepareEntries() (*transfer.Metadata, io.Reader, func(), error) {
	for _, e := range r.entries {
		if e.opener == nil {
			return nil, nil, nil, newError(CodeInvalidRequest, "entry without an opener")
		}
		if e.size < 0 {
			return nil, nil, nil, newError(CodeInvalidRequest, "negative entry size")
		}
	}

	if len(r.entries) == 1 && !strings.Contains(r.entries[0].name, "/") {
		e := r.entries[0]
		if e.name == "" || e.name == "." || e.name == ".." {
			return nil, nil, nil, newError(CodeInvalidRequest, "invalid entry name")
		}
		name := e.name
		if r.name != "" {
			name = r.name
		}
		mimeType := mime.TypeByExtension(path.Ext(e.name))
		if mimeType == "" {
			mimeType = "application/octet-stream"
		}
		src := &entrySource{name: e.name, size: e.size, opener: e.opener}
		return &transfer.Metadata{Name: name, Size: uint64(e.size), Type: mimeType}, src, func() { src.Close() }, nil
	}

	entries := make([]archive.Entry, 0, len(r.entries))
	for _, e := range r.entries {
		e := e
		var mod time.Time
		if e.modUnix > 0 {
			mod = time.Unix(e.modUnix, 0)
		}
		entries = append(entries, archive.Entry{
			Name:    e.name,
			Size:    e.size,
			ModTime: mod,
			Open: func() (io.ReadCloser, error) {
				return openEntry(e.name, e.opener)
			},
		})
	}
	reader, info, err := archive.NewTarReaderFromEntries(entries)
	if err != nil {
		return nil, nil, nil, &coreError{code: CodeInvalidRequest, msg: err.Error(), err: err}
	}
	name := r.name
	if name == "" {
		name = archiveName(r.entries)
	}
	meta := &transfer.Metadata{Name: name, Size: info.Size, IsFolder: true, FileCount: int(info.FileCount)}
	return meta, reader, func() { reader.Close() }, nil
}

// archiveName names a multi-entry archive: the shared top-level folder if
// there is one, else "N-files" like the CLI.
func archiveName(entries []entry) string {
	top := ""
	for i, e := range entries {
		first, rest, nested := strings.Cut(e.name, "/")
		if !nested || rest == "" {
			return fmt.Sprintf("%d-files", len(entries))
		}
		if i == 0 {
			top = first
		} else if first != top {
			return fmt.Sprintf("%d-files", len(entries))
		}
	}
	return top
}

func openEntry(name string, o Opener) (io.ReadCloser, error) {
	fd, err := o.Open()
	if err != nil {
		return nil, fmt.Errorf("opening %q: %w", name, err)
	}
	f := os.NewFile(uintptr(fd), name)
	if f == nil {
		return nil, fmt.Errorf("opening %q: invalid file descriptor", name)
	}
	return f, nil
}

// entrySource lazily opens a single entry and checks its length.
type entrySource struct {
	name   string
	size   int64
	opener Opener

	mu   sync.Mutex
	f    io.ReadCloser
	read int64
	err  error
}

func (s *entrySource) Read(p []byte) (int, error) {
	s.mu.Lock()
	if s.err != nil {
		err := s.err
		s.mu.Unlock()
		return 0, err
	}
	if s.f == nil {
		f, err := openEntry(s.name, s.opener)
		if err != nil {
			s.err = err
			s.mu.Unlock()
			return 0, err
		}
		s.f = f
	}
	f := s.f
	s.mu.Unlock()

	n, err := f.Read(p)
	s.mu.Lock()
	s.read += int64(n)
	if err == io.EOF && s.read != s.size {
		err = fmt.Errorf("%q yielded %d bytes, expected %d", s.name, s.read, s.size)
		s.err = err
	} else if err == nil && s.read > s.size {
		err = fmt.Errorf("%q yielded more than the expected %d bytes", s.name, s.size)
		s.err = err
	}
	s.mu.Unlock()
	return n, err
}

func (s *entrySource) Close() error {
	s.mu.Lock()
	f := s.f
	s.f = nil
	if s.err == nil {
		s.err = io.ErrClosedPipe
	}
	s.mu.Unlock()
	if f != nil {
		return f.Close()
	}
	return nil
}
