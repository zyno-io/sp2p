// SPDX-License-Identifier: MIT

package appcore

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/zyno-io/sp2p/internal/conn"
	"github.com/zyno-io/sp2p/internal/crypto"
	"github.com/zyno-io/sp2p/internal/flow"
	"github.com/zyno-io/sp2p/internal/server"
	"github.com/zyno-io/sp2p/internal/signal"
	"github.com/zyno-io/sp2p/internal/transfer"
)

// ── harness ──────────────────────────────────────────────────────────────

type testServer struct {
	url string
	// fileInfo, when set, replaces the server's /api/file-info/ response.
	fileInfo atomic.Pointer[func(w http.ResponseWriter, sessionID string)]
}

func startServer(t *testing.T) *testServer {
	t.Helper()
	srv, err := server.New(server.Config{Addr: ":0", BaseURL: "http://localhost"})
	if err != nil {
		t.Fatalf("server.New: %v", err)
	}
	ts := &testServer{}
	hs := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if f := ts.fileInfo.Load(); f != nil && r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/api/file-info/") {
			(*f)(w, strings.TrimPrefix(r.URL.Path, "/api/file-info/"))
			return
		}
		srv.Handler().ServeHTTP(w, r)
	}))
	t.Cleanup(hs.Close)
	ts.url = hs.URL
	return ts
}

func (s *testServer) options() *Options {
	o := NewOptions()
	o.ServerURL = s.url
	o.ClientApp = "desktop"
	o.transport = conn.TransportTCP
	o.Parallel = 1
	return o
}

// recorder is a Listener that logs events and fails the test if any two
// calls overlap.
type recorder struct {
	t        *testing.T
	mu       sync.Mutex
	events   []string
	inCall   atomic.Int32
	overlaps atomic.Int32

	link      chan string
	approval  chan struct{}
	relay     chan struct{}
	progress  atomic.Int32
	completed chan struct{}
	lastCode  string
	savedPath string
	afterDone atomic.Int32
	closed    atomic.Bool
}

func newRecorder(t *testing.T) *recorder {
	return &recorder{
		t: t, link: make(chan string, 8), approval: make(chan struct{}, 4),
		relay: make(chan struct{}, 4), completed: make(chan struct{}),
	}
}

func (r *recorder) enter(ev string) func() {
	if r.inCall.Add(1) != 1 {
		r.overlaps.Add(1)
	}
	if r.closed.Load() {
		r.afterDone.Add(1)
	}
	r.mu.Lock()
	r.events = append(r.events, ev)
	r.mu.Unlock()
	return func() { r.inCall.Add(-1) }
}

func (r *recorder) names() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]string, len(r.events))
	for i, e := range r.events {
		out[i], _, _ = strings.Cut(e, " ")
	}
	return out
}

func (r *recorder) count(name string) int {
	n := 0
	for _, e := range r.names() {
		if e == name {
			n++
		}
	}
	return n
}

func (r *recorder) OnPhase(p string)            { defer r.enter("phase " + p)() }
func (r *recorder) OnSignaling(s string)        { defer r.enter("signaling " + s)() }
func (r *recorder) OnPeer(c string)             { defer r.enter("peer " + c)() }
func (r *recorder) OnVerifyCode(c string)       { defer r.enter("verify")() }
func (r *recorder) OnConnection(m, s, d string) { defer r.enter("connection " + m + " " + s)() }
func (r *recorder) OnMetadata(name string, size int64, f bool, n int64) {
	defer r.enter(fmt.Sprintf("metadata %s %d", name, size))()
}
func (r *recorder) OnApprovalNeeded(name string, size int64, f bool, n int64) {
	defer r.enter("approval")()
	r.approval <- struct{}{}
}
func (r *recorder) OnProgress(done, total int64) { defer r.enter("progress")(); r.progress.Add(1) }
func (r *recorder) OnRelayPrompt()               { defer r.enter("relayprompt")(); r.relay <- struct{}{} }
func (r *recorder) OnRearm(reason string, a, m int64) {
	defer r.enter("rearm " + reason)()
}
func (r *recorder) OnLink(shareURL, code string) {
	defer r.enter("link")()
	r.link <- shareURL
}
func (r *recorder) OnComplete(total, ms int64, saved string) {
	defer r.enter("complete")()
	r.savedPath = saved
	r.closed.Store(true)
}
func (r *recorder) OnError(code, msg string) {
	defer r.enter("error " + code + ": " + msg)()
	r.lastCode = code
	r.closed.Store(true)
}

func (r *recorder) waitLink(t *testing.T) string {
	t.Helper()
	select {
	case u := <-r.link:
		return u
	case <-time.After(20 * time.Second):
		t.Fatal("no link")
		return ""
	}
}

func waitFor(t *testing.T, ch <-chan struct{}, what string) {
	t.Helper()
	select {
	case <-ch:
	case <-time.After(20 * time.Second):
		t.Fatalf("timed out waiting for %s", what)
	}
}

func waitTransfer(t *testing.T, tr *Transfer) error {
	t.Helper()
	res := make(chan error, 1)
	go func() { res <- tr.Await() }()
	select {
	case err := <-res:
		return err
	case <-time.After(60 * time.Second):
		t.Fatal("transfer did not finish")
		return nil
	}
}

func randomFile(t *testing.T, dir, name string, size int) []byte {
	t.Helper()
	data := make([]byte, size)
	rand.Read(data)
	p := filepath.Join(dir, name)
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, data, 0o644); err != nil {
		t.Fatal(err)
	}
	return data
}

func readFile(t *testing.T, p string) []byte {
	t.Helper()
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// startPair starts a send, waits for its link and returns it parsed.
func startSend(t *testing.T, s *testServer, req *SendRequest) (*Transfer, *recorder, *Link) {
	t.Helper()
	rec := newRecorder(t)
	tr, err := StartSend(s.options(), req, rec)
	if err != nil {
		t.Fatalf("StartSend: %v", err)
	}
	l, err := ParseLink(rec.waitLink(t), "")
	if err != nil {
		t.Fatalf("ParseLink: %v", err)
	}
	return tr, rec, l
}

func receive(t *testing.T, s *testServer, l *Link, req *ReceiveRequest) (*Transfer, *recorder) {
	t.Helper()
	rec := newRecorder(t)
	tr, err := StartReceive(s.options(), l, req, rec)
	if err != nil {
		t.Fatalf("StartReceive: %v", err)
	}
	return tr, rec
}

func outDirReq(dir string) *ReceiveRequest {
	r := NewReceiveRequest()
	r.OutputDir = dir
	return r
}

func noOverlap(t *testing.T, rs ...*recorder) {
	t.Helper()
	for _, r := range rs {
		if n := r.overlaps.Load(); n != 0 {
			t.Errorf("%d overlapping listener calls", n)
		}
		if n := r.afterDone.Load(); n != 0 {
			t.Errorf("%d listener calls after the final callback", n)
		}
	}
}

// fdOpener dups a file's descriptor so the core owns (and closes) it.
type fdOpener struct{ path string }

func (o fdOpener) Open() (int64, error) {
	f, err := os.Open(o.path)
	if err != nil {
		return 0, err
	}
	defer f.Close()
	fd, err := syscall.Dup(int(f.Fd()))
	return int64(fd), err
}

// ── tests ────────────────────────────────────────────────────────────────

func TestPathsRoundTrip(t *testing.T) {
	s := startServer(t)
	src, out := t.TempDir(), t.TempDir()
	data := randomFile(t, src, "hello.bin", 300<<10)

	req := NewSendRequest()
	req.AddPath(filepath.Join(src, "hello.bin"))
	sender, srec, l := startSend(t, s, req)
	if l.SessionID() == "" || l.Host() == "" || !l.PostQuantum() {
		t.Fatalf("link = %q %q pq=%v", l.SessionID(), l.Host(), l.PostQuantum())
	}

	recv, rrec := receive(t, s, l, outDirReq(out))
	if err := waitTransfer(t, recv); err != nil {
		t.Fatalf("receive: %v", err)
	}
	if err := waitTransfer(t, sender); err != nil {
		t.Fatalf("send: %v", err)
	}
	if got := readFile(t, filepath.Join(out, "hello.bin")); !bytes.Equal(got, data) {
		t.Fatal("received bytes differ")
	}
	if rrec.savedPath != filepath.Join(out, "hello.bin") {
		t.Errorf("savedPath = %q", rrec.savedPath)
	}

	names := srec.names()
	if names[0] != "phase" || srec.count("link") == 0 {
		t.Errorf("send events start: %v", names)
	}
	if names[len(names)-1] != "complete" || srec.count("complete") != 1 || srec.count("error") != 0 {
		t.Errorf("send events end: %v", names)
	}
	rn := rrec.names()
	if rn[len(rn)-1] != "complete" || rrec.count("approval") != 0 {
		t.Errorf("receive events: %v", rn)
	}
	for _, want := range []string{"verify", "metadata", "peer"} {
		if srec.count(want) == 0 || rrec.count(want) == 0 {
			t.Errorf("missing %s event", want)
		}
	}
	if !sender.Done() || !recv.Done() {
		t.Error("Done() false after Await")
	}
	noOverlap(t, srec, rrec)
}

func TestEntriesRoundTrip(t *testing.T) {
	s := startServer(t)
	src, out := t.TempDir(), t.TempDir()
	a := randomFile(t, src, "a.txt", 5000)
	b := randomFile(t, src, "b.bin", 123456)
	c := randomFile(t, src, "c.bin", 0)

	req := NewSendRequest()
	req.AddEntry("pics/a.txt", 5000, 1700000000, fdOpener{filepath.Join(src, "a.txt")})
	req.AddEntry("pics/sub/b.bin", 123456, 1700000001, fdOpener{filepath.Join(src, "b.bin")})
	req.AddEntry("pics/c.bin", 0, 0, fdOpener{filepath.Join(src, "c.bin")})
	sender, srec, l := startSend(t, s, req)

	if p, err := FetchPreview(s.options(), l); err != nil || p.Name != "pics" || !p.IsFolder || p.FileCount != 3 {
		t.Fatalf("preview = %+v, %v", p, err)
	}
	recv, rrec := receive(t, s, l, outDirReq(out))
	if err := waitTransfer(t, recv); err != nil {
		t.Fatalf("receive: %v", err)
	}
	if err := waitTransfer(t, sender); err != nil {
		t.Fatalf("send: %v", err)
	}
	for name, want := range map[string][]byte{"pics/a.txt": a, "pics/sub/b.bin": b, "pics/c.bin": c} {
		if got := readFile(t, filepath.Join(out, name)); !bytes.Equal(got, want) {
			t.Errorf("%s differs", name)
		}
	}
	noOverlap(t, srec, rrec)
}

func TestSingleEntryIsAFile(t *testing.T) {
	s := startServer(t)
	src, out := t.TempDir(), t.TempDir()
	data := randomFile(t, src, "src.dat", 70000)

	req := NewSendRequest()
	req.AddEntry("photo.jpg", 70000, 0, fdOpener{filepath.Join(src, "src.dat")})
	sender, _, l := startSend(t, s, req)
	recv, _ := receive(t, s, l, outDirReq(out))
	if err := waitTransfer(t, recv); err != nil {
		t.Fatalf("receive: %v", err)
	}
	waitTransfer(t, sender)
	if got := readFile(t, filepath.Join(out, "photo.jpg")); !bytes.Equal(got, data) {
		t.Fatal("bytes differ")
	}
}

func TestEntrySizeMismatchFailsSend(t *testing.T) {
	s := startServer(t)
	src, out := t.TempDir(), t.TempDir()
	randomFile(t, src, "short.dat", 100)
	req := NewSendRequest()
	req.AddEntry("x.bin", 5000, 0, fdOpener{filepath.Join(src, "short.dat")})
	sender, _, l := startSend(t, s, req)
	recv, _ := receive(t, s, l, outDirReq(out))
	waitTransfer(t, recv)
	if err := waitTransfer(t, sender); err == nil {
		t.Fatal("send succeeded with a short source")
	}
}

func TestPreviewMatchAutoApproves(t *testing.T) {
	s := startServer(t)
	src, out := t.TempDir(), t.TempDir()
	randomFile(t, src, "doc.pdf", 40000)
	req := NewSendRequest()
	req.AddPath(filepath.Join(src, "doc.pdf"))
	sender, _, l := startSend(t, s, req)

	p, err := FetchPreview(s.options(), l)
	if err != nil {
		t.Fatal(err)
	}
	if p.Name != "doc.pdf" || p.Size != 40000 || p.IsFolder || p.FileCount != 0 {
		t.Fatalf("preview = %+v", p)
	}
	recv, rrec := receive(t, s, l, outDirReq(out))
	if err := waitTransfer(t, recv); err != nil {
		t.Fatalf("receive: %v", err)
	}
	waitTransfer(t, sender)
	if rrec.count("approval") != 0 {
		t.Error("approval requested despite a matching preview")
	}
}

func fileInfoNotFound(w http.ResponseWriter, _ string) { http.NotFound(w, nil) }

func TestNoPreviewAsksAndApproves(t *testing.T) {
	s := startServer(t)
	f := fileInfoNotFound
	s.fileInfo.Store(&f)
	src, out := t.TempDir(), t.TempDir()
	data := randomFile(t, src, "n.bin", 9000)
	req := NewSendRequest()
	req.AddPath(filepath.Join(src, "n.bin"))
	sender, _, l := startSend(t, s, req)

	recv, rrec := receive(t, s, l, outDirReq(out))
	waitFor(t, rrec.approval, "approval request")
	recv.Approve(true)
	if err := waitTransfer(t, recv); err != nil {
		t.Fatalf("receive: %v", err)
	}
	waitTransfer(t, sender)
	if !bytes.Equal(readFile(t, filepath.Join(out, "n.bin")), data) {
		t.Fatal("bytes differ")
	}
	if rrec.count("approval") != 1 {
		t.Errorf("approvals = %d", rrec.count("approval"))
	}
	recv.Approve(true) // no-op after completion
}

func TestNoPreviewDecline(t *testing.T) {
	s := startServer(t)
	f := fileInfoNotFound
	s.fileInfo.Store(&f)
	src, out := t.TempDir(), t.TempDir()
	randomFile(t, src, "n.bin", 9000)
	req := NewSendRequest()
	req.AddPath(filepath.Join(src, "n.bin"))
	sender, srec, l := startSend(t, s, req)

	recv, rrec := receive(t, s, l, outDirReq(out))
	waitFor(t, rrec.approval, "approval request")
	recv.Approve(false)
	err := waitTransfer(t, recv)
	if ErrorCode(err) != CodeDeclined {
		t.Fatalf("receive err = %v (%q)", err, ErrorCode(err))
	}
	serr := waitTransfer(t, sender)
	if serr == nil || ErrorCode(serr) != CodePeerDeclined {
		t.Fatalf("send err = %v (%q)", serr, ErrorCode(serr))
	}
	if entries, _ := os.ReadDir(out); len(entries) != 0 {
		t.Errorf("output not empty: %v", entries)
	}
	if rrec.lastCode != CodeDeclined || srec.lastCode != CodePeerDeclined {
		t.Errorf("callback codes: recv=%q send=%q", rrec.lastCode, srec.lastCode)
	}
	noOverlap(t, srec, rrec)
}

func TestPreviewMismatchRejected(t *testing.T) {
	s := startServer(t)
	src, out := t.TempDir(), t.TempDir()
	randomFile(t, src, "real.bin", 9000)
	req := NewSendRequest()
	req.AddPath(filepath.Join(src, "real.bin"))
	sender, _, l := startSend(t, s, req)

	// Serve a preview, encrypted under the real seed, that promises something else.
	forged := func(w http.ResponseWriter, _ string) {
		plain, _ := json.Marshal(map[string]any{"name": "other.bin", "size": 9000, "isFolder": false})
		blob, err := crypto.EncryptFileInfo(l.l.Seed(), plain)
		if err != nil {
			t.Error(err)
		}
		json.NewEncoder(w).Encode(map[string]string{"data": base64.StdEncoding.EncodeToString(blob)})
	}
	s.fileInfo.Store(&forged)

	recv, rrec := receive(t, s, l, outDirReq(out))
	err := waitTransfer(t, recv)
	if ErrorCode(err) != CodeTransferDetailsChange {
		t.Fatalf("err = %v (%q)", err, ErrorCode(err))
	}
	if rrec.count("approval") != 0 {
		t.Error("asked the user about a mismatched preview")
	}
	if waitTransfer(t, sender) == nil {
		t.Error("sender succeeded")
	}
	if entries, _ := os.ReadDir(out); len(entries) != 0 {
		t.Errorf("output not empty: %v", entries)
	}
}

func TestMatchesPreview(t *testing.T) {
	p := &Preview{Name: "a.txt", Size: 10}
	base := func() *transfer.Metadata { return &transfer.Metadata{Name: "dir/a.txt", Size: 10} }
	if !matchesPreview(p, base()) {
		t.Error("same name (last segment) and size must match")
	}
	for name, mut := range map[string]func(*transfer.Metadata){
		"size":   func(m *transfer.Metadata) { m.Size = 11 },
		"name":   func(m *transfer.Metadata) { m.Name = "b.txt" },
		"folder": func(m *transfer.Metadata) { m.IsFolder = true },
		"stream": func(m *transfer.Metadata) { m.StreamMode = true },
	} {
		m := base()
		mut(m)
		if matchesPreview(p, m) {
			t.Errorf("%s change matched", name)
		}
	}
	// FileCount is only compared when both sides have one.
	pf := &Preview{Name: "d", Size: 5, IsFolder: true, FileCount: 3}
	if !matchesPreview(pf, &transfer.Metadata{Name: "d", Size: 5, IsFolder: true}) {
		t.Error("unknown sender count must match")
	}
	if matchesPreview(pf, &transfer.Metadata{Name: "d", Size: 5, IsFolder: true, FileCount: 4}) {
		t.Error("different counts matched")
	}
	if matchesPreview(nil, base()) {
		t.Error("nil preview matched")
	}
}

func TestOutputFD(t *testing.T) {
	s := startServer(t)
	src := t.TempDir()
	data := randomFile(t, src, "f.bin", 50000)
	req := NewSendRequest()
	req.AddPath(filepath.Join(src, "f.bin"))
	sender, _, l := startSend(t, s, req)

	dst, err := os.CreateTemp(t.TempDir(), "out")
	if err != nil {
		t.Fatal(err)
	}
	fd, err := syscall.Dup(int(dst.Fd()))
	if err != nil {
		t.Fatal(err)
	}
	rr := NewReceiveRequest()
	rr.SetOutputFD(int64(fd))
	recv, rrec := receive(t, s, l, rr)
	if err := waitTransfer(t, recv); err != nil {
		t.Fatalf("receive: %v", err)
	}
	waitTransfer(t, sender)
	if !bytes.Equal(readFile(t, dst.Name()), data) {
		t.Fatal("bytes differ")
	}
	if rrec.savedPath != "" {
		t.Errorf("savedPath = %q, want empty for fd output", rrec.savedPath)
	}
	if err := syscall.Close(fd); err == nil {
		t.Error("core did not close the output descriptor")
	}
}

func TestOutputFDRejectsFolder(t *testing.T) {
	s := startServer(t)
	src := t.TempDir()
	randomFile(t, src, "d/a.bin", 100)
	req := NewSendRequest()
	req.AddPath(filepath.Join(src, "d"))
	sender, _, l := startSend(t, s, req)

	dst, err := os.CreateTemp(t.TempDir(), "out")
	if err != nil {
		t.Fatal(err)
	}
	fd, _ := syscall.Dup(int(dst.Fd()))
	rr := NewReceiveRequest()
	rr.SetOutputFD(int64(fd))
	recv, _ := receive(t, s, l, rr)
	err = waitTransfer(t, recv)
	if ErrorCode(err) != CodeInvalidRequest {
		t.Fatalf("err = %v (%q)", err, ErrorCode(err))
	}
	waitTransfer(t, sender)
	if st, _ := dst.Stat(); st.Size() != 0 {
		t.Errorf("wrote %d bytes into the output", st.Size())
	}
}

func TestRequestValidation(t *testing.T) {
	s := startServer(t)
	rec := newRecorder(t)
	if _, err := StartSend(s.options(), NewSendRequest(), rec); ErrorCode(err) != CodeInvalidRequest {
		t.Errorf("empty send: %v", err)
	}
	mixed := NewSendRequest()
	mixed.AddPath("/tmp")
	mixed.AddEntry("a", 0, 0, fdOpener{"/dev/null"})
	if _, err := StartSend(s.options(), mixed, rec); ErrorCode(err) != CodeInvalidRequest {
		t.Errorf("mixed send: %v", err)
	}
	missing := NewSendRequest()
	missing.AddPath(filepath.Join(t.TempDir(), "nope"))
	if _, err := StartSend(s.options(), missing, rec); ErrorCode(err) != CodeInvalidRequest {
		t.Errorf("missing path: %v", err)
	}
	bad := s.options()
	bad.ServerURL = "ftp://x"
	one := NewSendRequest()
	one.AddPath(t.TempDir())
	if _, err := StartSend(bad, one, rec); ErrorCode(err) != CodeInvalidRequest {
		t.Errorf("bad server: %v", err)
	}
	l, _ := ParseLink("abcdefgh-"+strings.Repeat("a", 22), s.url)
	if l != nil {
		if _, err := StartReceive(s.options(), l, NewReceiveRequest(), rec); ErrorCode(err) != CodeInvalidRequest {
			t.Errorf("receive without output: %v", err)
		}
	}
	if _, err := ParseLink("not a link", ""); ErrorCode(err) != CodeInvalidLink {
		t.Errorf("ParseLink: %v", err)
	}
}

func TestCancelWhileWaitingForPeer(t *testing.T) {
	s := startServer(t)
	src := t.TempDir()
	randomFile(t, src, "w.bin", 100)
	req := NewSendRequest()
	req.AddPath(filepath.Join(src, "w.bin"))
	sender, srec, _ := startSend(t, s, req)

	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() { defer wg.Done(); sender.Cancel() }()
	}
	wg.Wait()
	err := waitTransfer(t, sender)
	if ErrorCode(err) != CodeCancelled {
		t.Fatalf("err = %v (%q)", err, ErrorCode(err))
	}
	sender.Cancel() // after completion: no-op
	sender.Approve(true)
	sender.AnswerRelay(true)
	time.Sleep(50 * time.Millisecond)
	names := srec.names()
	if names[len(names)-1] != "error" || srec.count("error") != 1 || srec.count("complete") != 0 {
		t.Errorf("events: %v", names)
	}
	noOverlap(t, srec)
}

func TestCancelReceiveWhileAwaitingApproval(t *testing.T) {
	s := startServer(t)
	f := fileInfoNotFound
	s.fileInfo.Store(&f)
	src, out := t.TempDir(), t.TempDir()
	randomFile(t, src, "n.bin", 100)
	req := NewSendRequest()
	req.AddPath(filepath.Join(src, "n.bin"))
	sender, _, l := startSend(t, s, req)
	recv, rrec := receive(t, s, l, outDirReq(out))
	waitFor(t, rrec.approval, "approval")
	recv.Cancel()
	if ErrorCode(waitTransfer(t, recv)) != CodeCancelled {
		t.Fatal("receive not cancelled")
	}
	waitTransfer(t, sender)
	if entries, _ := os.ReadDir(out); len(entries) != 0 {
		t.Errorf("output not empty: %v", entries)
	}
}

func TestProgressCoalescedAndSerialized(t *testing.T) {
	if testing.Short() {
		t.Skip("large transfer")
	}
	s := startServer(t)
	src, out := t.TempDir(), t.TempDir()
	randomFile(t, src, "big.bin", 64<<20)
	req := NewSendRequest()
	req.AddPath(filepath.Join(src, "big.bin"))
	sender, srec, l := startSend(t, s, req)
	start := time.Now()
	recv, rrec := receive(t, s, l, outDirReq(out))
	if err := waitTransfer(t, recv); err != nil {
		t.Fatal(err)
	}
	waitTransfer(t, sender)
	budget := int32(time.Since(start)/progressInterval) + 10
	for name, r := range map[string]*recorder{"send": srec, "receive": rrec} {
		if n := r.progress.Load(); n == 0 || n > budget {
			t.Errorf("%s progress events = %d, budget %d", name, n, budget)
		}
	}
	noOverlap(t, srec, rrec)
}

func TestRelayPromptAnswerWithoutPrompt(t *testing.T) {
	tr, _ := newTransfer(newRecorder(t))
	tr.AnswerRelay(true) // must not block or panic
	tr.Approve(false)
	tr.Cancel()
	tr.Cancel()
	tr.finish(nil, "")
	if !tr.Done() {
		t.Fatal("not done")
	}
}

func TestRelayPromptAnswered(t *testing.T) {
	rec := newRecorder(t)
	tr, ctx := newTransfer(rec)
	h := &handler{t: tr}
	res := make(chan conn.RelayAnswer, 1)
	go func() { res <- h.PromptRelayAnswer(ctx) }()
	waitFor(t, rec.relay, "relay prompt")
	tr.AnswerRelay(true)
	if a := <-res; a != conn.RelayAllow {
		t.Fatalf("answer = %v", a)
	}
	go func() { res <- h.PromptRelayAnswer(ctx) }()
	waitFor(t, rec.relay, "second relay prompt")
	tr.AnswerRelay(false)
	if a := <-res; a != conn.RelayDeny {
		t.Fatalf("answer = %v", a)
	}
	go func() { res <- h.PromptRelayAnswer(ctx) }()
	waitFor(t, rec.relay, "third relay prompt")
	tr.Cancel()
	if a := <-res; a != conn.RelayUnavailable {
		t.Fatalf("answer after cancel = %v", a)
	}
	tr.finish(context.Canceled, "")
	noOverlap(t, rec)
}

func TestRearmReemitsLink(t *testing.T) {
	rec := newRecorder(t)
	tr, _ := newTransfer(rec)
	h := &handler{t: tr}
	h.OnTransferCode("abcdefgh-seed", "https://x.example/")
	h.OnPhaseChanged(flow.PhaseRegistered)
	h.OnRearm(flow.RearmPeerLeft, 1, 5)
	h.OnPhaseChanged(flow.PhaseRegistered)
	h.OnPhaseChanged(flow.PhaseRegistered)
	tr.finish(nil, "")
	want := []string{"link", "phase", "rearm", "phase", "link", "phase", "complete"}
	got := rec.names()
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("events = %v, want %v", got, want)
	}
	if u := <-rec.link; u != "https://x.example/r#abcdefgh-seed" {
		t.Errorf("link = %q", u)
	}
}

func TestErrorCodes(t *testing.T) {
	cases := []struct {
		err  error
		want string
	}{
		{flow.ErrSenderOffline, CodeSenderOffline},
		{fmt.Errorf("fetch: %w", flow.ErrPreviewUnavailable), CodePreviewUnavailable},
		{flow.ErrPreviewInvalid, CodePreviewInvalid},
		{flow.ErrPreviewMalformed, CodeProtocol},
		{signal.ErrLinkExpired, CodeLinkExpired},
		{&signal.ServerError{Code: signal.ErrCodeLinkExpired}, CodeLinkExpired},
		{&signal.ServerError{Code: signal.ErrCodeLinkClosed}, CodeLinkClosed},
		{&signal.ServerError{Code: signal.ErrCodeSessionNotFound}, CodeSenderOffline},
		{&signal.ServerError{Code: signal.ErrCodeVersionMismatch}, CodeProtocol},
		{&signal.ServerError{Code: signal.ErrCodeRateLimited}, CodeNetwork},
		{errors.Join(flow.ErrMetadataRejected, errors.New("x")), CodeDeclined},
		{errors.Join(flow.ErrMetadataRejected, newError(CodeTransferDetailsChange, "x")), CodeTransferDetailsChange},
		{conn.ErrRelayNotAllowed, CodeRelayDenied},
		{conn.ErrPeerDeclinedRelay, CodePeerDeclined},
		{conn.ErrPeerLeft, CodeNetwork},
		{errors.New("transfer exceeds receive limit (5 bytes)"), CodeTooLarge},
		{errors.New("receiver declined the transfer"), CodePeerDeclined},
		{errors.New("something odd"), CodeInternal},
	}
	for _, c := range cases {
		if got := ErrorCode(mapError(c.err, false)); got != c.want {
			t.Errorf("%v -> %q, want %q", c.err, got, c.want)
		}
	}
	if got := ErrorCode(mapError(errors.New("anything"), true)); got != CodeCancelled {
		t.Errorf("cancelled -> %q", got)
	}
	if mapError(nil, false) != nil {
		t.Error("nil error mapped")
	}
	if ErrorCode(errors.New("plain")) != "" || ErrorCode(nil) != "" {
		t.Error("foreign errors must have no code")
	}
}

func TestMessagesNeverContainSeed(t *testing.T) {
	s := startServer(t)
	// Receive against a session that does not exist, and with a wrong seed
	// against a real one: neither error nor callback may echo the seed.
	good, _, err := func() (string, int, error) {
		sd, _, err := crypto.GenerateTransferSeed(false)
		return sd, 0, err
	}()
	if err != nil {
		t.Fatal(err)
	}
	l, err := ParseLink("abcdefgh-"+good, s.url)
	if err != nil {
		t.Fatal(err)
	}
	recv, rec := receive(t, s, l, outDirReq(t.TempDir()))
	// A missing session is retried for a while (the sender may still appear).
	deadline := time.Now().Add(20 * time.Second)
	for rec.count("signaling") == 0 && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}
	recv.Cancel()
	werr := waitTransfer(t, recv)
	if werr == nil {
		t.Fatal("receive of a missing session succeeded")
	}
	rec.mu.Lock()
	all := strings.Join(rec.events, "\n")
	rec.mu.Unlock()
	if strings.Contains(werr.Error(), good) || strings.Contains(all, good) {
		t.Errorf("seed leaked: %v / %s", werr, all)
	}

	src := t.TempDir()
	randomFile(t, src, "x.bin", 100)
	req := NewSendRequest()
	req.AddPath(filepath.Join(src, "x.bin"))
	sender, _, real := startSend(t, s, req)
	other, _, _ := crypto.GenerateTransferSeed(false)
	wrong, err := ParseLink(real.SessionID()+"-"+other, s.url)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := FetchPreview(s.options(), wrong); err == nil {
		t.Error("preview with a wrong seed succeeded")
	} else if strings.Contains(err.Error(), other) {
		t.Errorf("seed in preview error: %v", err)
	} else if ErrorCode(err) != CodePreviewInvalid {
		t.Errorf("wrong seed preview code = %q", ErrorCode(err))
	}
	wrongRecv, wrec := receive(t, s, wrong, outDirReq(t.TempDir()))
	werr = waitTransfer(t, wrongRecv)
	wrec.mu.Lock()
	all = strings.Join(wrec.events, "\n")
	wrec.mu.Unlock()
	if werr == nil || strings.Contains(werr.Error(), other) || strings.Contains(all, other) {
		t.Errorf("wrong-seed receive: %v / %s", werr, all)
	}
	sender.Cancel()
	waitTransfer(t, sender)

	// Parse errors must not echo the input.
	if _, err := ParseLink("abcdefgh-"+strings.Repeat("!", 12), s.url); err == nil || strings.Contains(err.Error(), strings.Repeat("!", 12)) {
		t.Errorf("ParseLink error: %v", err)
	}
}

func TestCoreVersion(t *testing.T) {
	if CoreVersion() == "" {
		t.Fatal("empty version")
	}
}
