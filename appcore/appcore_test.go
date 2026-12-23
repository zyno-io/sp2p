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
	"io"
	"io/fs"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/zyno-io/sp2p/internal/conn"
	"github.com/zyno-io/sp2p/internal/crypto"
	"github.com/zyno-io/sp2p/internal/flow"
	"github.com/zyno-io/sp2p/internal/safetext"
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

	link         chan string
	approval     chan struct{}
	relay        chan struct{}
	progress     atomic.Int32
	approvalSize atomic.Int64
	expiresMs    atomic.Int64
	completed    chan struct{}
	lastCode     string
	savedPath    string
	afterDone    atomic.Int32
	closed       atomic.Bool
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

func (r *recorder) OnPhase(p string)      { defer r.enter("phase " + p)() }
func (r *recorder) OnSignaling(s string)  { defer r.enter("signaling " + s)() }
func (r *recorder) OnPeer(c string)       { defer r.enter("peer " + c)() }
func (r *recorder) OnVerifyCode(c string) { defer r.enter("verify")() }
func (r *recorder) OnConnection(m, s string, relayed bool, d string) {
	defer r.enter(fmt.Sprintf("connection %s %s relayed=%v %s", m, s, relayed, d))()
}
func (r *recorder) OnMetadata(name string, size int64, f bool, n int64) {
	defer r.enter(fmt.Sprintf("metadata %s %d", name, size))()
}
func (r *recorder) OnApprovalNeeded(name string, size int64, f bool, n int64) {
	defer r.enter("approval")()
	r.approvalSize.Store(size)
	r.approval <- struct{}{}
}
func (r *recorder) OnProgress(done, total int64) { defer r.enter("progress")(); r.progress.Add(1) }
func (r *recorder) OnRelayPrompt()               { defer r.enter("relayprompt")(); r.relay <- struct{}{} }
func (r *recorder) OnRelayPromptClosed()         { defer r.enter("relayclosed")() }
func (r *recorder) OnRearm(reason string, a, m int64) {
	defer r.enter("rearm " + reason)()
}
func (r *recorder) OnUpdateAvailable(v string) { defer r.enter("update " + v)() }
func (r *recorder) OnLink(shareURL, code string) {
	defer r.enter("link")()
	r.link <- shareURL
}
func (r *recorder) OnLinkExpiry(ms int64) {
	defer r.enter("expiry")()
	r.expiresMs.Store(ms)
}
func (r *recorder) OnComplete(total, ms int64, saved string) {
	defer r.enter("complete")()
	r.savedPath = saved
	r.closed.Store(true)
}
func (r *recorder) OnError(code, msg, detail string) {
	// The detail is recorded too, so seed-leak checks over events cover it.
	defer r.enter("error " + code + ": " + msg + " | " + detail)()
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
		waitDelivered(t, tr)
		return err
	case <-time.After(60 * time.Second):
		t.Fatal("transfer did not finish")
		return nil
	}
}

// waitDelivered waits until the transfer's final callback was delivered.
func waitDelivered(t *testing.T, tr *Transfer) {
	t.Helper()
	select {
	case <-tr.q.finished:
	case <-time.After(20 * time.Second):
		t.Fatal("final callback not delivered")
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

// receive behaves like an app: it fetches the preview, "shows" it, and passes
// it as the approved preview.
func receive(t *testing.T, s *testServer, l *Link, req *ReceiveRequest) (*Transfer, *recorder) {
	t.Helper()
	if req.approved == nil {
		if p, err := fetchPreviewEventually(s, l); err == nil {
			req.SetApprovedPreview(p)
		}
	}
	return receiveRaw(t, s, l, req)
}

// fetchPreviewEventually retries while the sender's preview upload is still
// in flight (the link is announced slightly before it).
func fetchPreviewEventually(s *testServer, l *Link) (*Preview, error) {
	deadline := time.Now().Add(5 * time.Second)
	for {
		p, err := FetchPreview(s.options(), l)
		if err == nil || time.Now().After(deadline) {
			return p, err
		}
		if c := ErrorCode(err); c != CodePreviewUnavailable && c != CodeSenderOffline {
			return nil, err
		}
		time.Sleep(50 * time.Millisecond)
	}
}

// receiveRaw starts a receive with exactly the given request.
func receiveRaw(t *testing.T, s *testServer, l *Link, req *ReceiveRequest) (*Transfer, *recorder) {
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
	return dupFD(f)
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
	// The test server issues resumable links, so the expiry follows the link.
	if i := slices.Index(names, "link"); i < 0 || i+1 >= len(names) || names[i+1] != "expiry" {
		t.Errorf("expiry does not follow the link: %v", names)
	}
	if exp, now := srec.expiresMs.Load(), time.Now().UnixMilli(); exp <= now || exp > now+int64(25*time.Hour/time.Millisecond) {
		t.Errorf("expiresMs = %d, now %d", exp, now)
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

	if p, err := fetchPreviewEventually(s, l); err != nil || p.Name != "pics" || !p.IsFolder || p.FileCount != 3 {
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

	p, err := fetchPreviewEventually(s, l)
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

	recv, rrec := receiveRaw(t, s, l, outDirReq(out))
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

	recv, rrec := receiveRaw(t, s, l, outDirReq(out))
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
	// The saved name (filepath.Base semantics) must equal the preview name.
	if matchesPreview(&Preview{Name: "", Size: 10}, &transfer.Metadata{Name: "evil.exe/", Size: 10}) {
		t.Error("trailing-slash name matched an empty preview name")
	}
	if !matchesPreview(&Preview{Name: "evil.exe", Size: 10}, &transfer.Metadata{Name: "evil.exe/", Size: 10}) {
		t.Error("trailing slash is stripped by the receiver; names are equal")
	}
	if matchesPreview(&Preview{Name: ".", Size: 10}, &transfer.Metadata{Name: ".", Size: 10}) {
		t.Error("a name the receiver replaces must not match")
	}
	if n := "bad\u202e.txt"; safetext.Sanitize(n) != n && matchesPreview(&Preview{Name: safetext.Sanitize(n), Size: 10}, &transfer.Metadata{Name: n, Size: 10}) {
		t.Error("a name changed by sanitizing must not auto-approve")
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

	// The core must close its descriptor: the reader only sees EOF if it does.
	pr, pw, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer pr.Close()
	fd, err := dupFD(pw)
	if err != nil {
		t.Fatal(err)
	}
	pw.Close()
	got := make(chan []byte, 1)
	go func() { b, _ := io.ReadAll(pr); got <- b }()

	rr := NewReceiveRequest()
	rr.SetOutputFD(fd)
	recv, rrec := receive(t, s, l, rr)
	if err := waitTransfer(t, recv); err != nil {
		t.Fatalf("receive: %v", err)
	}
	waitTransfer(t, sender)
	select {
	case b := <-got:
		if !bytes.Equal(b, data) {
			t.Fatal("bytes differ")
		}
	case <-time.After(10 * time.Second):
		t.Fatal("output descriptor was not closed by the core")
	}
	if rrec.savedPath != "" {
		t.Errorf("savedPath = %q, want empty for fd output", rrec.savedPath)
	}
	if rr.hasFD || rr.outputFD != -1 {
		t.Error("request still holds the consumed descriptor")
	}
}

func TestOutputFDConsumedOnFailure(t *testing.T) {
	s := startServer(t)
	pr, pw, _ := os.Pipe()
	defer pr.Close()
	fd, _ := dupFD(pw)
	pw.Close()
	rr := NewReceiveRequest()
	rr.SetOutputFD(fd)
	if _, err := StartReceive(s.options(), nil, rr, newRecorder(t)); ErrorCode(err) != CodeInvalidRequest {
		t.Fatalf("err = %v", err)
	}
	if rr.hasFD || rr.outputFD != -1 {
		t.Error("request still holds the descriptor after a failed start")
	}
	done := make(chan struct{})
	go func() { io.Copy(io.Discard, pr); close(done) }()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("descriptor was not closed")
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
	defer dst.Close() // Windows can't remove an open file
	fd, _ := dupFD(dst)
	rr := NewReceiveRequest()
	rr.SetOutputFD(fd)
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
	// Prepare errors are asynchronous: StartSend returns and the error
	// arrives through Await and OnError.
	mrec := newRecorder(t)
	mtr, err := StartSend(s.options(), missing, mrec)
	if err != nil {
		t.Fatalf("missing path: StartSend failed synchronously: %v", err)
	}
	if err := waitTransfer(t, mtr); ErrorCode(err) != CodeInvalidRequest {
		t.Errorf("missing path: %v", err)
	}
	if mrec.lastCode != CodeInvalidRequest {
		t.Errorf("missing path OnError code = %q", mrec.lastCode)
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
	recv, rrec := receiveRaw(t, s, l, outDirReq(out))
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
	waitDelivered(t, tr)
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
	waitDelivered(t, tr)
	if rec.count("relayclosed") != 1 {
		t.Errorf("relayclosed events = %d, want 1 (%v)", rec.count("relayclosed"), rec.names())
	}
	noOverlap(t, rec)
}

func TestRearmReemitsLink(t *testing.T) {
	rec := newRecorder(t)
	tr, _ := newTransfer(rec)
	h := &handler{t: tr}
	h.OnTransferCode("abcdefgh-seed", "https://x.example/")
	h.OnLinkExpiry(time.UnixMilli(1_900_000_000_000))
	h.OnPhaseChanged(flow.PhaseRegistered)
	h.OnRearm(flow.RearmPeerLeft, 1, 5)
	h.OnPhaseChanged(flow.PhaseRegistered)
	h.OnPhaseChanged(flow.PhaseRegistered)
	tr.finish(nil, "")
	waitDelivered(t, tr)
	want := []string{"link", "expiry", "phase", "rearm", "phase", "link", "expiry", "phase", "complete"}
	got := rec.names()
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("events = %v, want %v", got, want)
	}
	if u := <-rec.link; u != "https://x.example/r#abcdefgh-seed" {
		t.Errorf("link = %q", u)
	}
	if got := rec.expiresMs.Load(); got != 1_900_000_000_000 {
		t.Errorf("expiresMs = %d", got)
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
		{conn.ErrPeerLeft, CodePeerLeft},
		{fmt.Errorf("reading frame: %w", transfer.ErrPeerLost), CodePeerLeft},
		{transfer.ErrPeerCancelled, CodePeerCancelled},
		{transfer.ErrPeerFailed, CodePeerFailed},
		{fmt.Errorf("%w: peer error: write failed: no space left on device", transfer.ErrPeerFailed), CodePeerFailed},
		{fmt.Errorf("%w: peer error: receiver declined the transfer", transfer.ErrPeerFailed), CodePeerDeclined},
		{conn.ErrSignalingLost, CodeNetwork},
		{fmt.Errorf("x: %w", crypto.ErrKeyConfirmation), CodeWrongCode},
		{crypto.ErrCandidateAuth, CodeWrongCode},
		{errors.New("transfer exceeds declared size"), CodeProtocol},
		{errors.New("verification mismatch: expected 1 bytes/1 chunks, got 2/2"), CodeProtocol},
		{errors.New("integrity check failed: sender SHA-256 a, receiver SHA-256 b"), CodeProtocol},
		{errors.New("fetch preview: server returned 503 Service Unavailable"), CodeNetwork},
		{errors.New("fetch preview: server returned 429 Too Many Requests"), CodeNetwork},
		{context.Canceled, CodeNetwork}, // not a local Cancel
		{errors.New("extracting: disk full"), CodeInternal},
		{fmt.Errorf("receive: %w", &fs.PathError{Op: "open", Path: "x", Err: syscall.EEXIST}), CodeStorage},
		{fmt.Errorf("write: %w", &fs.PathError{Op: "write", Path: "x", Err: syscall.ENOSPC}), CodeStorage},
		{&os.LinkError{Op: "rename", Old: "a", New: "b", Err: syscall.EACCES}, CodeStorage},
		{fmt.Errorf("dial: %w", &net.OpError{Op: "dial", Err: os.NewSyscallError("connect", syscall.ECONNREFUSED)}), CodeNetwork},
		{syscall.ECONNRESET, CodeNetwork},
		{errors.New("transfer exceeds receive limit (5 bytes)"), CodeTooLarge},
		{errors.New("receiver declined the transfer"), CodePeerDeclined},
		{errors.New("something odd"), CodeInternal},
	}
	for _, c := range cases {
		if got := ErrorCode(mapError(c.err, false)); got != c.want {
			t.Errorf("%v -> %q, want %q", c.err, got, c.want)
		}
	}
	for _, c := range cases {
		var se *signal.ServerError
		var inner *coreError
		if errors.As(c.err, &inner) || (errors.As(c.err, &se) && se.Code == signal.ErrCodeVersionMismatch) {
			continue // an appcore error keeps its own text; version mismatch has its own sentence (below)
		}
		ce := mapError(c.err, false)
		if ce.Error() != message(c.want) {
			t.Errorf("%v -> message %q, want the %s sentence", c.err, ce.Error(), c.want)
		}
		if ErrorDetail(ce) != c.err.Error() {
			t.Errorf("%v -> detail %q", c.err, ErrorDetail(ce))
		}
	}
	if got := mapError(&signal.ServerError{Code: signal.ErrCodeVersionMismatch}, false).Error(); got != msgVersionMismatch {
		t.Errorf("version mismatch message = %q", got)
	}
	if got := ErrorCode(mapError(context.Canceled, true)); got != CodeCancelled {
		t.Errorf("local cancel -> %q", got)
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
	recv, rec := receiveRaw(t, s, l, outDirReq(t.TempDir()))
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
	if _, err := fetchPreviewEventually(s, wrong); err == nil {
		t.Error("preview with a wrong seed succeeded")
	} else if strings.Contains(err.Error(), other) || strings.Contains(ErrorDetail(err), other) {
		t.Errorf("seed in preview error: %v", err)
	} else if ErrorCode(err) != CodePreviewInvalid {
		t.Errorf("wrong seed preview code = %q", ErrorCode(err))
	}
	wrongRecv, wrec := receive(t, s, wrong, outDirReq(t.TempDir()))
	time.Sleep(time.Second) // a wrong seed stalls in pairing; do not wait out its timeout
	wrongRecv.Cancel()
	werr = waitTransfer(t, wrongRecv)
	wrec.mu.Lock()
	all = strings.Join(wrec.events, "\n")
	wrec.mu.Unlock()
	if werr == nil || strings.Contains(werr.Error(), other) || strings.Contains(ErrorDetail(werr), other) || strings.Contains(all, other) {
		t.Errorf("wrong-seed receive: %v / %s", werr, all)
	}
	sender.Cancel()
	waitTransfer(t, sender)

	// Parse errors must not echo the input.
	if _, err := ParseLink("abcdefgh-"+strings.Repeat("!", 12), s.url); err == nil || strings.Contains(err.Error(), strings.Repeat("!", 12)) || strings.Contains(ErrorDetail(err), strings.Repeat("!", 12)) {
		t.Errorf("ParseLink error: %v", err)
	}
}

func TestCoreVersion(t *testing.T) {
	if CoreVersion() == "" {
		t.Fatal("empty version")
	}
}

// ── review fixes ─────────────────────────────────────────────────────────

// streamSender runs a stream-mode send of n bytes through the flow directly
// (appcore itself never streams) and returns its link.
func streamSender(t *testing.T, s *testServer, n int) (*Transfer, *Link) {
	t.Helper()
	rec := newRecorder(t)
	tr, ctx := newTransfer(rec)
	h := &handler{t: tr}
	data := make([]byte, n)
	rand.Read(data)
	go func() {
		err := flow.Send(ctx, flow.SendConfig{
			ServerURL: "ws" + strings.TrimPrefix(s.url, "http") + "/ws", BaseURL: s.url,
			Meta: &transfer.Metadata{Name: "s.bin", StreamMode: true}, Reader: bytes.NewReader(data),
			Transport: conn.TransportTCP, Parallel: 1, CompressLevel: 0,
		}, h)
		tr.finish(err, "")
	}()
	l, err := ParseLink(rec.waitLink(t), "")
	if err != nil {
		t.Fatal(err)
	}
	return tr, l
}

func TestStreamModeRequiresMaxBytes(t *testing.T) {
	s := startServer(t)
	out := t.TempDir()
	sender, l := streamSender(t, s, 5000)
	recv, rrec := receive(t, s, l, outDirReq(out)) // MaxBytes unset
	err := waitTransfer(t, recv)
	if ErrorCode(err) != CodeInvalidRequest {
		t.Fatalf("err = %v (%q)", err, ErrorCode(err))
	}
	if rrec.count("approval") != 0 {
		t.Error("asked about an unbounded stream")
	}
	sender.Cancel()
	if entries, _ := os.ReadDir(out); len(entries) != 0 {
		t.Errorf("output not empty: %v", entries)
	}
}

func TestStreamModeAlwaysAsksAndEnforcesMaxBytes(t *testing.T) {
	s := startServer(t)
	out := t.TempDir()
	sender, l := streamSender(t, s, 5000)
	rr := outDirReq(out)
	rr.MaxBytes = 1000
	// Even a preview that "matches" (stream previews have size 0) must not auto-approve.
	recv, rrec := receive(t, s, l, rr)
	waitFor(t, rrec.approval, "approval request")
	if got := rrec.approvalSize.Load(); got != -1 {
		t.Errorf("approval size = %d, want -1 (unknown)", got)
	}
	recv.Approve(true)
	err := waitTransfer(t, recv)
	if ErrorCode(err) != CodeTooLarge {
		t.Fatalf("err = %v (%q), want too_large", err, ErrorCode(err))
	}
	sender.Cancel()
	if entries, _ := os.ReadDir(out); len(entries) != 0 {
		t.Errorf("output not empty: %v", entries)
	}
}

func TestNoApprovedPreviewAlwaysAsks(t *testing.T) {
	s := startServer(t)
	src, out := t.TempDir(), t.TempDir()
	randomFile(t, src, "a.bin", 3000)
	req := NewSendRequest()
	req.AddPath(filepath.Join(src, "a.bin"))
	sender, _, l := startSend(t, s, req)
	// A fetchable, matching preview exists, but the app did not approve one.
	recv, rrec := receiveRaw(t, s, l, outDirReq(out))
	waitFor(t, rrec.approval, "approval request")
	if got := rrec.approvalSize.Load(); got != 3000 {
		t.Errorf("approval size = %d", got)
	}
	recv.Approve(true)
	if err := waitTransfer(t, recv); err != nil {
		t.Fatal(err)
	}
	waitTransfer(t, sender)
}

func TestGateRefusesLegacyProtocolBeforePreviewMatch(t *testing.T) {
	tr, _ := newTransfer(newRecorder(t))
	h := &handler{t: tr}
	meta := &transfer.Metadata{Name: "a.txt", Size: 10}
	approved := &Preview{Name: "a.txt", Size: 10}
	gate := newGate(h, false, 0, approved)

	h.OnProtocolVersion(3)
	if err := gate(context.Background(), meta); err != nil {
		t.Fatalf("v3 exact match: %v", err)
	}
	h.OnProtocolVersion(2)
	if err := gate(context.Background(), meta); ErrorCode(err) != CodeProtocol {
		t.Fatalf("v2 exact match: %v", err)
	}
	h.version.Store(0) // never reported: fail closed
	if err := gate(context.Background(), meta); ErrorCode(err) != CodeProtocol {
		t.Fatalf("unreported version: %v", err)
	}
	h.OnProtocolVersion(2)
	if err := newGate(h, false, 0, nil)(context.Background(), meta); ErrorCode(err) != CodeProtocol {
		t.Fatalf("v2 without preview: %v", err)
	}
	tr.finish(nil, "")
}

func TestReceiveLimitCapsAtApprovedPreview(t *testing.T) {
	cases := []struct {
		max      int64
		approved *Preview
		want     uint64
	}{
		{0, nil, 0},
		{0, &Preview{Size: 500}, 500},
		{1000, &Preview{Size: 500}, 500},
		{100, &Preview{Size: 500}, 100},
		{0, &Preview{Size: 0}, 0},
		{300, &Preview{Size: 0}, 300},
	}
	for _, c := range cases {
		if got := receiveLimit(c.max, c.approved); got != c.want {
			t.Errorf("receiveLimit(%d, %+v) = %d, want %d", c.max, c.approved, got, c.want)
		}
	}
}

type failingCloser struct{ err error }

func (f failingCloser) Close() error { return f.err }

func TestCloseOutputFailureIsAnError(t *testing.T) {
	boom := errors.New("disk gone")
	if err := closeOutput(failingCloser{boom}, nil); !errors.Is(err, boom) {
		t.Fatalf("close failure not reported: %v", err)
	}
	if err := closeOutput(failingCloser{}, nil); err != nil {
		t.Fatal(err)
	}
	first := errors.New("first")
	if err := closeOutput(failingCloser{boom}, first); err != first {
		t.Fatalf("existing error replaced: %v", err)
	}
}

// blockingListener blocks the final callback until released.
type blockingListener struct {
	recorder
	release chan struct{}
	await   func() error
	awaited chan error
}

func (b *blockingListener) OnComplete(total, ms int64, saved string) {
	<-b.release
	if b.await != nil {
		b.awaited <- b.await()
	}
}

func TestAwaitDoesNotWaitForDelivery(t *testing.T) {
	bl := &blockingListener{recorder: *newRecorder(t), release: make(chan struct{}), awaited: make(chan error, 1)}
	tr, _ := newTransfer(bl)
	bl.await = tr.Await // a callback may itself call Await
	tr.finish(nil, "")
	done := make(chan error, 1)
	go func() { done <- tr.Await() }()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Await blocked on callback delivery")
	}
	if !tr.Done() {
		t.Error("Done() false")
	}
	close(bl.release)
	select {
	case err := <-bl.awaited:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Await inside a callback deadlocked")
	}
	waitDelivered(t, tr)
}

func TestNothingDeliveredAfterFinal(t *testing.T) {
	rec := newRecorder(t)
	tr, _ := newTransfer(rec)
	tr.finish(errors.New("boom"), "")
	// Late events from a straggling flow goroutine must be dropped.
	tr.q.push(func(l Listener) { l.OnPhase("late") })
	tr.q.pushProgress(1, 2)
	tr.q.pushFinal(func(l Listener) { l.OnComplete(0, 0, "") })
	waitDelivered(t, tr)
	if got := rec.names(); len(got) != 1 || got[0] != "error" {
		t.Fatalf("events = %v", got)
	}
}

func TestRelayPromptWithdrawnOnRearm(t *testing.T) {
	rec := newRecorder(t)
	tr, ctx := newTransfer(rec)
	h := &handler{t: tr}
	res := make(chan conn.RelayAnswer, 1)
	pctx, cancel := context.WithCancel(ctx)
	go func() { res <- h.PromptRelayAnswer(pctx) }()
	waitFor(t, rec.relay, "relay prompt")
	h.OnRearm(flow.RearmPeerLeft, 1, 5)
	cancel() // the flow cancels the prompt right after; must not report twice
	if a := <-res; a != conn.RelayUnavailable {
		t.Fatalf("answer = %v", a)
	}
	tr.finish(nil, "")
	waitDelivered(t, tr)
	if n := rec.count("relayclosed"); n != 1 {
		t.Fatalf("relayclosed = %d (%v)", n, rec.names())
	}
	// An answered prompt is never reported closed.
	rec2 := newRecorder(t)
	tr2, ctx2 := newTransfer(rec2)
	h2 := &handler{t: tr2}
	go func() { res <- h2.PromptRelayAnswer(ctx2) }()
	waitFor(t, rec2.relay, "relay prompt")
	tr2.AnswerRelay(true)
	<-res
	tr2.finish(nil, "")
	waitDelivered(t, tr2)
	if rec2.count("relayclosed") != 0 {
		t.Errorf("answered prompt reported closed: %v", rec2.names())
	}
}

func TestNetworkErrorsNeverContainSeed(t *testing.T) {
	hs := httptest.NewServer(http.NotFoundHandler())
	url := hs.URL
	hs.Close() // connection refused from here on
	seed, _, _ := crypto.GenerateTransferSeed(false)
	l, err := ParseLink("abcdefgh-"+seed, url)
	if err != nil {
		t.Fatal(err)
	}
	o := NewOptions()
	o.ServerURL = url
	if _, err := FetchPreview(o, l); err == nil || strings.Contains(err.Error(), seed) || strings.Contains(ErrorDetail(err), seed) {
		t.Errorf("preview error: %v", err)
	}
	rec := newRecorder(t)
	rr := outDirReq(t.TempDir())
	tr, err := StartReceive(o, l, rr, rec)
	if err != nil {
		t.Fatal(err)
	}
	werr := waitTransfer(t, tr)
	rec.mu.Lock()
	all := strings.Join(rec.events, "\n")
	rec.mu.Unlock()
	if werr == nil || strings.Contains(werr.Error(), seed) || strings.Contains(all, seed) {
		t.Errorf("network error leaked or missing: %v / %s", werr, all)
	}
	if ErrorCode(werr) != CodeNetwork {
		t.Errorf("code = %q (%v)", ErrorCode(werr), werr)
	}
}

func TestGateAsksWhenOnlyTheNameCleaningDiffers(t *testing.T) {
	rec := newRecorder(t)
	tr, ctx := newTransfer(rec)
	h := &handler{t: tr}
	h.OnProtocolVersion(3)

	// `sp2p send .`: the preview has no name, the receiver saves "received-file".
	approved := &Preview{Name: "", Size: 10, sessionID: "x"}
	gate := newGate(h, false, 0, approved)
	res := make(chan error, 1)
	go func() { res <- gate(ctx, &transfer.Metadata{Name: ".", Size: 10}) }()
	waitFor(t, rec.approval, "approval request")
	tr.Approve(true)
	if err := <-res; err != nil {
		t.Fatalf("name-cleaning difference must ask, got %v", err)
	}

	// A name changed by sanitizing: ask, don't reject.
	n := "bad\u202e.txt"
	approved = &Preview{Name: flow.PreviewName(n), Size: 10}
	if safetext.Sanitize(n) != n {
		go func() { res <- newGate(h, false, 0, approved)(ctx, &transfer.Metadata{Name: n, Size: 10}) }()
		waitFor(t, rec.approval, "approval request")
		tr.Approve(true)
		if err := <-res; err != nil {
			t.Fatalf("sanitized name must ask, got %v", err)
		}
	}

	// A real difference is still rejected without asking.
	for name, meta := range map[string]*transfer.Metadata{
		"size":   {Name: ".", Size: 11},
		"folder": {Name: ".", Size: 10, IsFolder: true},
		"name":   {Name: "other.bin", Size: 10},
	} {
		if err := gate(ctx, meta); ErrorCode(err) != CodeTransferDetailsChange {
			t.Errorf("%s difference: %v", name, err)
		}
	}
	if rec.count("approval") != 2 && safetext.Sanitize(n) != n || rec.count("approval") != 1 && safetext.Sanitize(n) == n {
		t.Errorf("approval requests = %d", rec.count("approval"))
	}
	tr.finish(nil, "")
}

func TestPreviewNameMatchesFetchedCleaning(t *testing.T) {
	for in, want := range map[string]string{".": "", "..": "", "": "", "dir/f.txt": "f.txt", `a\b`: "b", "plain": "plain"} {
		if got := flow.PreviewName(in); got != want {
			t.Errorf("PreviewName(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestHandBuiltOrForeignPreviewIsIgnored(t *testing.T) {
	s := startServer(t)
	src := t.TempDir()
	randomFile(t, src, "a.bin", 3000)
	req := NewSendRequest()
	req.AddPath(filepath.Join(src, "a.bin"))
	sender, _, l := startSend(t, s, req)
	real, err := fetchPreviewEventually(s, l)
	if err != nil {
		t.Fatal(err)
	}

	// Hand-built: same content as the real preview, but not tied to a link.
	handBuilt := &Preview{Name: real.Name, Size: real.Size}
	rr := outDirReq(t.TempDir())
	rr.SetApprovedPreview(handBuilt)
	recv, rrec := receiveRaw(t, s, l, rr)
	waitFor(t, rrec.approval, "approval request for a hand-built preview")
	recv.Cancel()
	waitTransfer(t, recv)
	sender.Cancel()
	waitTransfer(t, sender)

	// Fetched for another link (a fresh sender: the first re-arms after a peer leaves).
	sender, _, l = startSend(t, s, req)
	real, err = fetchPreviewEventually(s, l)
	if err != nil {
		t.Fatal(err)
	}
	foreign := *real
	foreign.sessionID = "otherses"
	rr = outDirReq(t.TempDir())
	rr.SetApprovedPreview(&foreign)
	recv, rrec = receiveRaw(t, s, l, rr)
	waitFor(t, rrec.approval, "approval request for a foreign preview")
	recv.Approve(true)
	if err := waitTransfer(t, recv); err != nil {
		t.Fatal(err)
	}
	waitTransfer(t, sender)
}

func TestStreamProgressTotalIsUnknown(t *testing.T) {
	rec := newRecorder(t)
	tr, _ := newTransfer(rec)
	h := &handler{t: tr}
	h.OnMetadata(&transfer.Metadata{Name: "s", Size: 10, StreamMode: true})
	h.OnProgress(10) // equals the unenforced declared size: must not count as final
	tr.mu.Lock()
	total := tr.total
	tr.mu.Unlock()
	if total != 0 {
		t.Fatalf("total = %d, want 0", total)
	}
	tr.finish(nil, "")
	waitDelivered(t, tr)
}

func TestWrongCodeFailsFast(t *testing.T) {
	s := startServer(t)
	src := t.TempDir()
	randomFile(t, src, "x.bin", 100)
	req := NewSendRequest()
	req.AddPath(filepath.Join(src, "x.bin"))
	sender, _, real := startSend(t, s, req)
	if _, err := fetchPreviewEventually(s, real); err != nil {
		t.Fatal(err)
	}
	other, _, _ := crypto.GenerateTransferSeed(false)
	wrong, err := ParseLink(real.SessionID()+"-"+other, s.url)
	if err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	recv, _ := receiveRaw(t, s, wrong, outDirReq(t.TempDir()))
	err = waitTransfer(t, recv)
	if ErrorCode(err) != CodePreviewInvalid || time.Since(start) > 10*time.Second {
		t.Fatalf("err = %v (%q) after %v", err, ErrorCode(err), time.Since(start))
	}
	sender.Cancel()
}

func TestEveryCodeHasAMessage(t *testing.T) {
	for _, code := range []string{CodeInvalidLink, CodeInvalidRequest, CodeSenderOffline, CodePreviewUnavailable,
		CodePreviewInvalid, CodeLinkExpired, CodeLinkClosed, CodeDeclined, CodePeerDeclined, CodePeerLeft, CodePeerCancelled, CodePeerFailed,
		CodeWrongCode, CodeTransferDetailsChange, CodeRelayDenied, CodeTooLarge, CodeCancelled, CodeNetwork,
		CodeStorage, CodeProtocol, CodeInternal} {
		m, ok := messages[code]
		if !ok || m == "" || !strings.HasSuffix(m, ".") {
			t.Errorf("code %q: message %q", code, m)
		}
	}
	if message("unknown_code") != messages[CodeInternal] {
		t.Error("unknown code does not fall back to the internal message")
	}
	if ErrorDetail(errors.New("plain")) != "" {
		t.Error("ErrorDetail of a foreign error is not empty")
	}
}
