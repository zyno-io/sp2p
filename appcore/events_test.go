// SPDX-License-Identifier: MIT

package appcore

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/zyno-io/sp2p/internal/conn"
	"github.com/zyno-io/sp2p/internal/transfer"
)

func TestOnConnectionTokensAndRelayFlag(t *testing.T) {
	rec := newRecorder(t)
	tr, _ := newTransfer(rec)
	h := &handler{t: tr}
	h.OnConnectionStatus(conn.MethodStatus{Method: "TCP", State: "trying", Detail: "starting..."})
	h.OnConnectionStatus(conn.MethodStatus{Method: "Direct TCP", State: "connected"})
	h.OnConnectionStatus(conn.MethodStatus{Method: "WebRTC", State: "connected", Relayed: true})
	h.OnConnectionStatus(conn.MethodStatus{Method: "WebRTC", State: "connected"})
	tr.finish(nil, "")
	waitDelivered(t, tr)
	want := []string{
		"connection tcp trying relayed=false starting...",
		"connection tcp connected relayed=false Direct TCP",
		"connection webrtc connected relayed=true WebRTC",
		"connection webrtc connected relayed=false WebRTC",
	}
	for i, w := range want {
		if rec.events[i] != w {
			t.Errorf("event %d = %q, want %q", i, rec.events[i], w)
		}
	}
}

func TestOnUpdateAvailableDelivered(t *testing.T) {
	rec := newRecorder(t)
	tr, _ := newTransfer(rec)
	h := &handler{t: tr}
	h.OnUpdateAvailable("1.0.0", "1.2.0")
	tr.finish(nil, "")
	waitDelivered(t, tr)
	if len(rec.events) != 2 || rec.events[0] != "update 1.2.0" {
		t.Fatalf("events = %v", rec.events)
	}
	noOverlap(t, rec)
}

func TestSetTransport(t *testing.T) {
	o := NewOptions()
	for in, want := range map[string]string{"auto": "", "": "", "tcp": conn.TransportTCP, "webrtc": conn.TransportWebRTC} {
		if err := o.SetTransport(in); err != nil || o.transport != want {
			t.Errorf("SetTransport(%q): err=%v transport=%q, want %q", in, err, o.transport, want)
		}
	}
	o.transport = conn.TransportTCP
	err := o.SetTransport("udp")
	if ErrorCode(err) != CodeInvalidRequest || o.transport != conn.TransportTCP {
		t.Errorf("SetTransport(udp): err=%v transport=%q", err, o.transport)
	}
}

func TestPreviewFetchCancel(t *testing.T) {
	s := startServer(t)
	started := make(chan struct{}, 1)
	release := make(chan struct{})
	t.Cleanup(func() { close(release) }) // runs before the server closes
	block := func(w http.ResponseWriter, _ string) {
		select {
		case started <- struct{}{}:
		default:
		}
		<-release
	}
	s.fileInfo.Store(&block)
	l, err := ParseLink("abcdefgh-"+strings.Repeat("A", 21), s.url)
	if err != nil {
		t.Fatal(err)
	}
	f := NewPreviewFetch(s.options(), l)
	res := make(chan error, 1)
	begin := time.Now()
	go func() { _, err := f.Run(); res <- err }()
	waitFor(t, started, "preview request")
	f.Cancel()
	f.Cancel()
	select {
	case err := <-res:
		if ErrorCode(err) != CodeCancelled {
			t.Fatalf("err = %v (%q)", err, ErrorCode(err))
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Run did not return after Cancel")
	}
	if time.Since(begin) > 5*time.Second {
		t.Fatal("cancel was slow")
	}
	// Cancel before Run.
	f2 := NewPreviewFetch(s.options(), l)
	f2.Cancel()
	if _, err := f2.Run(); ErrorCode(err) != CodeCancelled {
		t.Fatalf("pre-cancelled Run err = %v", err)
	}
	if _, err := NewPreviewFetch(s.options(), nil).Run(); ErrorCode(err) != CodeInvalidRequest {
		t.Fatalf("nil link err = %v", err)
	}
}

// blockingOpener blocks in Open until released, signaling when it is reached.
type blockingOpener struct {
	reached chan struct{}
	release chan struct{}
}

func (o blockingOpener) Open() (int64, error) {
	select {
	case o.reached <- struct{}{}:
	default:
	}
	<-o.release
	return -1, errors.New("released")
}

func TestStartSendReturnsImmediatelyAndCancelsPrepare(t *testing.T) {
	s := startServer(t)
	// A walk over many entries whose names are valid but whose count makes
	// preparation slow enough that Cancel lands during it.
	dir := t.TempDir()
	for i := 0; i < 2000; i++ {
		if err := os.WriteFile(filepath.Join(dir, fmt.Sprintf("f%04d", i)), []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	req := NewSendRequest()
	req.AddPath(dir)
	rec := newRecorder(t)
	begin := time.Now()
	tr, err := StartSend(s.options(), req, rec)
	if err != nil {
		t.Fatal(err)
	}
	tr.Cancel()
	if err := waitTransfer(t, tr); ErrorCode(err) != CodeCancelled {
		t.Fatalf("err = %v (%q)", err, ErrorCode(err))
	}
	if time.Since(begin) > 5*time.Second {
		t.Fatal("slow")
	}
	if rec.count("link") != 0 || rec.count("phase") != 0 || rec.count("error") != 1 {
		t.Errorf("events: %v", rec.names())
	}
	noOverlap(t, rec)
}

func TestCancelDuringSlowOpener(t *testing.T) {
	s := startServer(t)
	op := blockingOpener{reached: make(chan struct{}, 1), release: make(chan struct{})}
	t.Cleanup(func() { close(op.release) })
	req := NewSendRequest()
	req.AddEntry("one.bin", 10, 0, op)
	sender, _, l := startSend(t, s, req)
	recv, _ := receive(t, s, l, outDirReq(t.TempDir()))
	waitFor(t, op.reached, "opener")
	sender.Cancel()
	recv.Cancel()
	if err := waitTransfer(t, sender); ErrorCode(err) != CodeCancelled {
		t.Fatalf("err = %v (%q)", err, ErrorCode(err))
	}
	waitTransfer(t, recv)
}

func TestPrepareErrorsArriveAsynchronously(t *testing.T) {
	s := startServer(t)
	req := NewSendRequest()
	req.AddEntry("bad.bin", -1, 0, blockingOpener{})
	rec := newRecorder(t)
	tr, err := StartSend(s.options(), req, rec)
	if err != nil {
		t.Fatalf("StartSend: %v", err)
	}
	if err := waitTransfer(t, tr); ErrorCode(err) != CodeInvalidRequest {
		t.Fatalf("err = %v", err)
	}
	if rec.lastCode != CodeInvalidRequest {
		t.Errorf("OnError code = %q", rec.lastCode)
	}
}

func TestPreviewFetchRunTwice(t *testing.T) {
	s := startServer(t)
	l, err := ParseLink("abcdefgh-"+strings.Repeat("A", 21), s.url)
	if err != nil {
		t.Fatal(err)
	}
	f := NewPreviewFetch(s.options(), l)
	f.Run() // outcome irrelevant: no sender
	if _, err := f.Run(); ErrorCode(err) != CodeInvalidRequest {
		t.Fatalf("second Run err = %v (%q)", err, ErrorCode(err))
	}
}

func TestOnConnectionSelected(t *testing.T) {
	rec := newRecorder(t)
	tr, _ := newTransfer(rec)
	h := &handler{t: tr}
	h.OnConnectionSelected("webrtc", true)
	tr.finish(nil, "")
	waitDelivered(t, tr)
	if rec.events[0] != "connection webrtc selected relayed=true " {
		t.Fatalf("events = %q", rec.events)
	}
}

type closeTracker struct{ closed atomic.Bool }

func (c *closeTracker) Read([]byte) (int, error) { return 0, io.EOF }

func TestCancelDuringBlockedPrepare(t *testing.T) {
	s := startServer(t)
	release := make(chan struct{})
	reached := make(chan struct{}, 1)
	tracker := &closeTracker{}
	old := prepareFn
	prepareFn = func(r *SendRequest, ctx context.Context) (*transfer.Metadata, io.Reader, func(), error) {
		reached <- struct{}{}
		<-release // a blocking filesystem call that ignores ctx
		return &transfer.Metadata{Name: "x", Size: 0}, tracker, func() { tracker.closed.Store(true) }, nil
	}
	t.Cleanup(func() { prepareFn = old })
	req := NewSendRequest()
	req.AddPath("/anything")
	rec := newRecorder(t)
	tr, err := StartSend(s.options(), req, rec)
	if err != nil {
		t.Fatal(err)
	}
	waitFor(t, reached, "prepare")
	begin := time.Now()
	tr.Cancel()
	if err := waitTransfer(t, tr); ErrorCode(err) != CodeCancelled {
		t.Fatalf("err = %v", err)
	}
	if time.Since(begin) > 3*time.Second {
		t.Fatal("Cancel was not prompt while prepare was blocked")
	}
	if tracker.closed.Load() {
		t.Fatal("cleaned up before release")
	}
	close(release)
	deadline := time.Now().Add(3 * time.Second)
	for !tracker.closed.Load() && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if !tracker.closed.Load() {
		t.Fatal("the late prepare result was not cleaned up")
	}
}

func TestOpenEntryAlreadyCancelled(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	var called atomic.Bool
	_, err := openEntry(ctx, "x", openerFunc(func() (int64, error) { called.Store(true); return -1, errors.New("no") }))
	if !errors.Is(err, context.Canceled) || called.Load() {
		t.Fatalf("err = %v called = %v", err, called.Load())
	}
}

type openerFunc func() (int64, error)

func (f openerFunc) Open() (int64, error) { return f() }

func TestRealTransferReportsSelectedRoute(t *testing.T) {
	s := startServer(t)
	src, out := t.TempDir(), t.TempDir()
	randomFile(t, src, "s.bin", 1000)
	req := NewSendRequest()
	req.AddPath(filepath.Join(src, "s.bin"))
	sender, srec, l := startSend(t, s, req)
	recv, rrec := receive(t, s, l, outDirReq(out))
	waitTransfer(t, recv)
	waitTransfer(t, sender)
	for name, rec := range map[string]*recorder{"sender": srec, "receiver": rrec} {
		n := 0
		for _, e := range rec.events {
			if strings.HasPrefix(e, "connection tcp selected relayed=false") {
				n++
			}
		}
		if n != 1 {
			t.Errorf("%s: %d selected events, want 1 (%v)", name, n, rec.events)
		}
	}
}

func TestIsNewerVersion(t *testing.T) {
	for _, tc := range []struct {
		cur, cand string
		want      bool
	}{
		{"1.0.0", "1.0.1", true}, {"1.2.0", "1.10.0", true}, {"1.0.0", "1.0.0", false},
		{"2.0.0", "1.9.9", false}, {"", "1.0.0", false}, {"dev", "1.0.0", false},
		{"0.0.0", "1.2.3", true}, {"0.0.0", "not-a-version", false},
	} {
		if got := IsNewerVersion(tc.cur, tc.cand); got != tc.want {
			t.Errorf("IsNewerVersion(%q, %q) = %v, want %v", tc.cur, tc.cand, got, tc.want)
		}
	}
}
