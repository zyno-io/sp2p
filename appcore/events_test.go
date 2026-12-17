// SPDX-License-Identifier: MIT

package appcore

import (
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/zyno-io/sp2p/internal/conn"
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
