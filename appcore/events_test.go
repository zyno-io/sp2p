// SPDX-License-Identifier: MIT

package appcore

import (
	"testing"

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
