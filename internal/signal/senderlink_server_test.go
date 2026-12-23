// SPDX-License-Identifier: MIT

package signal_test

import (
	"context"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/zyno-io/sp2p/internal/server"
	"github.com/zyno-io/sp2p/internal/signal"
)

// TestSenderLink_ResumeAgainstRealServer cuts the sender's socket while it
// waits and checks a receiver that joins afterwards reaches the same session.
func TestSenderLink_ResumeAgainstRealServer(t *testing.T) {
	srv, err := server.New(server.Config{Addr: ":0", BaseURL: "http://localhost"})
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()
	wsURL := "ws" + strings.TrimPrefix(ts.URL, "http") + "/ws"

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	states := make(chan string, 4)
	link, w, err := signal.OpenSenderLink(ctx, wsURL, signal.Hello{Version: signal.ProtocolVersion, ClientType: signal.ClientTypeCLI},
		func(s string) { states <- s })
	if err != nil {
		t.Fatal(err)
	}
	defer link.Close()
	if w.ResumeToken == "" {
		t.Fatal("server issued no resume token")
	}
	if err := link.SetFileInfo(ctx, signal.FileInfo{Data: "x"}); err != nil {
		t.Fatal(err)
	}
	link.Client().Close()

	type result struct {
		pj  *signal.PeerJoined
		err error
	}
	done := make(chan result, 1)
	go func() {
		_, pj, err := link.WaitForPeer(ctx)
		done <- result{pj, err}
	}()
	for _, want := range []string{"reconnecting", "reconnected"} {
		select {
		case s := <-states:
			if s != want {
				t.Fatalf("state = %s, want %s", s, want)
			}
		case <-time.After(10 * time.Second):
			t.Fatalf("timed out waiting for state %s", want)
		}
	}

	// The server welcomes the sender back just before it finishes the resume.
	// A receiver that joins in between is told to retry, as real ones do.
	for {
		rc, err := signal.Connect(ctx, wsURL)
		if err != nil {
			t.Fatal(err)
		}
		defer rc.Close()
		if err := rc.Send(ctx, signal.TypeJoin, signal.Join{Version: signal.ProtocolVersion, SessionID: w.SessionID, ClientType: signal.ClientTypeCLI}); err != nil {
			t.Fatal(err)
		}
		env := <-rc.Incoming
		if env == nil {
			t.Fatal("receiver's connection closed")
		}
		if env.Type == signal.TypeWelcome {
			break
		}
		var e signal.Error
		if err := env.ParsePayload(&e); err != nil || e.Code != signal.ErrCodeSenderReconnecting {
			t.Fatalf("join refused: %s %s", env.Type, env.Payload)
		}
		time.Sleep(10 * time.Millisecond)
	}
	select {
	case r := <-done:
		if r.err != nil || r.pj.ClientType != signal.ClientTypeCLI {
			t.Fatalf("WaitForPeer: %+v %v", r.pj, r.err)
		}
	case <-ctx.Done():
		t.Fatal("timeout")
	}
}
