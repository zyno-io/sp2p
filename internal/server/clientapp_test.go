// SPDX-License-Identifier: MIT

package server

import (
	"testing"

	"github.com/zyno-io/sp2p/internal/signal"
)

func TestClientApp_NormalizeAndVersion(t *testing.T) {
	_, ts, wsURL := startResumeServer(t, Config{ConfigDir: t.TempDir(), Version: "1.2.3"})
	_ = ts

	hello := func(app string) (signal.Welcome, string) {
		t.Helper()
		conn := wsConnect(t, wsURL)
		wsSend(t, conn, signal.TypeHello, signal.Hello{Version: signal.ProtocolVersion, ClientType: "cli", ClientOS: "darwin", ClientArch: "arm64", ClientApp: app})
		env := wsRead(t, conn)
		var w signal.Welcome
		if env.Type != signal.TypeWelcome {
			t.Fatalf("expected welcome, got %s", env.Type)
		}
		env.ParsePayload(&w)
		return w, w.SessionID
	}

	t.Run("CLI unchanged", func(t *testing.T) {
		w, _ := hello("")
		if w.ServerVersion != "1.2.3" {
			t.Fatalf("ServerVersion = %q", w.ServerVersion)
		}
	})
	t.Run("unknown value ignored", func(t *testing.T) {
		for _, bad := range []string{"Desktop", "ios-clip", "bogus", "desktop "} {
			if w, _ := hello(bad); w.ServerVersion != "1.2.3" {
				t.Fatalf("clientApp %q suppressed version: %q", bad, w.ServerVersion)
			}
		}
	})
	for _, app := range []string{"desktop", "ios", "android"} {
		t.Run("sender "+app, func(t *testing.T) {
			w, _ := hello(app)
			if w.ServerVersion != "" {
				t.Fatalf("ServerVersion = %q, want empty", w.ServerVersion)
			}
		})
	}
}

func TestClientApp_StoredOnSession(t *testing.T) {
	srv, _, wsURL := startResumeServer(t, Config{ConfigDir: t.TempDir(), Version: "1.2.3"})

	conn := wsConnect(t, wsURL)
	wsSend(t, conn, signal.TypeHello, signal.Hello{Version: signal.ProtocolVersion, ClientType: "cli", Resume: true, ClientApp: "ios"})
	env := wsRead(t, conn)
	var w signal.Welcome
	env.ParsePayload(&w)
	session := srv.sessions.Get(w.SessionID)
	if session == nil || session.SenderClientApp != "ios" || session.SenderClientType != "cli" {
		t.Fatalf("sender session = %+v", session)
	}

	recv := wsConnect(t, wsURL)
	wsSend(t, recv, signal.TypeJoin, signal.Join{Version: signal.ProtocolVersion, SessionID: w.SessionID, ClientType: "cli", ClientOS: "linux", ClientApp: "android"})
	renv := wsRead(t, recv)
	var rw signal.Welcome
	renv.ParsePayload(&rw)
	if renv.Type != signal.TypeWelcome || rw.ServerVersion != "" || session.ReceiverClientApp() != "android" {
		t.Fatalf("receiver: %s version=%q app=%q", renv.Type, rw.ServerVersion, session.ReceiverClientApp())
	}

	// A plain CLI receiver on a fresh session still gets a version and no app.
	s2, w2 := helloResume(t, wsURL)
	_ = s2
	r2 := wsConnect(t, wsURL)
	wsSend(t, r2, signal.TypeJoin, signal.Join{Version: signal.ProtocolVersion, SessionID: w2.SessionID, ClientType: "cli", ClientOS: "linux", ClientApp: "weird"})
	e2 := wsRead(t, r2)
	var rw2 signal.Welcome
	e2.ParsePayload(&rw2)
	if rw2.ServerVersion != "1.2.3" || srv.sessions.Get(w2.SessionID).ReceiverClientApp() != "" {
		t.Fatalf("plain receiver: version=%q app=%q", rw2.ServerVersion, srv.sessions.Get(w2.SessionID).ReceiverClientApp())
	}
}

func TestClientApp_ResumeKeepsAppAndSuppressesVersion(t *testing.T) {
	srv, _, wsURL := startResumeServer(t, Config{ConfigDir: t.TempDir(), Version: "1.2.3"})
	conn := wsConnect(t, wsURL)
	wsSend(t, conn, signal.TypeHello, signal.Hello{Version: signal.ProtocolVersion, ClientType: "cli", Resume: true, ClientApp: "desktop"})
	env := wsRead(t, conn)
	var w signal.Welcome
	env.ParsePayload(&w)
	conn.Close(1001, "")
	waitFor(t, "detach", func() bool {
		s := srv.sessions.Get(w.SessionID)
		return s != nil && s.Sender() == nil
	})

	c2 := wsConnect(t, wsURL)
	wsSend(t, c2, signal.TypeResume, signal.Resume{Version: signal.ProtocolVersion, SessionID: w.SessionID, Token: w.ResumeToken, ClientType: "cli", ClientOS: "darwin", ClientApp: "desktop"})
	renv := wsRead(t, c2)
	var rw signal.Welcome
	renv.ParsePayload(&rw)
	if renv.Type != signal.TypeWelcome || !rw.Resumed || rw.ServerVersion != "" {
		t.Fatalf("resume welcome: %s %+v", renv.Type, rw)
	}
	if got := srv.sessions.Get(w.SessionID).SenderClientApp; got != "desktop" {
		t.Fatalf("SenderClientApp = %q", got)
	}
}
