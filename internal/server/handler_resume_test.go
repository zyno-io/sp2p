// SPDX-License-Identifier: MIT

package server

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"
	"github.com/zyno-io/sp2p/internal/signal"
)

func startResumeServer(t *testing.T, cfg Config) (*Server, *httptest.Server, string) {
	t.Helper()
	t.Setenv(resumeKeyEnv, "")
	cfg.Addr, cfg.BaseURL = ":0", "http://localhost"
	srv, err := New(cfg)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(func() {
		srv.sessions.Stop()
		ts.Close()
	})
	return srv, ts, "ws" + strings.TrimPrefix(ts.URL, "http") + "/ws"
}

func helloResume(t *testing.T, wsURL string) (*websocket.Conn, signal.Welcome) {
	t.Helper()
	conn := wsConnect(t, wsURL)
	wsSend(t, conn, signal.TypeHello, signal.Hello{Version: signal.ProtocolVersion, Resume: true})
	env := wsRead(t, conn)
	if env.Type != signal.TypeWelcome {
		t.Fatalf("expected welcome, got %s", env.Type)
	}
	var w signal.Welcome
	env.ParsePayload(&w)
	return conn, w
}

func readError(t *testing.T, conn *websocket.Conn) signal.Error {
	t.Helper()
	env := wsRead(t, conn)
	if env.Type != signal.TypeError {
		t.Fatalf("expected error, got %s", env.Type)
	}
	var e signal.Error
	env.ParsePayload(&e)
	return e
}

func sendResume(t *testing.T, wsURL, id, token string) *websocket.Conn {
	t.Helper()
	conn := wsConnect(t, wsURL)
	wsSend(t, conn, signal.TypeResume, signal.Resume{Version: signal.ProtocolVersion, SessionID: id, Token: token})
	return conn
}

func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	// Generous: a stalled websocket close handshake takes 5s to give up.
	deadline := time.Now().Add(15 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func hasFeature(w signal.Welcome, f string) bool {
	for _, x := range w.Features {
		if x == f {
			return true
		}
	}
	return false
}

func TestResumeFlow_DetachResumeRelay(t *testing.T) {
	srv, _, wsURL := startResumeServer(t, Config{ConfigDir: t.TempDir()})
	sender, w := helloResume(t, wsURL)
	if w.ResumeToken == "" || w.LinkExpiresAt == 0 || !hasFeature(w, signal.FeatureResume) || !hasFeature(w, signal.FeaturePing) {
		t.Fatalf("welcome missing resume fields: %+v", w)
	}

	sender.Close(websocket.StatusGoingAway, "")
	waitFor(t, "detach", func() bool {
		s := srv.sessions.Get(w.SessionID)
		return s != nil && s.Sender() == nil
	})

	r0 := wsConnect(t, wsURL)
	wsSend(t, r0, signal.TypeJoin, signal.Join{Version: signal.ProtocolVersion, SessionID: w.SessionID})
	if e := readError(t, r0); e.Code != signal.ErrCodeSenderReconnecting || e.RetryAfterMs != 4000 {
		t.Fatalf("got %+v", e)
	}

	sender2 := sendResume(t, wsURL, w.SessionID, w.ResumeToken)
	env := wsRead(t, sender2)
	var w2 signal.Welcome
	env.ParsePayload(&w2)
	if env.Type != signal.TypeWelcome || !w2.Resumed || w2.SessionID != w.SessionID || w2.ResumeToken == "" || w2.LinkExpiresAt != w.LinkExpiresAt {
		t.Fatalf("bad resume welcome: %s %+v", env.Type, w2)
	}

	recv := wsConnect(t, wsURL)
	wsSend(t, recv, signal.TypeJoin, signal.Join{Version: signal.ProtocolVersion, SessionID: w.SessionID})
	var rw signal.Welcome
	renv := wsRead(t, recv)
	renv.ParsePayload(&rw)
	if renv.Type != signal.TypeWelcome || !rw.PeerResumable {
		t.Fatalf("receiver welcome: %s %+v", renv.Type, rw)
	}
	if pj := wsRead(t, sender2); pj.Type != signal.TypePeerJoined {
		t.Fatalf("expected peer-joined, got %s", pj.Type)
	}

	wsSend(t, sender2, signal.TypeOffer, signal.SDP{SDP: "o", Type: "offer"})
	if got := wsRead(t, recv); got.Type != signal.TypeOffer {
		t.Fatalf("receiver got %s", got.Type)
	}
	wsSend(t, recv, signal.TypeAnswer, signal.SDP{SDP: "a", Type: "answer"})
	if got := wsRead(t, sender2); got.Type != signal.TypeAnswer {
		t.Fatalf("sender got %s", got.Type)
	}
}

func TestResumeFlow_Supersede(t *testing.T) {
	srv, _, wsURL := startResumeServer(t, Config{ConfigDir: t.TempDir()})
	old, w := helloResume(t, wsURL)

	nw := sendResume(t, wsURL, w.SessionID, w.ResumeToken)
	if env := wsRead(t, nw); env.Type != signal.TypeWelcome {
		t.Fatalf("expected welcome, got %s", env.Type)
	}

	// The old socket is closed with "superseded".
	ctx, cancel := context5s()
	defer cancel()
	_, _, err := old.Read(ctx)
	if websocket.CloseStatus(err) != websocket.StatusPolicyViolation || !strings.Contains(err.Error(), "superseded") {
		t.Fatalf("old socket: %v", err)
	}

	// Its teardown must not remove or detach the session.
	waitFor(t, "old socket teardown", func() bool { return srv.signalHandler.teardowns.Load() >= 1 })
	s := srv.sessions.Get(w.SessionID)
	if s == nil || s.Sender() == nil {
		t.Fatal("session lost after supersede")
	}
	recv := wsConnect(t, wsURL)
	wsSend(t, recv, signal.TypeJoin, signal.Join{Version: signal.ProtocolVersion, SessionID: w.SessionID})
	if env := wsRead(t, recv); env.Type != signal.TypeWelcome {
		t.Fatalf("receiver join: %s", env.Type)
	}
	if env := wsRead(t, nw); env.Type != signal.TypePeerJoined {
		t.Fatalf("new sender got %s", env.Type)
	}
}

func TestResumeFlow_ServerRestart(t *testing.T) {
	dir := t.TempDir()
	_, tsA, wsA := startResumeServer(t, Config{ConfigDir: dir})
	sender, w := helloResume(t, wsA)
	_ = sender
	tsA.CloseClientConnections()
	tsA.Close()

	srvB, tsB, wsB := startResumeServer(t, Config{ConfigDir: dir})
	if srvB.sessions.Get(w.SessionID) != nil {
		t.Fatal("new server should not know the session")
	}
	s2 := sendResume(t, wsB, w.SessionID, w.ResumeToken)
	env := wsRead(t, s2)
	var w2 signal.Welcome
	env.ParsePayload(&w2)
	if env.Type != signal.TypeWelcome || !w2.Resumed || w2.SessionID != w.SessionID {
		t.Fatalf("restart resume: %s %+v", env.Type, w2)
	}

	wsSend(t, s2, signal.TypeFileInfo, signal.FileInfo{Data: "meta"})
	waitFor(t, "file-info", func() bool {
		resp, err := http.Get(tsB.URL + "/api/file-info/" + w.SessionID)
		if err != nil {
			return false
		}
		defer resp.Body.Close()
		return resp.StatusCode == http.StatusOK
	})
}

func TestResumeFlow_CloseCancel(t *testing.T) {
	srv, ts, wsURL := startResumeServer(t, Config{ConfigDir: t.TempDir()})
	sender, w := helloResume(t, wsURL)
	wsSend(t, sender, signal.TypeFileInfo, signal.FileInfo{Data: "meta"})
	fiURL := ts.URL + "/api/file-info/" + w.SessionID
	waitFor(t, "file-info stored", func() bool {
		resp, err := http.Get(fiURL)
		if err != nil {
			return false
		}
		defer resp.Body.Close()
		return resp.StatusCode == http.StatusOK
	})

	wsSend(t, sender, signal.TypeClose, signal.Close{Reason: signal.CloseReasonCancel})
	waitFor(t, "link close", func() bool { return srv.sessions.Get(w.SessionID) == nil })
	resp, err := http.Get(fiURL)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("file-info status %d", resp.StatusCode)
	}

	recv := wsConnect(t, wsURL)
	wsSend(t, recv, signal.TypeJoin, signal.Join{Version: signal.ProtocolVersion, SessionID: w.SessionID})
	if e := readError(t, recv); e.Code != signal.ErrCodeSessionNotFound {
		t.Fatalf("join after close: %+v", e)
	}
	r := sendResume(t, wsURL, w.SessionID, w.ResumeToken)
	if e := readError(t, r); e.Code != signal.ErrCodeLinkClosed {
		t.Fatalf("resume after close: %+v", e)
	}
}

func TestResumeFlow_OldClientCompatibility(t *testing.T) {
	srv, _, wsURL := startResumeServer(t, Config{ConfigDir: t.TempDir()})
	sender := wsConnect(t, wsURL)
	wsSend(t, sender, signal.TypeHello, signal.Hello{Version: signal.ProtocolVersion})
	env := wsRead(t, sender)
	var w signal.Welcome
	env.ParsePayload(&w)
	if w.ResumeToken != "" || w.LinkExpiresAt != 0 {
		t.Fatalf("old client got resume fields: %+v", w)
	}
	sender.Close(websocket.StatusGoingAway, "")
	waitFor(t, "removal", func() bool { return srv.sessions.Get(w.SessionID) == nil })

	recv := wsConnect(t, wsURL)
	wsSend(t, recv, signal.TypeJoin, signal.Join{Version: signal.ProtocolVersion, SessionID: w.SessionID})
	if e := readError(t, recv); e.Code != signal.ErrCodeSessionNotFound {
		t.Fatalf("got %+v", e)
	}
}

func TestResumeFlow_PingPong(t *testing.T) {
	_, _, wsURL := startResumeServer(t, Config{ConfigDir: t.TempDir()})
	sender, w := helloResume(t, wsURL)
	recv := wsConnect(t, wsURL)
	wsSend(t, recv, signal.TypeJoin, signal.Join{Version: signal.ProtocolVersion, SessionID: w.SessionID})
	wsRead(t, recv) // welcome
	wsRead(t, sender)

	wsSend(t, sender, signal.TypePing, struct{}{})
	if env := wsRead(t, sender); env.Type != signal.TypePong {
		t.Fatalf("expected pong, got %s", env.Type)
	}
	wsSend(t, recv, signal.TypePing, struct{}{})
	if env := wsRead(t, recv); env.Type != signal.TypePong {
		t.Fatalf("expected pong, got %s", env.Type)
	}
	// A marker message proves no ping/pong was relayed ahead of it.
	wsSend(t, sender, signal.TypePing, struct{}{})
	wsSend(t, sender, signal.TypeOffer, signal.SDP{SDP: "o", Type: "offer"})
	if env := wsRead(t, sender); env.Type != signal.TypePong {
		t.Fatalf("expected pong, got %s", env.Type)
	}
	if env := wsRead(t, recv); env.Type != signal.TypeOffer {
		t.Fatalf("receiver saw %s before the marker", env.Type)
	}
}

func TestResumeFlow_CloseFromReceiverIgnored(t *testing.T) {
	srv, _, wsURL := startResumeServer(t, Config{ConfigDir: t.TempDir()})
	sender, w := helloResume(t, wsURL)
	recv := wsConnect(t, wsURL)
	wsSend(t, recv, signal.TypeJoin, signal.Join{Version: signal.ProtocolVersion, SessionID: w.SessionID})
	wsRead(t, recv)
	wsRead(t, sender)
	wsSend(t, recv, signal.TypeClose, signal.Close{Reason: signal.CloseReasonCancel})
	wsSend(t, recv, signal.TypeOffer, signal.SDP{SDP: "o", Type: "offer"})
	if env := wsRead(t, sender); env.Type != signal.TypeOffer {
		t.Fatalf("sender saw %s", env.Type)
	}
	if srv.sessions.Get(w.SessionID) == nil {
		t.Fatal("receiver close tore down the link")
	}
}

func TestResumeFlow_DisabledRejects(t *testing.T) {
	sm := NewSessionManager(0, 0)
	defer sm.Stop()
	stats := NewStatsTracker("")
	defer stats.Stop()
	h := NewSignalHandler(sm, "test", "", nil, nil, nil, nil, nil, false, stats)
	ts := httptest.NewServer(h)
	defer ts.Close()
	wsURL := "ws" + strings.TrimPrefix(ts.URL, "http")

	// A resume-capable hello gets no token and a non-resumable session.
	sender := wsConnect(t, wsURL)
	wsSend(t, sender, signal.TypeHello, signal.Hello{Version: signal.ProtocolVersion, Resume: true})
	var w signal.Welcome
	env := wsRead(t, sender)
	env.ParsePayload(&w)
	if w.ResumeToken != "" || hasFeature(w, signal.FeatureResume) || !hasFeature(w, signal.FeaturePing) {
		t.Fatalf("disabled welcome: %+v", w)
	}
	if s := sm.Get(w.SessionID); s == nil || s.Resumable {
		t.Fatal("session must not be resumable")
	}

	r := sendResume(t, wsURL, w.SessionID, "whatever")
	if e := readError(t, r); e.Code != signal.ErrCodeResumeRejected {
		t.Fatalf("got %+v", e)
	}
}

func TestResumeFlow_ForgedTokens(t *testing.T) {
	dir := t.TempDir()
	srv, _, wsURL := startResumeServer(t, Config{ConfigDir: dir})
	_, w := helloResume(t, wsURL)
	s := srv.sessions.Get(w.SessionID)

	forged := testKeys(5).mint(w.SessionID, s.Nonce, s.ExpiresAt)
	if e := readError(t, sendResume(t, wsURL, w.SessionID, forged)); e.Code != signal.ErrCodeResumeRejected {
		t.Fatalf("forged: %+v", e)
	}
	if e := readError(t, sendResume(t, wsURL, w.SessionID, "garbage")); e.Code != signal.ErrCodeResumeRejected {
		t.Fatalf("garbage: %+v", e)
	}

	// Valid MAC, but for another id than the one claimed.
	keys, err := loadResumeKeys(dir)
	if err != nil {
		t.Fatal(err)
	}
	other := keys.mint("abcd2345", s.Nonce, s.ExpiresAt)
	if e := readError(t, sendResume(t, wsURL, w.SessionID, other)); e.Code != signal.ErrCodeResumeRejected {
		t.Fatalf("other id: %+v", e)
	}

	// Valid token, expired.
	expired := keys.mint(w.SessionID, s.Nonce, time.Now().Add(-time.Minute))
	if e := readError(t, sendResume(t, wsURL, w.SessionID, expired)); e.Code != signal.ErrCodeLinkExpired {
		t.Fatalf("expired: %+v", e)
	}

	// Valid token for a different nonce hits an existing session: id taken.
	n := s.Nonce
	n[0] ^= 1
	wrongNonce := keys.mint(w.SessionID, n, s.ExpiresAt)
	if e := readError(t, sendResume(t, wsURL, w.SessionID, wrongNonce)); e.Code != signal.ErrCodeSessionIDTaken {
		t.Fatalf("wrong nonce: %+v", e)
	}
}

func TestResumeFlow_ReceiverRetryHintAfterRestart(t *testing.T) {
	_, _, wsURL := startResumeServer(t, Config{ConfigDir: t.TempDir()})
	recv := wsConnect(t, wsURL)
	wsSend(t, recv, signal.TypeJoin, signal.Join{Version: signal.ProtocolVersion, SessionID: "abcd2345"})
	if e := readError(t, recv); e.Code != signal.ErrCodeSessionNotFound || e.RetryAfterMs != 5000 {
		t.Fatalf("got %+v", e)
	}
}

// A link its sender closed will not come back, so its receivers get no
// retry hint even just after a restart.
func TestResumeFlow_NoRetryHintForClosedLink(t *testing.T) {
	_, _, wsURL := startResumeServer(t, Config{ConfigDir: t.TempDir()})
	sender, w := helloResume(t, wsURL)
	wsSend(t, sender, signal.TypeClose, signal.Close{Reason: signal.CloseReasonCancel})
	deadline := time.Now().Add(5 * time.Second)
	for {
		recv := wsConnect(t, wsURL)
		wsSend(t, recv, signal.TypeJoin, signal.Join{Version: signal.ProtocolVersion, SessionID: w.SessionID})
		e := readError(t, recv)
		if e.Code == signal.ErrCodeSessionNotFound && e.RetryAfterMs == 0 {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("closed link still hinted: %+v", e)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func TestConfig_ResumeBounds(t *testing.T) {
	for _, cfg := range []Config{
		{LinkTTL: -time.Second}, {LinkTTL: 8 * 24 * time.Hour},
		{SenderGrace: -time.Second}, {SenderGrace: 2 * time.Hour},
	} {
		cfg.Addr, cfg.BaseURL = ":0", "http://localhost"
		if _, err := New(cfg); err == nil {
			t.Fatalf("expected error for %+v", cfg)
		}
	}
}

func TestShutdown_BoundedByContextAndDrains(t *testing.T) {
	srv, ts, wsURL := startResumeServer(t, Config{ConfigDir: t.TempDir()})
	for i := 0; i < 3; i++ {
		// Stop reading after the welcome so the close handshake stalls.
		helloResume(t, wsURL)
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	start := time.Now()
	srv.Shutdown(ctx)
	if d := time.Since(start); d > 2*time.Second {
		t.Fatalf("Shutdown took %v", d)
	}
	resp, err := http.Get(ts.URL + "/ws")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("ws during drain: %d", resp.StatusCode)
	}
}

func TestStaleReceiverTeardownKeepsResumedSession(t *testing.T) {
	srv, _, wsURL := startResumeServer(t, Config{ConfigDir: t.TempDir()})
	sender, w := helloResume(t, wsURL)
	recv := wsConnect(t, wsURL) // never reads again: its close handshake stalls
	wsSend(t, recv, signal.TypeJoin, signal.Join{Version: signal.ProtocolVersion, SessionID: w.SessionID})
	wsRead(t, recv)
	wsRead(t, sender)

	sender.CloseNow()
	waitFor(t, "session removal", func() bool { return srv.sessions.Get(w.SessionID) == nil })
	s2 := sendResume(t, wsURL, w.SessionID, w.ResumeToken)
	if env := wsRead(t, s2); env.Type != signal.TypeWelcome {
		t.Fatalf("resume: %s", env.Type)
	}
	// Both old teardowns (sender, then the stalled receiver) must finish.
	waitFor(t, "receiver teardown", func() bool { return srv.signalHandler.teardowns.Load() >= 2 })
	if srv.sessions.Get(w.SessionID) == nil {
		t.Fatal("stale receiver teardown removed the resumed session")
	}
	wsSend(t, s2, signal.TypePing, struct{}{})
	if env := wsRead(t, s2); env.Type != signal.TypePong {
		t.Fatalf("resumed sender socket lost: %s", env.Type)
	}
}

func TestCloseLink_NotifiesReceiver(t *testing.T) {
	_, _, wsURL := startResumeServer(t, Config{ConfigDir: t.TempDir()})
	sender, w := helloResume(t, wsURL)
	recv := wsConnect(t, wsURL)
	wsSend(t, recv, signal.TypeJoin, signal.Join{Version: signal.ProtocolVersion, SessionID: w.SessionID})
	wsRead(t, recv)
	wsRead(t, sender)
	wsSend(t, sender, signal.TypeClose, signal.Close{Reason: signal.CloseReasonDone})
	if env := wsRead(t, recv); env.Type != signal.TypePeerLeft {
		t.Fatalf("receiver got %s, want peer-left", env.Type)
	}
}

func TestFileInfo_RateLimited(t *testing.T) {
	_, ts, _ := startResumeServer(t, Config{ConfigDir: t.TempDir()})
	var last int
	for i := 0; i < 125; i++ {
		resp, err := http.Get(ts.URL + "/api/file-info/abcd2345")
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		last = resp.StatusCode
		if i < 120 && last == http.StatusTooManyRequests {
			t.Fatalf("limited early at request %d", i)
		}
	}
	if last != http.StatusTooManyRequests {
		t.Fatalf("status after limit: %d", last)
	}
}

// After a transfer the receiver usually leaves signaling before the sender
// sends close{done}. The sender's socket must stay open so the done still
// closes the link for good.
func TestResumeFlow_DoneAfterReceiverLeft(t *testing.T) {
	srv, _, wsURL := startResumeServer(t, Config{ConfigDir: t.TempDir()})
	sender, w := helloResume(t, wsURL)
	recv := wsConnect(t, wsURL)
	wsSend(t, recv, signal.TypeJoin, signal.Join{Version: signal.ProtocolVersion, SessionID: w.SessionID})
	if env := wsRead(t, recv); env.Type != signal.TypeWelcome {
		t.Fatalf("receiver: %s", env.Type)
	}
	if env := wsRead(t, sender); env.Type != signal.TypePeerJoined {
		t.Fatalf("sender: %s", env.Type)
	}
	recv.Close(websocket.StatusNormalClosure, "")
	if env := wsRead(t, sender); env.Type != signal.TypePeerLeft {
		t.Fatalf("sender after receiver left: %s", env.Type)
	}
	waitFor(t, "session unregistered", func() bool { return srv.sessions.Get(w.SessionID) == nil })

	wsSend(t, sender, signal.TypeClose, signal.Close{Reason: signal.CloseReasonDone})
	waitFor(t, "tombstone", func() bool {
		srv.sessions.mu.RLock()
		defer srv.sessions.mu.RUnlock()
		_, ok := srv.sessions.tombstones[w.SessionID]
		return ok
	})
	r := sendResume(t, wsURL, w.SessionID, w.ResumeToken)
	if e := readError(t, r); e.Code != signal.ErrCodeLinkClosed {
		t.Fatalf("resume after done: %+v", e)
	}
}

// resumeWithRetry resumes on a new socket, retrying session_busy (the old
// session may not be torn down yet) for a bounded time.
func resumeWithRetry(t *testing.T, wsURL, id, token string) (*websocket.Conn, signal.Welcome) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for {
		conn := sendResume(t, wsURL, id, token)
		env := wsRead(t, conn)
		if env.Type == signal.TypeWelcome {
			var w signal.Welcome
			env.ParsePayload(&w)
			return conn, w
		}
		var e signal.Error
		env.ParsePayload(&e)
		if env.Type != signal.TypeError || e.Code != signal.ErrCodeSessionBusy || time.Now().After(deadline) {
			t.Fatalf("resume: %s %+v", env.Type, e)
		}
		conn.CloseNow()
		time.Sleep(50 * time.Millisecond)
	}
}

func joinReceiver(t *testing.T, wsURL, id string) *websocket.Conn {
	t.Helper()
	recv := wsConnect(t, wsURL)
	wsSend(t, recv, signal.TypeJoin, signal.Join{Version: signal.ProtocolVersion, SessionID: id})
	if env := wsRead(t, recv); env.Type != signal.TypeWelcome {
		t.Fatalf("receiver join: %s", env.Type)
	}
	return recv
}

// A paired sender whose socket drops can reclaim the same link and admit a
// new receiver (the browser sender's re-arm after a failed pairing).
func TestRearm_AfterSenderDropsPairedSession(t *testing.T) {
	_, _, wsURL := startResumeServer(t, Config{ConfigDir: t.TempDir()})
	sender, w := helloResume(t, wsURL)
	recv := joinReceiver(t, wsURL, w.SessionID)
	if env := wsRead(t, sender); env.Type != signal.TypePeerJoined {
		t.Fatalf("sender: %s", env.Type)
	}

	sender.Close(websocket.StatusGoingAway, "")
	if env := wsRead(t, recv); env.Type != signal.TypePeerLeft {
		t.Fatalf("receiver: %s, want peer-left", env.Type)
	}

	sender2, w2 := resumeWithRetry(t, wsURL, w.SessionID, w.ResumeToken)
	if !w2.Resumed || w2.SessionID != w.SessionID {
		t.Fatalf("resume welcome: %+v", w2)
	}
	joinReceiver(t, wsURL, w.SessionID)
	if env := wsRead(t, sender2); env.Type != signal.TypePeerJoined {
		t.Fatalf("sender2: %s, want peer-joined", env.Type)
	}
}

// A receiver that leaves a paired session leaves the sender's socket open;
// the sender may resume on a new socket while the old one lingers, and the
// stale socket's later done-close must not end the re-armed link.
func TestRearm_AfterReceiverLeavesPairedSession(t *testing.T) {
	srv, _, wsURL := startResumeServer(t, Config{ConfigDir: t.TempDir()})
	oldSender, w := helloResume(t, wsURL)
	recv := joinReceiver(t, wsURL, w.SessionID)
	if env := wsRead(t, oldSender); env.Type != signal.TypePeerJoined {
		t.Fatalf("sender: %s", env.Type)
	}

	recv.Close(websocket.StatusNormalClosure, "")
	if env := wsRead(t, oldSender); env.Type != signal.TypePeerLeft {
		t.Fatalf("sender: %s, want peer-left", env.Type)
	}

	newSender, w2 := resumeWithRetry(t, wsURL, w.SessionID, w.ResumeToken)
	if !w2.Resumed || w2.SessionID != w.SessionID {
		t.Fatalf("resume welcome: %+v", w2)
	}
	recv2 := joinReceiver(t, wsURL, w.SessionID)
	if env := wsRead(t, newSender); env.Type != signal.TypePeerJoined {
		t.Fatalf("new sender: %s, want peer-joined", env.Type)
	}

	// The superseded socket claims done and goes away.
	before := srv.signalHandler.teardowns.Load()
	wsSend(t, oldSender, signal.TypeClose, signal.Close{Reason: signal.CloseReasonDone})
	oldSender.CloseNow()
	waitFor(t, "old sender teardown", func() bool { return srv.signalHandler.teardowns.Load() > before })

	if srv.sessions.IsClosed(w.SessionID) {
		t.Fatal("stale done-close tombstoned the re-armed link")
	}
	if srv.sessions.Get(w.SessionID) == nil {
		t.Fatal("stale sender removed the re-armed session")
	}
	// Still paired: signaling flows between the new pair.
	wsSend(t, newSender, signal.TypeOffer, signal.SDP{SDP: "o", Type: "offer"})
	if got := wsRead(t, recv2); got.Type != signal.TypeOffer {
		t.Fatalf("receiver got %s", got.Type)
	}
}
