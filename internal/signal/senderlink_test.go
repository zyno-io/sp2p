// SPDX-License-Identifier: MIT

package signal

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/coder/websocket"
)

// scriptedServer accepts WebSocket connections and hands each to handle,
// numbered from 0.
type scriptedServer struct {
	URL   string
	srv   *httptest.Server
	count atomic.Int32
	// reject, if set before the first connection, makes the server answer
	// connection n with HTTP 503 instead of upgrading it (a dial failure).
	reject func(n int) bool
}

func newScriptedServer(t *testing.T, handle func(t *testing.T, n int, c *websocket.Conn)) *scriptedServer {
	t.Helper()
	s := &scriptedServer{}
	var wg sync.WaitGroup
	s.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := int(s.count.Add(1)) - 1
		if s.reject != nil && s.reject(n) {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		c, err := websocket.Accept(w, r, nil)
		if err != nil {
			return
		}
		wg.Add(1)
		defer wg.Done()
		handle(t, n, c)
	}))
	t.Cleanup(func() {
		s.srv.CloseClientConnections()
		s.srv.Close()
		wg.Wait()
	})
	s.URL = "ws" + strings.TrimPrefix(s.srv.URL, "http")
	return s
}

func srvRead(t *testing.T, c *websocket.Conn) (*Envelope, error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_, data, err := c.Read(ctx)
	if err != nil {
		return nil, err
	}
	var env Envelope
	if err := json.Unmarshal(data, &env); err != nil {
		t.Errorf("bad envelope: %v", err)
	}
	return &env, nil
}

func srvWrite(t *testing.T, c *websocket.Conn, typ string, payload any) {
	t.Helper()
	env, _ := NewEnvelope(typ, payload)
	data, _ := json.Marshal(env)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := c.Write(ctx, websocket.MessageText, data); err != nil {
		t.Logf("server write: %v", err)
	}
}

// waitClosed blocks until the peer closes the connection.
func waitClosed(c *websocket.Conn) {
	for {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		_, _, err := c.Read(ctx)
		cancel()
		if err != nil {
			return
		}
	}
}

func shrinkTimers(t *testing.T) {
	t.Helper()
	oldBase, oldMax := reconnectBase, reconnectMax
	reconnectBase, reconnectMax = 5*time.Millisecond, 20*time.Millisecond
	t.Cleanup(func() { reconnectBase, reconnectMax = oldBase, oldMax })
}

type stateLog struct {
	mu     sync.Mutex
	states []string
}

func (s *stateLog) add(v string) {
	s.mu.Lock()
	s.states = append(s.states, v)
	s.mu.Unlock()
}

func (s *stateLog) get() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.states...)
}

func testHello() Hello {
	return Hello{Version: ProtocolVersion, ClientType: ClientTypeCLI}
}

func welcomeWith(token string, resumed bool) Welcome {
	w := Welcome{SessionID: "sess-1", ResumeToken: token, Resumed: resumed}
	if token != "" {
		w.ServerTime = time.Now().Unix()
		w.LinkExpiresAt = w.ServerTime + 3600
	}
	return w
}

func TestSenderLink_ResumeAfterSocketClose(t *testing.T) {
	shrinkTimers(t)
	fileInfos := make(chan int, 4)
	srv := newScriptedServer(t, func(t *testing.T, n int, c *websocket.Conn) {
		defer c.CloseNow()
		env, err := srvRead(t, c)
		if err != nil {
			return
		}
		switch n {
		case 0:
			var h Hello
			env.ParsePayload(&h)
			if env.Type != TypeHello || !h.Resume {
				t.Errorf("first message = %s resume=%v", env.Type, h.Resume)
			}
			srvWrite(t, c, TypeWelcome, welcomeWith("tok-1", false))
		default:
			var r Resume
			env.ParsePayload(&r)
			if env.Type != TypeResume || r.SessionID != "sess-1" || r.Token != "tok-1" || r.ClientType != ClientTypeCLI {
				t.Errorf("resume = %s %+v", env.Type, r)
			}
			w := welcomeWith("tok-2", true)
			w.ICEServers = []ICEServer{{URLs: []string{"stun:fresh.example:3478"}}}
			w.TURNAvailable = true
			srvWrite(t, c, TypeWelcome, w)
		}
		for {
			env, err := srvRead(t, c)
			if err != nil {
				return
			}
			if env.Type == TypeFileInfo {
				fileInfos <- n
				if n > 0 {
					srvWrite(t, c, TypePeerJoined, PeerJoined{ClientType: ClientTypeBrowser})
				}
			}
		}
	})

	var states stateLog
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	link, w, err := OpenSenderLink(ctx, srv.URL, testHello(), states.add)
	if err != nil {
		t.Fatal(err)
	}
	defer link.Close()
	if w.SessionID != "sess-1" || w.ResumeToken != "tok-1" {
		t.Fatalf("welcome = %+v", w)
	}
	if err := link.SetFileInfo(ctx, FileInfo{Data: "abc"}); err != nil {
		t.Fatal(err)
	}
	if n := <-fileInfos; n != 0 {
		t.Fatalf("file-info on conn %d", n)
	}

	link.Client().Close() // force the socket to drop

	c, pj, err := link.WaitForPeer(ctx)
	if err != nil {
		t.Fatalf("WaitForPeer: %v", err)
	}
	if pj.ClientType != ClientTypeBrowser {
		t.Errorf("peer type %q", pj.ClientType)
	}
	if c != link.Client() {
		t.Error("returned client is not the current client")
	}
	if n := <-fileInfos; n != 1 {
		t.Errorf("file-info re-sent on conn %d, want 1", n)
	}
	got := states.get()
	if len(got) != 2 || got[0] != "reconnecting" || got[1] != "reconnected" {
		t.Errorf("states = %v", got)
	}
	if lw := link.Welcome(); !lw.Resumed || !lw.TURNAvailable || len(lw.ICEServers) != 1 {
		t.Errorf("Welcome() = %+v, want the resume welcome", lw)
	}
	link.mu.Lock()
	stable := link.stable
	link.mu.Unlock()
	if stable {
		t.Error("a fresh resume must not count as stable until it stays up")
	}
}

func TestSenderLink_TerminalErrorStopsLoop(t *testing.T) {
	shrinkTimers(t)
	for _, code := range []string{ErrCodeResumeRejected, ErrCodeLinkExpired, ErrCodeLinkClosed, ErrCodeSessionIDTaken} {
		t.Run(code, func(t *testing.T) {
			srv := newScriptedServer(t, func(t *testing.T, n int, c *websocket.Conn) {
				defer c.CloseNow()
				if _, err := srvRead(t, c); err != nil {
					return
				}
				if n == 0 {
					srvWrite(t, c, TypeWelcome, welcomeWith("tok", false))
					waitClosed(c)
					return
				}
				srvWrite(t, c, TypeError, Error{Code: code, Message: "nope"})
			})
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			link, _, err := OpenSenderLink(ctx, srv.URL, testHello(), nil)
			if err != nil {
				t.Fatal(err)
			}
			defer link.Close()
			link.Client().Close()
			_, _, err = link.WaitForPeer(ctx)
			var se *ServerError
			if !errors.As(err, &se) || se.Code != code {
				t.Fatalf("err = %v, want ServerError %s", err, code)
			}
			if got := srv.count.Load(); got != 2 {
				t.Errorf("connections = %d, want 2 (no retries)", got)
			}
		})
	}
}

func TestSenderLink_RetryableErrorsAndDialFailuresRetry(t *testing.T) {
	shrinkTimers(t)
	srv := newScriptedServer(t, func(t *testing.T, n int, c *websocket.Conn) {
		defer c.CloseNow()
		env, err := srvRead(t, c)
		if err != nil {
			return
		}
		switch {
		case n == 0:
			srvWrite(t, c, TypeWelcome, welcomeWith("tok", false))
			waitClosed(c)
			return
		case n == 1:
			srvWrite(t, c, TypeError, Error{Code: errCodeServerBusy, Message: "busy"})
			return
		case n == 2:
			srvWrite(t, c, TypeError, Error{Code: ErrCodeSessionBusy, Message: "busy", RetryAfterMs: 10})
			return
		case n == 3:
			c.CloseNow() // connection lost before any reply
			return
		}
		_ = env
		srvWrite(t, c, TypeWelcome, welcomeWith("tok", true))
		srvWrite(t, c, TypePeerJoined, PeerJoined{})
		waitClosed(c)
	})
	srv.reject = func(n int) bool { return n == 4 } // a real dial failure
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	link, _, err := OpenSenderLink(ctx, srv.URL, testHello(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer link.Close()
	link.Client().Close()
	if _, _, err := link.WaitForPeer(ctx); err != nil {
		t.Fatalf("WaitForPeer: %v", err)
	}
	if got := srv.count.Load(); got != 6 {
		t.Errorf("connections = %d, want 6", got)
	}
}

func TestSenderLink_ExpiredLink(t *testing.T) {
	shrinkTimers(t)
	srv := newScriptedServer(t, func(t *testing.T, n int, c *websocket.Conn) {
		defer c.CloseNow()
		if _, err := srvRead(t, c); err != nil {
			return
		}
		if n == 0 {
			w := welcomeWith("tok", false)
			w.LinkExpiresAt = time.Now().Add(-time.Second).Unix()
			srvWrite(t, c, TypeWelcome, w)
			waitClosed(c)
			return
		}
		srvWrite(t, c, TypeError, Error{Code: ErrCodeRateLimited, Message: "slow down"})
	})
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	link, _, err := OpenSenderLink(ctx, srv.URL, testHello(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer link.Close()
	link.Client().Close()
	if _, _, err := link.WaitForPeer(ctx); !errors.Is(err, ErrLinkExpired) {
		t.Fatalf("err = %v, want ErrLinkExpired", err)
	}
}

func TestSenderLink_OldServerReturnsConnectionLost(t *testing.T) {
	srv := newScriptedServer(t, func(t *testing.T, n int, c *websocket.Conn) {
		defer c.CloseNow()
		if _, err := srvRead(t, c); err != nil {
			return
		}
		srvWrite(t, c, TypeWelcome, welcomeWith("", false))
		c.Close(websocket.StatusGoingAway, "")
	})
	var states stateLog
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	link, w, err := OpenSenderLink(ctx, srv.URL, testHello(), states.add)
	if err != nil {
		t.Fatal(err)
	}
	defer link.Close()
	if w.ResumeToken != "" {
		t.Fatal("unexpected token")
	}
	_, _, err = link.WaitForPeer(ctx)
	if err == nil || err.Error() != "signaling connection lost" {
		t.Fatalf("err = %v", err)
	}
	if got := states.get(); len(got) != 0 {
		t.Errorf("states = %v", got)
	}
	link.CloseDone(ctx) // no-op, must not panic
	if got := srv.count.Load(); got != 1 {
		t.Errorf("connections = %d, want 1", got)
	}
}

func TestSenderLink_WatchdogForcesReconnect(t *testing.T) {
	shrinkTimers(t)
	oldI, oldT := watchdogInterval, watchdogTimeout
	watchdogInterval, watchdogTimeout = 20*time.Millisecond, 100*time.Millisecond
	t.Cleanup(func() { watchdogInterval, watchdogTimeout = oldI, oldT })

	srv := newScriptedServer(t, func(t *testing.T, n int, c *websocket.Conn) {
		defer c.CloseNow()
		if _, err := srvRead(t, c); err != nil {
			return
		}
		if n == 0 {
			srvWrite(t, c, TypeWelcome, welcomeWith("tok", false))
			waitClosed(c) // never pings: a silently dead socket
			return
		}
		srvWrite(t, c, TypeWelcome, welcomeWith("tok", true))
		srvWrite(t, c, TypePeerJoined, PeerJoined{})
		waitClosed(c)
	})
	var states stateLog
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	link, _, err := OpenSenderLink(ctx, srv.URL, testHello(), states.add)
	if err != nil {
		t.Fatal(err)
	}
	defer link.Close()
	if _, _, err := link.WaitForPeer(ctx); err != nil {
		t.Fatalf("WaitForPeer: %v", err)
	}
	got := states.get()
	if len(got) != 2 || got[0] != "reconnecting" || got[1] != "reconnected" {
		t.Errorf("states = %v", got)
	}
}

func TestSenderLink_PingsKeepWatchdogQuiet(t *testing.T) {
	oldI, oldT := watchdogInterval, watchdogTimeout
	watchdogInterval, watchdogTimeout = 20*time.Millisecond, 150*time.Millisecond
	t.Cleanup(func() { watchdogInterval, watchdogTimeout = oldI, oldT })

	srv := newScriptedServer(t, func(t *testing.T, n int, c *websocket.Conn) {
		defer c.CloseNow()
		if _, err := srvRead(t, c); err != nil {
			return
		}
		srvWrite(t, c, TypeWelcome, welcomeWith("tok", false))
		// Pings are only processed while the client reads, which it does.
		go func() {
			for i := 0; i < 15; i++ {
				ctx, cancel := context.WithTimeout(context.Background(), time.Second)
				c.Ping(ctx)
				cancel()
				time.Sleep(30 * time.Millisecond)
			}
			srvWrite(t, c, TypePong, struct{}{})
			srvWrite(t, c, TypePeerJoined, PeerJoined{})
		}()
		waitClosed(c)
	})
	var states stateLog
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	link, _, err := OpenSenderLink(ctx, srv.URL, testHello(), states.add)
	if err != nil {
		t.Fatal(err)
	}
	defer link.Close()
	if _, _, err := link.WaitForPeer(ctx); err != nil {
		t.Fatalf("WaitForPeer: %v", err)
	}
	if got := states.get(); len(got) != 0 {
		t.Errorf("states = %v, want none", got)
	}
}

func TestSenderLink_CancelSendsClose(t *testing.T) {
	closes := make(chan Close, 1)
	srv := newScriptedServer(t, func(t *testing.T, n int, c *websocket.Conn) {
		defer c.CloseNow()
		if _, err := srvRead(t, c); err != nil {
			return
		}
		srvWrite(t, c, TypeWelcome, welcomeWith("tok", false))
		for {
			env, err := srvRead(t, c)
			if err != nil {
				return
			}
			if env.Type == TypeClose {
				var cl Close
				env.ParsePayload(&cl)
				closes <- cl
				return
			}
		}
	})
	ctx, cancel := context.WithCancel(context.Background())
	link, _, err := OpenSenderLink(ctx, srv.URL, testHello(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer link.Close()
	go func() {
		time.Sleep(50 * time.Millisecond)
		cancel()
	}()
	if _, _, err := link.WaitForPeer(ctx); !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v", err)
	}
	select {
	case cl := <-closes:
		if cl.Reason != CloseReasonCancel {
			t.Errorf("reason = %q", cl.Reason)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("no close{cancel} received")
	}
}

func TestSenderLink_CloseDone(t *testing.T) {
	closes := make(chan Close, 1)
	srv := newScriptedServer(t, func(t *testing.T, n int, c *websocket.Conn) {
		defer c.CloseNow()
		if _, err := srvRead(t, c); err != nil {
			return
		}
		srvWrite(t, c, TypeWelcome, welcomeWith("tok", false))
		for {
			env, err := srvRead(t, c)
			if err != nil {
				return
			}
			if env.Type == TypeClose {
				var cl Close
				env.ParsePayload(&cl)
				closes <- cl
				return
			}
		}
	})
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	link, _, err := OpenSenderLink(ctx, srv.URL, testHello(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer link.Close()
	link.CloseDone(ctx)
	select {
	case cl := <-closes:
		if cl.Reason != CloseReasonDone {
			t.Errorf("reason = %q", cl.Reason)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("no close{done} received")
	}
}

func TestOpenSenderLink_ServerError(t *testing.T) {
	srv := newScriptedServer(t, func(t *testing.T, n int, c *websocket.Conn) {
		defer c.CloseNow()
		srvRead(t, c)
		srvWrite(t, c, TypeError, Error{Code: ErrCodeVersionMismatch, Message: "old"})
	})
	_, _, err := OpenSenderLink(context.Background(), srv.URL, testHello(), nil)
	var se *ServerError
	if !errors.As(err, &se) || se.Code != ErrCodeVersionMismatch {
		t.Fatalf("err = %v", err)
	}
}

func TestSenderLink_ClockSkewDoesNotExpireLink(t *testing.T) {
	shrinkTimers(t)
	past := time.Now().AddDate(-10, 0, 0).Unix() // server clock far behind ours
	skewed := func(resumed bool) Welcome {
		return Welcome{SessionID: "sess-1", ResumeToken: "tok", Resumed: resumed, ServerTime: past, LinkExpiresAt: past + 3600}
	}
	srv := newScriptedServer(t, func(t *testing.T, n int, c *websocket.Conn) {
		defer c.CloseNow()
		if _, err := srvRead(t, c); err != nil {
			return
		}
		if n == 0 {
			srvWrite(t, c, TypeWelcome, skewed(false))
			waitClosed(c)
			return
		}
		srvWrite(t, c, TypeWelcome, skewed(true))
		srvWrite(t, c, TypePeerJoined, PeerJoined{})
		waitClosed(c)
	})
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	link, _, err := OpenSenderLink(ctx, srv.URL, testHello(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer link.Close()
	link.Client().Close()
	if _, _, err := link.WaitForPeer(ctx); err != nil {
		t.Fatalf("WaitForPeer with skewed server clock: %v", err)
	}
}

func TestSenderLink_CancelDuringReconnectSendsClose(t *testing.T) {
	shrinkTimers(t)
	closes := make(chan Close, 1)
	srv := newScriptedServer(t, func(t *testing.T, n int, c *websocket.Conn) {
		defer c.CloseNow()
		if _, err := srvRead(t, c); err != nil {
			return
		}
		switch n {
		case 0:
			srvWrite(t, c, TypeWelcome, welcomeWith("tok", false))
			waitClosed(c)
		case 1:
			// Retryable error with a long hint parks the loop in its wait.
			srvWrite(t, c, TypeError, Error{Code: ErrCodeRateLimited, Message: "slow", RetryAfterMs: 30000})
		default:
			srvWrite(t, c, TypeWelcome, welcomeWith("tok", true))
			for {
				env, err := srvRead(t, c)
				if err != nil {
					return
				}
				if env.Type == TypeClose {
					var cl Close
					env.ParsePayload(&cl)
					closes <- cl
					return
				}
			}
		}
	})
	var states stateLog
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	link, _, err := OpenSenderLink(ctx, srv.URL, testHello(), states.add)
	if err != nil {
		t.Fatal(err)
	}
	defer link.Close()
	link.Client().Close()
	go func() {
		for len(states.get()) == 0 || srv.count.Load() < 2 {
			time.Sleep(10 * time.Millisecond)
		}
		time.Sleep(100 * time.Millisecond)
		cancel()
	}()
	if _, _, err := link.WaitForPeer(ctx); !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v", err)
	}
	select {
	case cl := <-closes:
		if cl.Reason != CloseReasonCancel {
			t.Errorf("reason = %q", cl.Reason)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("no close{cancel} after cancelling during reconnect")
	}
}

func TestSenderLink_FlappingServerBacksOff(t *testing.T) {
	oldBase, oldMax := reconnectBase, reconnectMax
	reconnectBase, reconnectMax = 100*time.Millisecond, 2*time.Second
	t.Cleanup(func() { reconnectBase, reconnectMax = oldBase, oldMax })

	// Every resume is accepted and then dropped after ~50 ms.
	srv := newScriptedServer(t, func(t *testing.T, n int, c *websocket.Conn) {
		defer c.CloseNow()
		if _, err := srvRead(t, c); err != nil {
			return
		}
		if n == 0 {
			srvWrite(t, c, TypeWelcome, welcomeWith("tok", false))
			waitClosed(c)
			return
		}
		srvWrite(t, c, TypeWelcome, welcomeWith("tok", true))
		time.Sleep(50 * time.Millisecond)
	})
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	link, _, err := OpenSenderLink(ctx, srv.URL, testHello(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer link.Close()
	link.Client().Close()
	if _, _, err := link.WaitForPeer(ctx); err == nil {
		t.Fatal("expected the wait to end with the context")
	}
	// Without growing backoff this would be dozens of resumes.
	if got := srv.count.Load(); got > 20 {
		t.Errorf("connections = %d in 4s, want backoff to space resumes out", got)
	}
}

func TestSenderLink_RearmResumesWithoutClose(t *testing.T) {
	shrinkTimers(t)
	var closes atomic.Int32
	fileInfos := make(chan int, 4)
	srv := newScriptedServer(t, func(t *testing.T, n int, c *websocket.Conn) {
		defer c.CloseNow()
		env, err := srvRead(t, c)
		if err != nil {
			return
		}
		switch {
		case n == 0:
			srvWrite(t, c, TypeWelcome, welcomeWith("tok-1", false))
		case n == 1:
			// The server is still tearing down the paired session.
			srvWrite(t, c, TypeError, Error{Code: ErrCodeSessionBusy, Message: "busy", RetryAfterMs: 10})
			return
		default:
			var r Resume
			env.ParsePayload(&r)
			if env.Type != TypeResume || r.Token != "tok-1" {
				t.Errorf("resume = %s %+v", env.Type, r)
			}
			srvWrite(t, c, TypeWelcome, welcomeWith("tok-2", true))
		}
		for {
			env, err := srvRead(t, c)
			if err != nil {
				return
			}
			switch env.Type {
			case TypeClose:
				closes.Add(1)
			case TypeFileInfo:
				fileInfos <- n
				if n > 1 {
					srvWrite(t, c, TypePeerJoined, PeerJoined{ClientType: ClientTypeCLI})
				}
			}
		}
	})
	var states stateLog
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	link, _, err := OpenSenderLink(ctx, srv.URL, testHello(), states.add)
	if err != nil {
		t.Fatal(err)
	}
	defer link.Close()
	if !link.CanRearm() {
		t.Fatal("CanRearm = false with a resume token")
	}
	if err := link.SetFileInfo(ctx, FileInfo{Data: "abc"}); err != nil {
		t.Fatal(err)
	}
	<-fileInfos
	stale := link.Client()

	if err := link.Rearm(ctx); err != nil {
		t.Fatalf("Rearm: %v", err)
	}
	if link.Client() == stale {
		t.Fatal("client was not replaced")
	}
	if n := <-fileInfos; n != 2 {
		t.Errorf("file-info re-sent on conn %d, want 2", n)
	}
	if got := states.get(); len(got) != 0 {
		t.Errorf("Rearm reported states %v, want none", got)
	}
	if _, ok := <-stale.Incoming; ok {
		t.Error("stale client still delivering")
	}
	c, pj, err := link.WaitForPeer(ctx)
	if err != nil {
		t.Fatalf("WaitForPeer: %v", err)
	}
	if c != link.Client() || pj.ClientType != ClientTypeCLI {
		t.Error("WaitForPeer did not return the new client")
	}
	if closes.Load() != 0 {
		t.Error("Rearm sent a close message")
	}
}

func TestSenderLink_RearmTerminalErrors(t *testing.T) {
	shrinkTimers(t)
	tests := []struct {
		name   string
		reply  func(t *testing.T, c *websocket.Conn)
		expiry bool
		check  func(t *testing.T, err error)
	}{
		{"link closed", func(t *testing.T, c *websocket.Conn) {
			srvWrite(t, c, TypeError, Error{Code: ErrCodeLinkClosed, Message: "closed"})
		}, false, func(t *testing.T, err error) {
			var se *ServerError
			if !errors.As(err, &se) || se.Code != ErrCodeLinkClosed {
				t.Errorf("err = %v, want link_closed", err)
			}
		}},
		{"rejected", func(t *testing.T, c *websocket.Conn) {
			srvWrite(t, c, TypeError, Error{Code: ErrCodeResumeRejected, Message: "no"})
		}, false, func(t *testing.T, err error) {
			var se *ServerError
			if !errors.As(err, &se) || se.Code != ErrCodeResumeRejected {
				t.Errorf("err = %v, want resume_rejected", err)
			}
		}},
		{"expired", nil, true, func(t *testing.T, err error) {
			if !errors.Is(err, ErrLinkExpired) {
				t.Errorf("err = %v, want ErrLinkExpired", err)
			}
		}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			srv := newScriptedServer(t, func(t *testing.T, n int, c *websocket.Conn) {
				defer c.CloseNow()
				if _, err := srvRead(t, c); err != nil {
					return
				}
				if n == 0 {
					srvWrite(t, c, TypeWelcome, welcomeWith("tok", false))
					waitClosed(c)
					return
				}
				if tc.reply != nil {
					tc.reply(t, c)
				}
			})
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			link, _, err := OpenSenderLink(ctx, srv.URL, testHello(), nil)
			if err != nil {
				t.Fatal(err)
			}
			defer link.Close()
			if tc.expiry {
				link.mu.Lock()
				link.expiresAt = time.Now().Add(-time.Second)
				link.mu.Unlock()
			}
			tc.check(t, link.Rearm(ctx))
		})
	}
}

func TestSenderLink_RearmWithoutTokenFails(t *testing.T) {
	srv := newScriptedServer(t, func(t *testing.T, n int, c *websocket.Conn) {
		defer c.CloseNow()
		if _, err := srvRead(t, c); err != nil {
			return
		}
		srvWrite(t, c, TypeWelcome, welcomeWith("", false))
		waitClosed(c)
	})
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	link, _, err := OpenSenderLink(ctx, srv.URL, testHello(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer link.Close()
	if link.CanRearm() {
		t.Error("CanRearm = true without a token")
	}
	if err := link.Rearm(ctx); err == nil {
		t.Error("Rearm succeeded without a token")
	}
}

func TestSenderLink_CancelSendsCloseOnCurrentClient(t *testing.T) {
	got := make(chan string, 1)
	srv := newScriptedServer(t, func(t *testing.T, n int, c *websocket.Conn) {
		defer c.CloseNow()
		if _, err := srvRead(t, c); err != nil {
			return
		}
		srvWrite(t, c, TypeWelcome, welcomeWith("tok", false))
		env, err := srvRead(t, c)
		if err != nil {
			return
		}
		var cl Close
		env.ParsePayload(&cl)
		got <- env.Type + ":" + cl.Reason
	})
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	link, _, err := OpenSenderLink(ctx, srv.URL, testHello(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer link.Close()
	link.Cancel()
	if v := <-got; v != TypeClose+":"+CloseReasonCancel {
		t.Errorf("server saw %q", v)
	}
}

func TestSenderLink_RearmUsesShortBackoffAndLateAnnounce(t *testing.T) {
	old := rearmAnnounceAfter
	rearmAnnounceAfter = 50 * time.Millisecond
	t.Cleanup(func() { rearmAnnounceAfter = old })
	srv := newScriptedServer(t, func(t *testing.T, n int, c *websocket.Conn) {
		defer c.CloseNow()
		if _, err := srvRead(t, c); err != nil {
			return
		}
		switch n {
		case 0:
			srvWrite(t, c, TypeWelcome, welcomeWith("tok", false))
			waitClosed(c)
		case 1:
			// A long server retry hint must not stall a re-arm.
			srvWrite(t, c, TypeError, Error{Code: ErrCodeSessionBusy, Message: "busy", RetryAfterMs: 5000})
		default:
			time.Sleep(150 * time.Millisecond) // slow enough to cross the announce threshold
			srvWrite(t, c, TypeWelcome, welcomeWith("tok", true))
			waitClosed(c)
		}
	})
	var states stateLog
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	link, _, err := OpenSenderLink(ctx, srv.URL, testHello(), states.add)
	if err != nil {
		t.Fatal(err)
	}
	defer link.Close()
	// An unstable link (just resumed) must not slow a deliberate re-arm.
	link.mu.Lock()
	link.stable = false
	link.backoff = reconnectMax
	link.mu.Unlock()
	start := time.Now()
	if err := link.Rearm(ctx); err != nil {
		t.Fatal(err)
	}
	if d := time.Since(start); d > 2*time.Second {
		t.Errorf("Rearm took %v", d)
	}
	if got := states.get(); len(got) != 2 || got[0] != "reconnecting" || got[1] != "reconnected" {
		t.Errorf("states = %v, want reconnecting, reconnected", got)
	}
}

func TestSenderLink_RearmHonorsServerBusyRetryAfter(t *testing.T) {
	shrinkTimers(t)
	srv := newScriptedServer(t, func(t *testing.T, n int, c *websocket.Conn) {
		defer c.CloseNow()
		if _, err := srvRead(t, c); err != nil {
			return
		}
		if n == 0 {
			srvWrite(t, c, TypeWelcome, welcomeWith("tok", false))
			waitClosed(c)
			return
		}
		srvWrite(t, c, TypeError, Error{Code: errCodeServerBusy, Message: "busy", RetryAfterMs: 10000})
	})
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	link, _, err := OpenSenderLink(ctx, srv.URL, testHello(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer link.Close()
	if err := link.Rearm(ctx); err == nil {
		t.Fatal("Rearm succeeded against a busy server")
	}
	// The initial connection, one re-arm attempt, and the best-effort cancel
	// attempt on context expiry; never a fast-retry storm.
	if got := srv.count.Load(); got > 3 {
		t.Errorf("connections = %d, want at most 3", got)
	}
}

func TestSenderLink_RearmFastRetryWindow(t *testing.T) {
	oldBase, oldMax, oldWin := rearmBackoffBase, rearmBackoffMax, rearmFastWindow
	oldRB, oldRM := reconnectBase, reconnectMax
	rearmBackoffBase, rearmBackoffMax, rearmFastWindow = 5*time.Millisecond, 5*time.Millisecond, 500*time.Millisecond
	reconnectBase, reconnectMax = 400*time.Millisecond, 400*time.Millisecond
	t.Cleanup(func() {
		rearmBackoffBase, rearmBackoffMax, rearmFastWindow = oldBase, oldMax, oldWin
		reconnectBase, reconnectMax = oldRB, oldRM
	})
	var mu sync.Mutex
	var at []time.Duration
	var start time.Time
	srv := newScriptedServer(t, func(t *testing.T, n int, c *websocket.Conn) {
		defer c.CloseNow()
		if _, err := srvRead(t, c); err != nil {
			return
		}
		if n == 0 {
			srvWrite(t, c, TypeWelcome, welcomeWith("tok", false))
			waitClosed(c)
			return
		}
		mu.Lock()
		at = append(at, time.Since(start))
		mu.Unlock()
		srvWrite(t, c, TypeError, Error{Code: ErrCodeSessionBusy, Message: "busy"})
	})
	ctx, cancel := context.WithTimeout(context.Background(), 2500*time.Millisecond)
	defer cancel()
	link, _, err := OpenSenderLink(ctx, srv.URL, testHello(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer link.Close()
	start = time.Now()
	_ = link.Rearm(ctx)
	mu.Lock()
	defer mu.Unlock()
	var inWindow, after int
	for _, d := range at {
		if d < 500*time.Millisecond {
			inWindow++
		} else {
			after++
		}
	}
	if inWindow < 10 {
		t.Errorf("only %d attempts in the fast window", inWindow)
	}
	if after > 12 {
		t.Errorf("%d attempts after the fast window: backoff not applied", after)
	}
}
