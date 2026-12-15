// SPDX-License-Identifier: MIT

package server

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"
	"github.com/zyno-io/sp2p/internal/signal"
)

// idleConn returns a real websocket connection whose peer just drains reads.
func idleConn(t *testing.T) *websocket.Conn {
	t.Helper()
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, err := websocket.Accept(w, r, nil)
		if err != nil {
			return
		}
		defer c.CloseNow()
		for {
			if _, _, err := c.Read(context.Background()); err != nil {
				return
			}
		}
	}))
	t.Cleanup(ts.Close)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	c, _, err := websocket.Dial(ctx, "ws"+strings.TrimPrefix(ts.URL, "http"), nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.CloseNow() })
	return c
}

type testClock struct{ t time.Time }

func (c *testClock) now() time.Time          { return c.t }
func (c *testClock) advance(d time.Duration) { c.t = c.t.Add(d) }

func newClockedManager(t *testing.T, maxTotal, maxPerIP int) (*SessionManager, *testClock) {
	t.Helper()
	sm := NewSessionManager(maxTotal, maxPerIP)
	sm.Stop() // no background reaper: tests drive reap() with the fake clock
	clk := &testClock{t: time.Unix(1_700_000_000, 0)}
	sm.mu.Lock()
	sm.now = clk.now
	sm.mu.Unlock()
	return sm, clk
}

var resumeHello = signal.Hello{Version: signal.ProtocolVersion, Resume: true}

func ipCount(sm *SessionManager, ip string) int {
	sm.mu.RLock()
	defer sm.mu.RUnlock()
	return sm.ipCounts[ip]
}

func TestCreate_ResumableSetsNonceAndExpiry(t *testing.T) {
	sm, clk := newClockedManager(t, 0, 0)
	s, err := sm.Create(idleConn(t), "1.1.1.1", resumeHello)
	if err != nil {
		t.Fatal(err)
	}
	if !s.Resumable || s.Nonce == ([8]byte{}) || !s.ExpiresAt.Equal(clk.t.Add(DefaultLinkTTL)) {
		t.Fatalf("unexpected resume state: %+v", s)
	}
	plain, _ := sm.Create(idleConn(t), "1.1.1.2", signal.Hello{Version: signal.ProtocolVersion})
	if plain.Resumable {
		t.Fatal("non-resume hello created resumable session")
	}
}

func TestDetach_Semantics(t *testing.T) {
	sm, _ := newClockedManager(t, 0, 0)

	// Stale: unknown session and a different conn.
	if got := sm.Detach("nope0000", idleConn(t)); got != DetachStale {
		t.Fatalf("missing session: %v", got)
	}
	c1 := idleConn(t)
	s, _ := sm.Create(c1, "1.1.1.1", resumeHello)
	if got := sm.Detach(s.ID, idleConn(t)); got != DetachStale {
		t.Fatalf("other conn: %v", got)
	}
	if sm.Get(s.ID) == nil {
		t.Fatal("stale detach removed session")
	}

	// Kept.
	if got := sm.Detach(s.ID, c1); got != DetachKept {
		t.Fatalf("resumable waiting: %v", got)
	}
	if s.Sender() != nil || s.DetachedAt.IsZero() || sm.Get(s.ID) == nil {
		t.Fatal("kept session not detached properly")
	}
	if ipCount(sm, "1.1.1.1") != 1 {
		t.Fatal("IP count must be held while detached")
	}

	// Removed: non-resumable.
	c2 := idleConn(t)
	p, _ := sm.Create(c2, "2.2.2.2", signal.Hello{Version: signal.ProtocolVersion})
	if got := sm.Detach(p.ID, c2); got != DetachRemoved {
		t.Fatalf("non-resumable: %v", got)
	}
	if sm.Get(p.ID) != nil || ipCount(sm, "2.2.2.2") != 0 {
		t.Fatal("non-resumable session not removed")
	}

	// Removed: paired.
	c3 := idleConn(t)
	q, _ := sm.Create(c3, "3.3.3.3", resumeHello)
	if _, err := sm.Join(q.ID, idleConn(t), signal.ProtocolVersion); err != nil {
		t.Fatal(err)
	}
	if got := sm.Detach(q.ID, c3); got != DetachRemoved {
		t.Fatalf("paired: %v", got)
	}
	if sm.Get(q.ID) != nil {
		t.Fatal("paired session not removed")
	}
}

func TestDetach_ExpiredLinkRemoved(t *testing.T) {
	sm, clk := newClockedManager(t, 0, 0)
	c := idleConn(t)
	s, _ := sm.Create(c, "1.1.1.1", resumeHello)
	clk.advance(DefaultLinkTTL)
	if got := sm.Detach(s.ID, c); got != DetachRemoved {
		t.Fatalf("expired: %v", got)
	}
}

func TestJoin_DetachedReturnsSenderReconnecting(t *testing.T) {
	sm, _ := newClockedManager(t, 0, 0)
	c := idleConn(t)
	s, _ := sm.Create(c, "1.1.1.1", resumeHello)
	sm.Detach(s.ID, c)
	// Reconnecting wins over a version mismatch.
	if _, err := sm.Join(s.ID, idleConn(t), 99); !errors.Is(err, ErrSenderReconnecting) {
		t.Fatalf("got %v, want ErrSenderReconnecting", err)
	}
}

func TestResume_IntoDetached(t *testing.T) {
	sm, clk := newClockedManager(t, 0, 0)
	c := idleConn(t)
	s, _ := sm.Create(c, "1.1.1.1", resumeHello)
	sm.Detach(s.ID, c)
	clk.advance(time.Minute)

	// Wrong nonce.
	bad := s.Nonce
	bad[0] ^= 0xff
	if _, _, err := sm.Resume(s.ID, bad, s.ExpiresAt, idleConn(t), "1.1.1.1", signal.Resume{}); !errors.Is(err, ErrSessionIDTaken) {
		t.Fatalf("wrong nonce: %v", err)
	}

	c2 := idleConn(t)
	got, old, err := sm.Resume(s.ID, s.Nonce, s.ExpiresAt, c2, "1.1.1.1", signal.Resume{Version: 2, ClientType: "cli"})
	if err != nil {
		t.Fatal(err)
	}
	if got != s || old != nil || s.Sender() != c2 || !s.DetachedAt.IsZero() || !s.LastSeen.Equal(clk.t) || s.SenderClientType != "cli" {
		t.Fatalf("resume did not attach: old=%v", old)
	}
}

func TestResume_ReturnsOldSender(t *testing.T) {
	sm, _ := newClockedManager(t, 0, 0)
	c := idleConn(t)
	s, _ := sm.Create(c, "1.1.1.1", resumeHello)
	_, old, err := sm.Resume(s.ID, s.Nonce, s.ExpiresAt, idleConn(t), "1.1.1.1", signal.Resume{})
	if err != nil || old != c {
		t.Fatalf("old=%v err=%v", old, err)
	}
}

func TestResume_NonResumableTaken(t *testing.T) {
	sm, _ := newClockedManager(t, 0, 0)
	s, _ := sm.Create(idleConn(t), "1.1.1.1", signal.Hello{Version: signal.ProtocolVersion})
	if _, _, err := sm.Resume(s.ID, [8]byte{}, time.Now().Add(time.Hour), idleConn(t), "1.1.1.1", signal.Resume{}); !errors.Is(err, ErrSessionIDTaken) {
		t.Fatalf("got %v", err)
	}
}

func TestResume_IntoAbsentRecreates(t *testing.T) {
	sm, clk := newClockedManager(t, 0, 0)
	nonce := [8]byte{9, 8, 7}
	exp := clk.t.Add(time.Hour)
	c := idleConn(t)
	s, old, err := sm.Resume("abcd2345", nonce, exp, c, "1.1.1.1", signal.Resume{Version: 2, ClientType: "browser"})
	if err != nil || old != nil {
		t.Fatalf("err=%v old=%v", err, old)
	}
	if s.ID != "abcd2345" || s.Nonce != nonce || !s.ExpiresAt.Equal(exp) || !s.Resumable || s.Sender() != c || s.SenderVersion != 2 || s.SenderClientType != "browser" {
		t.Fatalf("recreated session wrong: %+v", s)
	}
	if sm.Get("abcd2345") != s || ipCount(sm, "1.1.1.1") != 1 {
		t.Fatal("not registered")
	}
}

func TestResume_AbsentRespectsCaps(t *testing.T) {
	sm, _ := newClockedManager(t, 1, 1)
	exp := time.Now().Add(time.Hour)
	if _, _, err := sm.Resume("abcd2345", [8]byte{}, exp, idleConn(t), "1.1.1.1", signal.Resume{}); err != nil {
		t.Fatal(err)
	}
	if _, _, err := sm.Resume("abcd2346", [8]byte{}, exp, idleConn(t), "2.2.2.2", signal.Resume{}); !errors.Is(err, ErrTooManySessions) {
		t.Fatalf("global cap: %v", err)
	}
	sm2, _ := newClockedManager(t, 10, 1)
	sm2.Resume("abcd2345", [8]byte{}, exp, idleConn(t), "1.1.1.1", signal.Resume{})
	if _, _, err := sm2.Resume("abcd2346", [8]byte{}, exp, idleConn(t), "1.1.1.1", signal.Resume{}); !errors.Is(err, ErrTooManySessionsForIP) {
		t.Fatalf("ip cap: %v", err)
	}
}

func TestResume_Tombstone(t *testing.T) {
	sm, _ := newClockedManager(t, 0, 0)
	c := idleConn(t)
	s, _ := sm.Create(c, "1.1.1.1", resumeHello)
	if !sm.CloseLink(s, c) {
		t.Fatal("CloseLink did not act")
	}
	if sm.Get(s.ID) != nil || ipCount(sm, "1.1.1.1") != 0 {
		t.Fatal("session not removed")
	}
	if _, _, err := sm.Resume(s.ID, s.Nonce, s.ExpiresAt, idleConn(t), "1.1.1.1", signal.Resume{}); !errors.Is(err, ErrLinkClosed) {
		t.Fatalf("got %v", err)
	}
}

func TestCloseLink_OnlyCurrentSender(t *testing.T) {
	sm, _ := newClockedManager(t, 0, 0)
	s, _ := sm.Create(idleConn(t), "1.1.1.1", resumeHello)
	if sm.CloseLink(s, idleConn(t)) {
		t.Fatal("foreign conn closed the link")
	}
	if sm.Get(s.ID) == nil {
		t.Fatal("session removed")
	}
}

func TestResume_Busy(t *testing.T) {
	sm, _ := newClockedManager(t, 0, 0)
	s, _ := sm.Create(idleConn(t), "1.1.1.1", resumeHello)
	if _, err := sm.Join(s.ID, idleConn(t), signal.ProtocolVersion); err != nil {
		t.Fatal(err)
	}
	if _, _, err := sm.Resume(s.ID, s.Nonce, s.ExpiresAt, idleConn(t), "1.1.1.1", signal.Resume{}); !errors.Is(err, ErrSessionBusy) {
		t.Fatalf("got %v", err)
	}
}

func TestResume_FlappingLimit(t *testing.T) {
	sm, clk := newClockedManager(t, 0, 0)
	s, _ := sm.Create(idleConn(t), "1.1.1.1", resumeHello)
	for i := 0; i < maxResumesPerMinute; i++ {
		if _, _, err := sm.Resume(s.ID, s.Nonce, s.ExpiresAt, idleConn(t), "1.1.1.1", signal.Resume{}); err != nil {
			t.Fatalf("resume %d: %v", i, err)
		}
	}
	if _, _, err := sm.Resume(s.ID, s.Nonce, s.ExpiresAt, idleConn(t), "1.1.1.1", signal.Resume{}); !errors.Is(err, ErrResumeRateLimited) {
		t.Fatalf("got %v, want ErrResumeRateLimited", err)
	}
	clk.advance(time.Minute)
	if _, _, err := sm.Resume(s.ID, s.Nonce, s.ExpiresAt, idleConn(t), "1.1.1.1", signal.Resume{}); err != nil {
		t.Fatalf("after window: %v", err)
	}
}

func TestResume_IPMove(t *testing.T) {
	sm, _ := newClockedManager(t, 0, 1)
	s, _ := sm.Create(idleConn(t), "1.1.1.1", resumeHello)
	// Fill the new IP's cap.
	sm.Create(idleConn(t), "2.2.2.2", resumeHello)
	if _, _, err := sm.Resume(s.ID, s.Nonce, s.ExpiresAt, idleConn(t), "2.2.2.2", signal.Resume{}); !errors.Is(err, ErrTooManySessionsForIP) {
		t.Fatalf("cap at new IP: %v", err)
	}
	if ipCount(sm, "1.1.1.1") != 1 || s.IP != "1.1.1.1" {
		t.Fatal("failed move changed counts")
	}
	if _, _, err := sm.Resume(s.ID, s.Nonce, s.ExpiresAt, idleConn(t), "3.3.3.3", signal.Resume{}); err != nil {
		t.Fatal(err)
	}
	if ipCount(sm, "1.1.1.1") != 0 || ipCount(sm, "3.3.3.3") != 1 || s.IP != "3.3.3.3" {
		t.Fatalf("counts after move: old=%d new=%d", ipCount(sm, "1.1.1.1"), ipCount(sm, "3.3.3.3"))
	}
}

func TestReap_Resumable(t *testing.T) {
	sm, clk := newClockedManager(t, 0, 0)
	sm.SetResumePolicy(24*time.Hour, 10*time.Minute)

	// Detached beyond grace.
	c1 := idleConn(t)
	graceS, _ := sm.Create(c1, "1.1.1.1", resumeHello)
	sm.Detach(graceS.ID, c1)
	// Detached within grace.
	c2 := idleConn(t)
	freshS, _ := sm.Create(c2, "1.1.1.2", resumeHello)
	// Attached and idle too long.
	idleS, _ := sm.Create(idleConn(t), "1.1.1.3", resumeHello)

	clk.advance(sessionIdleMax - time.Second)
	sm.Touch(freshS.ID)
	sm.Detach(freshS.ID, c2)
	clk.advance(2 * time.Second) // grace not elapsed for fresh; idle exceeded for idleS
	sm.reap()
	if sm.Get(idleS.ID) != nil {
		t.Fatal("idle attached resumable session not reaped")
	}
	if sm.Get(graceS.ID) == nil || sm.Get(freshS.ID) == nil {
		t.Fatal("detached sessions inside grace were reaped")
	}
	clk.advance(sm.senderGrace)
	sm.reap()
	if sm.Get(graceS.ID) != nil || sm.Get(freshS.ID) != nil {
		t.Fatal("detached sessions beyond grace not reaped")
	}
	if ipCount(sm, "1.1.1.1") != 0 {
		t.Fatal("IP count not released")
	}
}

func TestReap_LinkExpiryAndPaired(t *testing.T) {
	sm, clk := newClockedManager(t, 0, 0)
	sm.SetResumePolicy(2*time.Hour, 10*time.Minute)
	keep := func(s *Session) { sm.Touch(s.ID) }

	a, _ := sm.Create(idleConn(t), "1.1.1.1", resumeHello)
	b, _ := sm.Create(idleConn(t), "1.1.1.2", resumeHello)
	sm.Join(b.ID, idleConn(t), signal.ProtocolVersion)

	// Paired session older than sessionMaxAge since join.
	b.joinedAt.Store(clk.t.Add(-sessionMaxAge - time.Second).UnixNano())
	keep(a)
	keep(b)
	sm.reap()
	if sm.Get(a.ID) == nil {
		t.Fatal("waiting resumable session reaped early")
	}
	if sm.Get(b.ID) != nil {
		t.Fatal("old paired session not reaped")
	}

	// Link expiry, even though the sender stays attached and live.
	clk.advance(time.Hour)
	keep(a)
	sm.reap()
	if sm.Get(a.ID) == nil {
		t.Fatal("reaped before link expiry")
	}
	clk.advance(time.Hour)
	keep(a)
	sm.reap()
	if sm.Get(a.ID) != nil {
		t.Fatal("not reaped at link expiry")
	}
}

func TestReap_NonResumableUnchanged(t *testing.T) {
	sm, clk := newClockedManager(t, 0, 0)
	s, _ := sm.Create(idleConn(t), "1.1.1.1", signal.Hello{Version: signal.ProtocolVersion})
	clk.advance(sessionIdleMax - time.Second)
	sm.reap()
	if sm.Get(s.ID) == nil {
		t.Fatal("reaped before idle limit")
	}
	clk.advance(2 * time.Second)
	sm.reap()
	if sm.Get(s.ID) != nil {
		t.Fatal("idle non-resumable not reaped")
	}
	s2, _ := sm.Create(idleConn(t), "1.1.1.1", signal.Hello{Version: signal.ProtocolVersion})
	for i := 0; i < 13; i++ { // keep it live past sessionMaxAge
		clk.advance(5 * time.Minute)
		sm.Touch(s2.ID)
	}
	sm.reap()
	if sm.Get(s2.ID) != nil {
		t.Fatal("non-resumable session past max age not reaped")
	}
}

func TestReap_PrunesTombstones(t *testing.T) {
	sm, clk := newClockedManager(t, 0, 0)
	c := idleConn(t)
	s, _ := sm.Create(c, "1.1.1.1", resumeHello)
	sm.CloseLink(s, c)
	sm.reap()
	sm.mu.RLock()
	n := len(sm.tombstones)
	sm.mu.RUnlock()
	if n != 1 {
		t.Fatalf("tombstone pruned early: %d", n)
	}
	clk.advance(DefaultLinkTTL)
	sm.reap()
	sm.mu.RLock()
	n = len(sm.tombstones)
	sm.mu.RUnlock()
	if n != 0 {
		t.Fatalf("tombstone not pruned: %d", n)
	}
}

func TestCreate_SkipsTombstonedIDs(t *testing.T) {
	sm, _ := newClockedManager(t, 0, 0)
	c := idleConn(t)
	closed, _ := sm.Create(c, "1.1.1.1", resumeHello)
	sm.CloseLink(closed, c)

	// Force a collision with the tombstoned ID, then a fresh one.
	ids := []string{closed.ID, closed.ID, "fresh234"}
	sm.genID = func() (string, error) {
		id := ids[0]
		ids = ids[1:]
		return id, nil
	}
	s, err := sm.Create(idleConn(t), "1.1.1.2", resumeHello)
	if err != nil {
		t.Fatal(err)
	}
	if s.ID != "fresh234" || len(ids) != 0 {
		t.Fatalf("issued %s, remaining %v", s.ID, ids)
	}
}

func TestCloseLink_NonResumableNotTombstoned(t *testing.T) {
	sm, _ := newClockedManager(t, 0, 0)
	c := idleConn(t)
	s, _ := sm.Create(c, "1.1.1.1", signal.Hello{Version: signal.ProtocolVersion})
	if !sm.CloseLink(s, c) {
		t.Fatal("CloseLink did not act")
	}
	sm.mu.RLock()
	n := len(sm.tombstones)
	sm.mu.RUnlock()
	if n != 0 {
		t.Fatalf("non-resumable link tombstoned: %d", n)
	}
}

func TestTombstones_CapEvictsEarliestExpiry(t *testing.T) {
	sm, clk := newClockedManager(t, 0, 1000)
	sm.maxTombstones = 3
	var ids []string
	for i := 0; i < 4; i++ {
		c := idleConn(t)
		s, err := sm.Create(c, "1.1.1.1", resumeHello)
		if err != nil {
			t.Fatal(err)
		}
		ids = append(ids, s.ID)
		sm.CloseLink(s, c)
		clk.advance(time.Minute) // later closes expire later
	}
	sm.mu.RLock()
	defer sm.mu.RUnlock()
	if len(sm.tombstones) != 3 {
		t.Fatalf("tombstones: %d, want 3", len(sm.tombstones))
	}
	if _, ok := sm.tombstones[ids[0]]; ok {
		t.Fatal("earliest-expiring tombstone not evicted")
	}
	for _, id := range ids[1:] {
		if _, ok := sm.tombstones[id]; !ok {
			t.Fatalf("tombstone %s evicted", id)
		}
	}
}

func TestRemoveSession_OnlyIfCurrent(t *testing.T) {
	sm, _ := newClockedManager(t, 0, 0)
	c := idleConn(t)
	old, _ := sm.Create(c, "1.1.1.1", resumeHello)
	if got := sm.Detach(old.ID, c); got != DetachKept {
		t.Fatal(got)
	}
	// Simulate removal and re-creation under the same ID.
	sm.mu.Lock()
	delete(sm.sessions, old.ID)
	sm.decIP(old.IP)
	sm.mu.Unlock()
	c2 := idleConn(t)
	cur, _, err := sm.Resume(old.ID, old.Nonce, old.ExpiresAt, c2, "1.1.1.1", signal.Resume{})
	if err != nil {
		t.Fatal(err)
	}
	sm.RemoveSession(old)
	if sm.Get(old.ID) != cur || ipCount(sm, "1.1.1.1") != 1 {
		t.Fatal("stale RemoveSession removed the re-created session")
	}
	sm.RemoveSession(cur)
	if sm.Get(old.ID) != nil || ipCount(sm, "1.1.1.1") != 0 {
		t.Fatal("RemoveSession did not remove the current session")
	}
}

func TestCloseAll_KeepsSessions(t *testing.T) {
	sm, _ := newClockedManager(t, 0, 0)
	c := idleConn(t)
	s, _ := sm.Create(c, "1.1.1.1", resumeHello)
	sm.CloseAll(context.Background(), websocket.StatusServiceRestart, "server restarting")
	if sm.Get(s.ID) == nil {
		t.Fatal("CloseAll removed session")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if _, _, err := c.Read(ctx); err == nil {
		t.Fatal("conn still readable after CloseAll")
	}
}

func context5s() (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.Background(), 5*time.Second)
}

// A resumed session must not be joinable until its sender has been sent the
// resume Welcome; otherwise peer-joined could reach the sender first.
func TestResume_JoinableOnlyAfterFinishResume(t *testing.T) {
	for _, absent := range []bool{false, true} {
		sm, _ := newClockedManager(t, 0, 0)
		c := idleConn(t)
		s, _ := sm.Create(c, "1.1.1.1", resumeHello)
		id, nonce, exp := s.ID, s.Nonce, s.ExpiresAt
		if absent {
			sm.RemoveSession(s)
		} else {
			sm.Detach(id, c)
		}
		c2 := idleConn(t)
		got, _, err := sm.Resume(id, nonce, exp, c2, "1.1.1.1", signal.Resume{Version: signal.ProtocolVersion})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := sm.Join(id, idleConn(t), signal.ProtocolVersion); !errors.Is(err, ErrSenderReconnecting) {
			t.Fatalf("absent=%v: join before Welcome: %v", absent, err)
		}
		sm.FinishResume(got, idleConn(t)) // a stale socket must not finish it
		if _, err := sm.Join(id, idleConn(t), signal.ProtocolVersion); !errors.Is(err, ErrSenderReconnecting) {
			t.Fatalf("absent=%v: stale FinishResume made it joinable: %v", absent, err)
		}
		sm.FinishResume(got, c2)
		if _, err := sm.Join(id, idleConn(t), signal.ProtocolVersion); err != nil {
			t.Fatalf("absent=%v: join after Welcome: %v", absent, err)
		}
	}
}

// close{done} often arrives after the receiver already left signaling and
// removed the paired session; the link must still become unresumable.
func TestCloseLink_AfterPairedSessionRemoved(t *testing.T) {
	sm, _ := newClockedManager(t, 0, 0)
	c := idleConn(t)
	s, _ := sm.Create(c, "1.1.1.1", resumeHello)
	if _, err := sm.Join(s.ID, idleConn(t), resumeHello.Version); err != nil {
		t.Fatal(err)
	}
	sm.RemoveSession(s) // receiver teardown
	if !sm.CloseLink(s, c) {
		t.Fatal("close after removal was ignored")
	}
	if _, _, err := sm.Resume(s.ID, s.Nonce, s.ExpiresAt, idleConn(t), "1.1.1.1", signal.Resume{}); !errors.Is(err, ErrLinkClosed) {
		t.Fatalf("resume after done: %v", err)
	}
}

// A late close from an old socket must not touch a session that a resume
// re-created under the same ID.
func TestCloseLink_IgnoresRecreatedSession(t *testing.T) {
	sm, _ := newClockedManager(t, 0, 0)
	c := idleConn(t)
	s, _ := sm.Create(c, "1.1.1.1", resumeHello)
	sm.RemoveSession(s)
	again, _, err := sm.Resume(s.ID, s.Nonce, s.ExpiresAt, idleConn(t), "1.1.1.1", signal.Resume{})
	if err != nil {
		t.Fatal(err)
	}
	if sm.CloseLink(s, c) {
		t.Fatal("stale close acted on a re-created session")
	}
	if sm.Get(s.ID) != again {
		t.Fatal("re-created session was removed")
	}
}
