// SPDX-License-Identifier: MIT

package service

import (
	"fmt"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/zyno-io/sp2p/appcore"
)

// ── fake core ────────────────────────────────────────────────────────────

type codedErr struct{ code, msg string }

func (e *codedErr) Error() string { return e.msg }
func (e *codedErr) Code() string  { return e.code }

func coded(code string) error { return &codedErr{code: code, msg: "core: " + code} }

type fakeLink struct {
	sid, host string
	pq, def   bool
}

func (l fakeLink) SessionID() string           { return l.sid }
func (l fakeLink) Host() string                { return l.host }
func (l fakeLink) PostQuantum() bool           { return l.pq }
func (l fakeLink) IsDefaultServer(string) bool { return l.def }

var fakeCodeRE = regexp.MustCompile(`^(?:(?:https?|sp2p)://([^/]+)/r#)?([a-z0-9]{8})-[A-Za-z0-9]{6,}$`)

type fakeHandle struct {
	mu        sync.Mutex
	cancelled atomic.Bool
	approvals []bool
	relays    []bool
	ls        appcore.Listener
}

func (h *fakeHandle) Cancel()            { h.cancelled.Store(true) }
func (h *fakeHandle) AnswerRelay(a bool) { h.mu.Lock(); h.relays = append(h.relays, a); h.mu.Unlock() }
func (h *fakeHandle) Approve(a bool) {
	h.mu.Lock()
	h.approvals = append(h.approvals, a)
	h.mu.Unlock()
}
func (h *fakeHandle) Await() error { return nil }
func (h *fakeHandle) lastApproval() (bool, bool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if len(h.approvals) == 0 {
		return false, false
	}
	return h.approvals[len(h.approvals)-1], true
}

type fakeCore struct {
	mu      sync.Mutex
	fetch   func(sid string) (*appcore.Preview, error)
	onSend  func(p sendParams, ls appcore.Listener) (handle, error)
	onRecv  func(p receiveParams, ls appcore.Listener) (handle, error)
	sends   []sendParams
	recvs   []receiveParams
	handles []*fakeHandle
	fetchN  atomic.Int32
	cancelN atomic.Int32
	// fetchC, when set, replaces fetch and also sees the cancel channel.
	fetchC func(sid string, cancelled <-chan struct{}) (*appcore.Preview, error)
}

func (f *fakeCore) Parse(input, def string) (parsedLink, error) {
	m := fakeCodeRE.FindStringSubmatch(strings.TrimSpace(input))
	if m == nil {
		return nil, fmt.Errorf("bad link")
	}
	host := m[1]
	if host == "" {
		host = "sp2p.io"
	}
	return fakeLink{sid: m[2], host: host, pq: true, def: host == "sp2p.io"}, nil
}

// fakeFetch is a cancellable fake preview fetch. A test's fetch function can
// watch cancelCh to model a fetch that stops when cancelled.
type fakeFetch struct {
	f        *fakeCore
	sid      string
	cancelCh chan struct{}
	once     sync.Once
}

func (p *fakeFetch) Cancel() {
	p.once.Do(func() {
		p.f.cancelN.Add(1)
		close(p.cancelCh)
	})
}

func (p *fakeFetch) Run() (*appcore.Preview, error) {
	p.f.fetchN.Add(1)
	if p.f.fetch == nil {
		return &appcore.Preview{Name: "report.pdf", Size: 1234, FileCount: 1}, nil
	}
	if p.f.fetchC != nil {
		return p.f.fetchC(p.sid, p.cancelCh)
	}
	return p.f.fetch(p.sid)
}

func (f *fakeCore) NewPreviewFetch(_ *appcore.Options, l parsedLink) (previewFetch, error) {
	return &fakeFetch{f: f, sid: l.SessionID(), cancelCh: make(chan struct{})}, nil
}

func (f *fakeCore) newHandle(ls appcore.Listener) *fakeHandle {
	h := &fakeHandle{ls: ls}
	f.mu.Lock()
	f.handles = append(f.handles, h)
	f.mu.Unlock()
	return h
}

func (f *fakeCore) StartSend(_ *appcore.Options, p sendParams, ls appcore.Listener) (handle, error) {
	f.mu.Lock()
	f.sends = append(f.sends, p)
	f.mu.Unlock()
	if f.onSend != nil {
		return f.onSend(p, ls)
	}
	return f.newHandle(ls), nil
}

func (f *fakeCore) StartReceive(_ *appcore.Options, _ parsedLink, p receiveParams, ls appcore.Listener) (handle, error) {
	f.mu.Lock()
	f.recvs = append(f.recvs, p)
	f.mu.Unlock()
	if f.onRecv != nil {
		return f.onRecv(p, ls)
	}
	return f.newHandle(ls), nil
}

func (f *fakeCore) lastHandle() *fakeHandle {
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.handles) == 0 {
		return nil
	}
	return f.handles[len(f.handles)-1]
}

// ── fake clock ───────────────────────────────────────────────────────────

type fakeClock struct {
	mu     sync.Mutex
	now    time.Time
	timers []*fakeTimer
}

type fakeTimer struct {
	c       *fakeClock
	at      time.Time
	f       func()
	stopped bool
	fired   bool
}

func (t *fakeTimer) Stop() bool {
	t.c.mu.Lock()
	defer t.c.mu.Unlock()
	was := !t.stopped && !t.fired
	t.stopped = true
	return was
}

func newFakeClock() *fakeClock {
	return &fakeClock{now: time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)}
}

func (c *fakeClock) Now() time.Time { c.mu.Lock(); defer c.mu.Unlock(); return c.now }

func (c *fakeClock) AfterFunc(d time.Duration, f func()) stopper {
	c.mu.Lock()
	defer c.mu.Unlock()
	t := &fakeTimer{c: c, at: c.now.Add(d), f: f}
	c.timers = append(c.timers, t)
	return t
}

// advance moves time forward and runs due timers (outside the lock).
func (c *fakeClock) advance(d time.Duration) {
	c.mu.Lock()
	c.now = c.now.Add(d)
	var due []*fakeTimer
	for _, t := range c.timers {
		if !t.stopped && !t.fired && !t.at.After(c.now) {
			t.fired = true
			due = append(due, t)
		}
	}
	c.mu.Unlock()
	for _, t := range due {
		t.f()
	}
}

func (c *fakeClock) pending() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	n := 0
	for _, t := range c.timers {
		if !t.stopped && !t.fired {
			n++
		}
	}
	return n
}

// ── harness ──────────────────────────────────────────────────────────────

type harness struct {
	t       *testing.T
	s       *Service
	core    *fakeCore
	clk     *fakeClock
	mu      sync.Mutex
	events  []StateEvent
	reports []ReportEvent
	attn    atomic.Int32
	dest    string
	free    atomic.Uint64
}

func newHarness(t *testing.T) *harness {
	t.Helper()
	h := &harness{t: t, core: &fakeCore{}, clk: newFakeClock(), dest: t.TempDir()}
	h.free.Store(10 << 30)
	h.s = New(Config{
		ServerURL:    "https://sp2p.io",
		AppVersion:   "0.0.0-test",
		DownloadsDir: h.dest,
		Emit:         func(ev StateEvent) { h.mu.Lock(); h.events = append(h.events, ev); h.mu.Unlock() },
		Attention:    func() { h.attn.Add(1) },
		Report:       func(r ReportEvent) { h.mu.Lock(); h.reports = append(h.reports, r); h.mu.Unlock() },
		core:         h.core,
		clock:        h.clk,
		freeSpace:    func(string) (uint64, error) { return h.free.Load(), nil },
	})
	h.s.readyWait = 300 * time.Millisecond
	return h
}

const testCode = "k7m2p9xq-3kTMd92mB1x0Qw7RZeYh5A"

func codeFor(i int) string { return fmt.Sprintf("k7m2p9x%c-3kTMd92mB1x0Qw7RZeYh5A", 'a'+i) }

func (h *harness) eventsCopy() []StateEvent {
	h.mu.Lock()
	defer h.mu.Unlock()
	return append([]StateEvent(nil), h.events...)
}

func (h *harness) reportsCopy() []ReportEvent {
	h.mu.Lock()
	defer h.mu.Unlock()
	return append([]ReportEvent(nil), h.reports...)
}

func (h *harness) eventually(what string, cond func() bool) {
	h.t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(2 * time.Millisecond)
	}
	h.t.Fatalf("timed out waiting for %s", what)
}

func (h *harness) link(id string) (LinkState, bool) {
	for _, l := range h.s.snapshot().Links {
		if l.ID == id {
			return l, true
		}
	}
	return LinkState{}, false
}

func (h *harness) transfer(id string) (TransferState, bool) {
	for _, tr := range h.s.snapshot().Transfers {
		if tr.ID == id {
			return tr, true
		}
	}
	return TransferState{}, false
}

func (h *harness) waitLink(id, status string) LinkState {
	h.t.Helper()
	var got LinkState
	h.eventually("link "+status, func() bool {
		l, ok := h.link(id)
		got = l
		return ok && l.Status == status
	})
	return got
}

func (h *harness) waitTransfer(id, status string) TransferState {
	h.t.Helper()
	var got TransferState
	h.eventually("transfer "+status, func() bool {
		tr, ok := h.transfer(id)
		got = tr
		return ok && tr.Status == status
	})
	return got
}

// openReady opens a link and waits for its preview.
func (h *harness) openReady(code string) LinkState {
	h.t.Helper()
	res := h.s.OpenLink(code, SrcInput)
	if res.LinkID == "" {
		h.t.Fatalf("OpenLink: %+v", res)
	}
	return h.waitLink(res.LinkID, LinkReady)
}

// accept accepts a ready link and returns the transfer and the fake handle.
func (h *harness) accept(l LinkState) (string, *fakeHandle) {
	h.t.Helper()
	res := h.s.AcceptLink(l.ID, l.PreviewRev)
	if res.TransferID == "" {
		h.t.Fatalf("AcceptLink: %+v", res)
	}
	return res.TransferID, h.core.lastHandle()
}
