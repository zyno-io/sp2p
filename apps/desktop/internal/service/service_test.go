// SPDX-License-Identifier: MIT

package service

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/zyno-io/sp2p/appcore"
)

func TestRevIsMonotonicAndStampsItems(t *testing.T) {
	h := newHarness(t)
	l := h.openReady(testCode)
	tid, fh := h.accept(l)
	fh.ls.OnPeer("cli")
	fh.ls.OnVerifyCode("123 456")
	fh.ls.OnProgress(10, 100)
	fh.ls.OnProgress(20, 100)
	fh.ls.OnComplete(100, 5, "/tmp/x")
	h.waitTransfer(tid, StatusDone)

	evs := h.eventsCopy()
	var last int64
	for i, ev := range evs {
		if ev.Rev <= last {
			t.Fatalf("event %d: rev %d not above %d", i, ev.Rev, last)
		}
		last = ev.Rev
		switch {
		case ev.Link != nil && ev.Link.Rev != ev.Rev:
			t.Fatalf("link rev %d != event rev %d", ev.Link.Rev, ev.Rev)
		case ev.Transfer != nil && ev.Transfer.Rev != ev.Rev:
			t.Fatalf("transfer rev %d != event rev %d", ev.Transfer.Rev, ev.Rev)
		}
	}
	if snap := h.s.snapshot(); snap.Rev < last {
		t.Fatalf("snapshot rev %d below last event %d", snap.Rev, last)
	}
}

func TestOpenLinkRejectsGarbage(t *testing.T) {
	h := newHarness(t)
	res := h.s.OpenLink("not a link", SrcInput)
	if res.ErrorCode != appcore.CodeInvalidLink || res.LinkID != "" || res.ErrorMessage == "" {
		t.Fatalf("typed garbage: %+v", res)
	}
	if n := len(h.s.snapshot().Links); n != 0 {
		t.Fatalf("typed garbage created %d link cards", n)
	}
	res = h.s.OpenLink("sp2p://x/y", SrcAppleEventURL)
	if res.LinkID == "" {
		t.Fatalf("an OS link that does not parse should become a dismissable card: %+v", res)
	}
	h.s.Dismiss(res.LinkID)
	if n := len(h.s.snapshot().Links); n != 0 {
		t.Fatalf("dismissed card still listed")
	}
}

func TestCallbackBeforeStartReturns(t *testing.T) {
	h := newHarness(t)
	h.core.onSend = func(p sendParams, ls appcore.Listener) (handle, error) {
		// Callbacks may arrive before Start returns.
		ls.OnLink("https://sp2p.io/r#"+testCode, testCode)
		ls.OnPeer("web")
		return h.core.newHandle(ls), nil
	}
	id, err := h.s.SendPaths([]string{filepath.Join(t.TempDir(), "a")}, SrcPicker)
	if err != nil {
		t.Fatal(err)
	}
	tr := h.waitTransfer(id, StatusConnecting)
	if tr.ShareURL == "" || tr.PeerType != "web" {
		t.Fatalf("callbacks before Start returned were lost: %+v", tr)
	}
	var sawSend bool
	for _, r := range h.reportsCopy() {
		if r.Event == "send" && r.ID == id && r.Items == 1 {
			sawSend = true
			if r.SessionID != "k7m2p9xq" && r.Status != StatusPreparing {
				t.Fatalf("send report: %+v", r)
			}
		}
	}
	if !sawSend {
		t.Fatal("no send report")
	}
}

func TestCancelDuringSlowStartIsStoredAndApplied(t *testing.T) {
	h := newHarness(t)
	release := make(chan struct{})
	h.core.onSend = func(p sendParams, ls appcore.Listener) (handle, error) {
		<-release
		return h.core.newHandle(ls), nil
	}
	done := make(chan string, 1)
	go func() {
		id, _ := h.s.SendPaths([]string{"/x/a"}, SrcDrop)
		done <- id
	}()
	h.eventually("send entry", func() bool { return len(h.s.snapshot().Transfers) == 1 })
	id := h.s.snapshot().Transfers[0].ID
	h.s.Cancel(id) // returns at once; applied when Start returns
	close(release)
	<-done
	h.eventually("cancel applied", func() bool {
		fh := h.core.lastHandle()
		return fh != nil && fh.cancelled.Load()
	})
}

func TestApproveWaitsForHandleThenGivesUp(t *testing.T) {
	h := newHarness(t)
	release := make(chan struct{})
	h.core.onSend = func(p sendParams, ls appcore.Listener) (handle, error) {
		<-release
		return h.core.newHandle(ls), nil
	}
	go h.s.SendPaths([]string{"/x/a"}, SrcDrop)
	h.eventually("send entry", func() bool { return len(h.s.snapshot().Transfers) == 1 })
	id := h.s.snapshot().Transfers[0].ID
	start := time.Now()
	h.s.Approve(id, true) // no handle: waits readyWait, then returns without panicking
	if time.Since(start) < 200*time.Millisecond {
		t.Fatal("Approve returned before waiting for the handle")
	}
	close(release)
}

func TestSynchronousStartErrorFails(t *testing.T) {
	h := newHarness(t)
	h.core.onSend = func(sendParams, appcore.Listener) (handle, error) { return nil, coded(appcore.CodeInvalidRequest) }
	id, _ := h.s.SendPaths([]string{"/x/a"}, SrcDrop)
	tr, _ := h.transfer(id)
	if tr.Status != StatusFailed || tr.ErrorCode != appcore.CodeInvalidRequest || tr.ErrorMessage == "" {
		t.Fatalf("got %+v", tr)
	}

	h.core.onRecv = func(receiveParams, appcore.Listener) (handle, error) { return nil, coded(appcore.CodeInternal) }
	l := h.openReady(testCode)
	rid := h.s.AcceptLink(l.ID, l.PreviewRev).TransferID
	if tr, _ = h.transfer(rid); tr.Status != StatusFailed {
		t.Fatalf("receive start error: %+v", tr)
	}
}

func TestFinalStateIsImmutableAndDismissRules(t *testing.T) {
	h := newHarness(t)
	l := h.openReady(testCode)
	tid, fh := h.accept(l)
	if l2, _ := h.link(l.ID); l2.Status != LinkAccepted || l2.TransferID != tid {
		t.Fatalf("link after accept: %+v", l2)
	}

	h.s.Dismiss(tid) // not final: ignored
	if _, ok := h.transfer(tid); !ok {
		t.Fatal("a running transfer was dismissed")
	}
	h.s.Dismiss(l.ID) // accepted link: ignored
	if _, ok := h.link(l.ID); !ok {
		t.Fatal("an accepted link was dismissed")
	}

	fh.ls.OnProgress(5, 10)
	fh.ls.OnComplete(10, 7, "/saved/a")
	fh.ls.OnProgress(1, 10)
	fh.ls.OnError("network", "late", "")
	fh.ls.OnApprovalNeeded("x", 1, false, 1)
	tr := h.waitTransfer(tid, StatusDone)
	if tr.Done != 10 || tr.ErrorCode != "" || tr.Approval != nil || tr.SavedPath != "/saved/a" || tr.DurationMs != 7 {
		t.Fatalf("final state changed: %+v", tr)
	}
	if p, ok := h.s.SavedPath(tid); !ok || p != "/saved/a" {
		t.Fatalf("SavedPath = %q, %v", p, ok)
	}

	h.s.Dismiss(tid)
	if _, ok := h.transfer(tid); ok {
		t.Fatal("final transfer not removed")
	}
	if _, ok := h.link(l.ID); ok {
		t.Fatal("the accepted link should go with its transfer")
	}
	evs := h.eventsCopy()
	var removed []string
	for _, ev := range evs {
		if ev.Removed != "" {
			removed = append(removed, ev.Removed)
		}
	}
	if len(removed) != 2 {
		t.Fatalf("removed events: %v", removed)
	}
}

func TestRelayPromptOpenAnswerWithdrawn(t *testing.T) {
	h := newHarness(t)
	l := h.openReady(testCode)
	tid, fh := h.accept(l)
	fh.ls.OnPeer("cli")

	fh.ls.OnRelayPrompt()
	tr := h.waitTransfer(tid, StatusRelay)
	if !tr.Relay {
		t.Fatalf("relay flag not set: %+v", tr)
	}
	h.s.AnswerRelay(tid, true)
	tr, _ = h.transfer(tid)
	if tr.Relay || tr.Status != StatusConnecting {
		t.Fatalf("after answer: %+v", tr)
	}
	fh.mu.Lock()
	got := append([]bool(nil), fh.relays...)
	fh.mu.Unlock()
	if len(got) != 1 || !got[0] {
		t.Fatalf("relay answers = %v", got)
	}

	fh.ls.OnRelayPrompt()
	h.waitTransfer(tid, StatusRelay)
	fh.ls.OnRelayPromptClosed()
	tr = h.waitTransfer(tid, StatusConnecting)
	if tr.Relay {
		t.Fatal("withdrawn prompt left the relay flag set")
	}
}

func TestApprovalFlow(t *testing.T) {
	h := newHarness(t)
	h.core.fetch = func(string) (*appcore.Preview, error) { return nil, coded(appcore.CodeSenderOffline) }
	res := h.s.OpenLink(testCode, SrcInput)
	l := h.waitLink(res.LinkID, LinkUnavailable)
	if l.ErrorCode != appcore.CodeSenderOffline || l.ErrorMessage == "" || l.ErrorDetail == "" {
		t.Fatalf("unavailable link: %+v", l)
	}
	tid, fh := h.accept(l)
	fh.ls.OnApprovalNeeded("big.iso", -1, false, 0)
	tr := h.waitTransfer(tid, StatusApproval)
	if tr.Approval == nil || tr.Approval.Size != -1 || tr.Approval.Name != "big.iso" {
		t.Fatalf("approval: %+v", tr.Approval)
	}
	h.s.Approve(tid, true)
	tr, _ = h.transfer(tid)
	if tr.Approval != nil || tr.Status != StatusTransferring {
		t.Fatalf("after approve: %+v", tr)
	}
	if v, ok := fh.lastApproval(); !ok || !v {
		t.Fatalf("approval not passed on: %v %v", v, ok)
	}

	// A decline ends with the core's declined error.
	fh.ls.OnError(appcore.CodeDeclined, appcore.Message(appcore.CodeDeclined), "")
	tr = h.waitTransfer(tid, StatusFailed)
	if tr.ErrorCode != appcore.CodeDeclined || tr.ErrorMessage != "You declined the transfer." {
		t.Fatalf("declined: %+v", tr)
	}
}

func TestAcceptStalePreviewRevAndIdempotency(t *testing.T) {
	h := newHarness(t)
	l := h.openReady(testCode)
	if res := h.s.AcceptLink(l.ID, l.PreviewRev-1); res.ErrorCode != CodeStalePreview || res.TransferID != "" {
		t.Fatalf("stale accept: %+v", res)
	}
	if res := h.s.AcceptLink("nope", 1); res.ErrorCode != CodeNotFound {
		t.Fatalf("missing link: %+v", res)
	}
	first := h.s.AcceptLink(l.ID, l.PreviewRev)
	second := h.s.AcceptLink(l.ID, l.PreviewRev)
	if first.TransferID == "" || first.TransferID != second.TransferID {
		t.Fatalf("accept not idempotent: %+v %+v", first, second)
	}
	if n := len(h.core.recvs); n != 1 {
		t.Fatalf("StartReceive called %d times", n)
	}
}

func TestApprovedPreviewIsTheStoredPointer(t *testing.T) {
	h := newHarness(t)
	p := &appcore.Preview{Name: "a.txt", Size: 5, FileCount: 1}
	h.core.fetch = func(string) (*appcore.Preview, error) { return p, nil }
	l := h.openReady(testCode)
	if l.Name != "a.txt" || l.Size != 5 || l.DestDir != h.dest {
		t.Fatalf("link: %+v", l)
	}
	h.accept(l)
	if got := h.core.recvs[0].Approved; got != p {
		t.Fatalf("approved preview %p is not the stored preview %p", got, p)
	}
	if h.core.recvs[0].OutputDir != h.dest {
		t.Fatalf("OutputDir = %q", h.core.recvs[0].OutputDir)
	}
}

func TestUnavailableLinkPassesNoPreview(t *testing.T) {
	h := newHarness(t)
	h.core.fetch = func(string) (*appcore.Preview, error) { return nil, coded(appcore.CodeNetwork) }
	res := h.s.OpenLink(testCode, SrcInput)
	l := h.waitLink(res.LinkID, LinkUnavailable)
	h.accept(l)
	if h.core.recvs[0].Approved != nil {
		t.Fatal("accept anyway must not pass a preview")
	}
}

func TestInvalidLinkNeverStartsReceive(t *testing.T) {
	h := newHarness(t)
	h.core.fetch = func(string) (*appcore.Preview, error) { return nil, coded(appcore.CodePreviewInvalid) }
	res := h.s.OpenLink(testCode, SrcInput)
	l := h.waitLink(res.LinkID, LinkInvalid)
	if l.ErrorMessage != "The code doesn't match. Check the link." {
		t.Fatalf("copy = %q", l.ErrorMessage)
	}
	if r := h.s.AcceptLink(l.ID, l.PreviewRev); r.ErrorCode != CodeInvalidState {
		t.Fatalf("accept of an invalid link: %+v", r)
	}
	if len(h.core.recvs) != 0 {
		t.Fatal("StartReceive was called for an invalid link")
	}
	h.s.Dismiss(l.ID)
	if _, ok := h.link(l.ID); ok {
		t.Fatal("dead link not dismissed")
	}
}

func TestLatePreviewAfterDeclineIsDropped(t *testing.T) {
	h := newHarness(t)
	gate := make(chan struct{})
	h.core.fetch = func(string) (*appcore.Preview, error) {
		<-gate
		return &appcore.Preview{Name: "late"}, nil
	}
	res := h.s.OpenLink(testCode, SrcInput)
	h.eventually("fetch started", func() bool { return h.core.fetchN.Load() == 1 })
	h.s.DeclineLink(res.LinkID)
	n := len(h.eventsCopy())
	close(gate)
	time.Sleep(50 * time.Millisecond)
	if _, ok := h.link(res.LinkID); ok {
		t.Fatal("declined link came back")
	}
	for _, ev := range h.eventsCopy()[n:] {
		if ev.Link != nil && ev.Link.ID == res.LinkID {
			t.Fatalf("late preview emitted: %+v", ev.Link)
		}
	}
}

func TestRetryDropsTheOlderFetch(t *testing.T) {
	h := newHarness(t)
	var calls atomic.Int32
	gate := make(chan struct{})
	h.core.fetch = func(string) (*appcore.Preview, error) {
		if calls.Add(1) == 1 {
			<-gate
			return nil, coded(appcore.CodeSenderOffline)
		}
		return &appcore.Preview{Name: "second"}, nil
	}
	res := h.s.OpenLink(testCode, SrcInput)
	h.eventually("first fetch", func() bool { return calls.Load() == 1 })
	// Retry only applies to unavailable links, so force one.
	h.s.mu.Lock()
	h.s.links[res.LinkID].st.Status = LinkUnavailable
	h.s.mu.Unlock()
	h.s.RetryPreview(res.LinkID)
	h.waitLink(res.LinkID, LinkReady)
	close(gate)
	time.Sleep(50 * time.Millisecond)
	if l2, _ := h.link(res.LinkID); l2.Name != "second" || l2.Status != LinkReady {
		t.Fatalf("older fetch overwrote the newer one: %+v", l2)
	}
}

func TestMaxBytes(t *testing.T) {
	h := newHarness(t)
	cases := []struct {
		free uint64
		want int64
	}{
		{10 << 30, 10<<30 - 256<<20},
		{4 << 40, 1 << 40},
		{100 << 20, 1},
		{256 << 20, 1},
	}
	for _, c := range cases {
		h.free.Store(c.free)
		if got := h.s.maxBytes("/d"); got != c.want {
			t.Errorf("free %d: got %d want %d", c.free, got, c.want)
		}
	}
	h.s.cfg.freeSpace = func(string) (uint64, error) { return 0, os.ErrNotExist }
	if got := h.s.maxBytes("/d"); got != 64<<30 {
		t.Errorf("fallback = %d", got)
	}
	h.free.Store(10 << 30)
	h.s.cfg.freeSpace = func(string) (uint64, error) { return h.free.Load(), nil }
	l := h.openReady(testCode)
	h.accept(l)
	if got := h.core.recvs[0].MaxBytes; got != 10<<30-256<<20 {
		t.Errorf("MaxBytes passed to the core = %d", got)
	}
}

func TestSetDestination(t *testing.T) {
	h := newHarness(t)
	l := h.openReady(testCode)
	dir := t.TempDir()
	if err := h.s.SetDestination(l.ID, "relative"); err == nil {
		t.Fatal("relative destination accepted")
	}
	if err := h.s.SetDestination(l.ID, filepath.Join(dir, "missing")); err == nil {
		t.Fatal("missing destination accepted")
	}
	f := filepath.Join(dir, "file")
	if err := os.WriteFile(f, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := h.s.SetDestination(l.ID, f); err == nil {
		t.Fatal("a file was accepted as a destination")
	}
	if err := h.s.SetDestination(l.ID, dir); err != nil {
		t.Fatal(err)
	}
	l2, _ := h.link(l.ID)
	h.s.AcceptLink(l.ID, l2.PreviewRev)
	if h.core.recvs[0].OutputDir != dir {
		t.Fatalf("OutputDir = %q", h.core.recvs[0].OutputDir)
	}
}

func TestStatusFollowsEventsNotPhases(t *testing.T) {
	h := newHarness(t)
	l := h.openReady(testCode)
	tid, fh := h.accept(l)
	// Receive phases are not linear: transferring comes before approval.
	fh.ls.OnPhase("transferring")
	fh.ls.OnPhase("awaiting_approval")
	tr, _ := h.transfer(tid)
	if tr.Status != StatusConnecting || tr.Phase != "awaiting_approval" {
		t.Fatalf("phases changed the status: %+v", tr)
	}
	fh.ls.OnConnection("tcp", "trying", false, "")
	if tr, _ = h.transfer(tid); tr.Method != "" {
		t.Fatalf("method set before connected: %q", tr.Method)
	}
	// "connected" is per-method progress and does not decide the route.
	fh.ls.OnConnection("webrtc", "connected", true, "WebRTC")
	if tr, _ = h.transfer(tid); tr.Method != "" || tr.Relayed {
		t.Fatalf("connected set the route: %q relayed = %v", tr.Method, tr.Relayed)
	}
	fh.ls.OnConnection("tcp", "selected", false, "")
	fh.ls.OnConnection("webrtc", "connected", true, "WebRTC") // a loser, late
	if tr, _ = h.transfer(tid); tr.Method != "tcp" || tr.Relayed {
		t.Fatalf("method = %q relayed = %v", tr.Method, tr.Relayed)
	}
	fh.ls.OnConnection("webrtc", "selected", true, "")
	if tr, _ = h.transfer(tid); tr.Method != "webrtc" || !tr.Relayed {
		t.Fatalf("method = %q relayed = %v", tr.Method, tr.Relayed)
	}
	fh.ls.OnConnection("udp", "selected", true, "")
	if tr, _ = h.transfer(tid); tr.Method != "webrtc" {
		t.Fatalf("unknown method token accepted: %q", tr.Method)
	}
	fh.ls.OnUpdateAvailable("1.2.0")
	fh.ls.OnUpdateAvailable("1.10.0")
	fh.ls.OnUpdateAvailable("1.9.0") // older: keeps the maximum
	fh.ls.OnUpdateAvailable("not a version")
	if got := h.s.snapshot().UpdateAvailable; got != "1.10.0" {
		t.Fatalf("snapshot update = %q", got)
	}
	var updates []string
	for _, ev := range h.eventsCopy() {
		if ev.UpdateAvailable != "" {
			updates = append(updates, ev.UpdateAvailable)
		}
	}
	if len(updates) != 2 || updates[0] != "1.2.0" || updates[1] != "1.10.0" {
		t.Fatalf("update events = %v, want [1.2.0 1.10.0]", updates)
	}
	fh.ls.OnProgress(1, 10)
	if tr, _ = h.transfer(tid); tr.Status != StatusTransferring {
		t.Fatalf("status = %q", tr.Status)
	}
}

func TestSendRearmAndSignaling(t *testing.T) {
	h := newHarness(t)
	id, _ := h.s.SendPaths([]string{"/x/a"}, SrcDrop)
	fh := h.core.lastHandle()
	fh.ls.OnLink("https://sp2p.io/r#"+testCode, testCode)
	tr := h.waitTransfer(id, StatusWaiting)
	if tr.ShareURL == "" {
		t.Fatal("no share URL")
	}
	if u, ok := h.s.ShareURL(id); !ok || u != tr.ShareURL {
		t.Fatalf("ShareURL = %q, %v", u, ok)
	}
	if tr.ExpiresMs != 0 {
		t.Fatalf("ExpiresMs = %d before OnLinkExpiry", tr.ExpiresMs)
	}
	fh.ls.OnLinkExpiry(1_900_000_000_000)
	if tr, _ = h.transfer(id); tr.ExpiresMs != 1_900_000_000_000 {
		t.Fatalf("ExpiresMs = %d", tr.ExpiresMs)
	}
	fh.ls.OnPeer("cli")
	fh.ls.OnVerifyCode("111 222")
	h.waitTransfer(id, StatusConnecting)
	fh.ls.OnRearm("peer_left", 1, 3)
	tr = h.waitTransfer(id, StatusWaiting)
	if tr.Rearm == nil || tr.Rearm.Attempt != 1 || tr.VerifyCode != "" || tr.PeerType != "" {
		t.Fatalf("after re-arm: %+v", tr)
	}
	fh.ls.OnSignaling("reconnecting")
	if tr, _ = h.transfer(id); tr.Signaling != "reconnecting" {
		t.Fatalf("signaling = %q", tr.Signaling)
	}
	fh.ls.OnSignaling("reconnected")
	if tr, _ = h.transfer(id); tr.Signaling != "" {
		t.Fatalf("signaling = %q", tr.Signaling)
	}
	if _, ok := h.s.ShareURL("nope"); ok {
		t.Fatal("ShareURL for a missing transfer")
	}
}

func TestShutdownCancelsAndWaits(t *testing.T) {
	h := newHarness(t)
	id, _ := h.s.SendPaths([]string{"/x/a"}, SrcDrop)
	fh := h.core.lastHandle()
	fh.ls.OnLink("https://sp2p.io/r#"+testCode, testCode)
	h.waitTransfer(id, StatusWaiting)

	go func() {
		for !fh.cancelled.Load() {
			time.Sleep(time.Millisecond)
		}
		time.Sleep(20 * time.Millisecond)
		fh.ls.OnError(appcore.CodeCancelled, "cancelled", "")
	}()
	start := time.Now()
	h.s.Shutdown(2 * time.Second)
	if time.Since(start) > time.Second {
		t.Fatal("Shutdown did not return once the transfer ended")
	}
	tr, _ := h.transfer(id)
	if tr.Status != StatusCancelled {
		t.Fatalf("status = %q", tr.Status)
	}
	if res := h.s.OpenLink(codeFor(1), SrcInput); res.ErrorCode != CodeInvalidState {
		t.Fatalf("OpenLink after Shutdown: %+v", res)
	}
	if _, err := h.s.SendPaths([]string{"/x/b"}, SrcDrop); err == nil {
		t.Fatal("SendPaths after Shutdown")
	}
}

func TestShutdownGraceIsBounded(t *testing.T) {
	h := newHarness(t)
	h.s.SendPaths([]string{"/x/a"}, SrcDrop) // never finishes
	start := time.Now()
	h.s.Shutdown(100 * time.Millisecond)
	if d := time.Since(start); d < 90*time.Millisecond || d > time.Second {
		t.Fatalf("Shutdown took %v", d)
	}
}

func TestFrontendReadyIsReportedOnce(t *testing.T) {
	h := newHarness(t)
	h.s.snapshot()
	h.s.snapshot()
	n := 0
	for _, r := range h.reportsCopy() {
		if r.Event == "frontend_ready" {
			n++
		}
	}
	if n != 1 {
		t.Fatalf("frontend_ready reported %d times", n)
	}
}

func TestErrorCopy(t *testing.T) {
	for _, c := range []string{CodeStalePreview, CodeInvalidState, CodeInvalidDestination, CodeNotFound, CodeTooMany} {
		if _, ok := errorCopy[c]; !ok {
			t.Errorf("no copy for %q", c)
		}
	}
	if got := copyFor(appcore.CodePeerLeft); got != appcore.Message(appcore.CodePeerLeft) {
		t.Errorf("core code copy = %q", got)
	}
	if got := copyFor("something_new"); got != "Something went wrong." {
		t.Errorf("unknown code copy = %q", got)
	}
}

func TestErrorTexts(t *testing.T) {
	// An appcore error: its message is shown, its detail kept apart.
	_, perr := appcore.ParseLink("not a link", "https://sp2p.io")
	msg, detail := errorTexts(perr, appcore.ErrorCode(perr))
	if msg != appcore.Message(appcore.CodeInvalidLink) || detail == "" || detail == msg {
		t.Errorf("appcore error: %q / %q", msg, detail)
	}
	// Anything else: the code's copy, with the raw text as detail.
	msg, detail = errorTexts(errors.New("boom"), appcore.CodeNetwork)
	if msg != appcore.Message(appcore.CodeNetwork) || detail != "boom" {
		t.Errorf("foreign error: %q / %q", msg, detail)
	}
}

func TestListenerErrorKeepsMessageAndDetail(t *testing.T) {
	h := newHarness(t)
	id, _ := h.s.SendPaths([]string{"/x/a"}, SrcDrop)
	fh := h.core.lastHandle()
	fh.ls.OnError(appcore.CodeNetwork, "Network problem. Check your connection.", "dial tcp: refused")
	tr := h.waitTransfer(id, StatusFailed)
	if tr.ErrorMessage != "Network problem. Check your connection." || tr.ErrorDetail != "dial tcp: refused" {
		t.Fatalf("message %q, detail %q", tr.ErrorMessage, tr.ErrorDetail)
	}
}

func TestDeclineCancelsTheInFlightPreview(t *testing.T) {
	h := newHarness(t)
	started := make(chan struct{})
	h.core.fetch = func(string) (*appcore.Preview, error) { return nil, nil } // replaced by fetchC
	h.core.fetchC = func(_ string, cancelled <-chan struct{}) (*appcore.Preview, error) {
		close(started)
		<-cancelled
		return nil, coded(appcore.CodeCancelled)
	}
	res := h.s.OpenLink("https://sp2p.io/r#"+testCode, SrcPaste)
	<-started
	h.s.DeclineLink(res.LinkID)
	h.eventually("fetch cancelled", func() bool { return h.core.cancelN.Load() == 1 })
	if len(h.s.snapshot().Links) != 0 {
		t.Fatal("declined link still listed")
	}
}

func TestUpdateNoticeIgnoredFromOtherServers(t *testing.T) {
	h := newHarness(t)
	res := h.s.OpenLink("https://evil.example/r#"+testCode, SrcPaste)
	var l LinkState
	h.eventually("hostile link ready", func() bool {
		var ok bool
		l, ok = h.link(res.LinkID)
		return ok && l.Status == LinkReady
	})
	if l.DefaultServer {
		t.Fatal("test needs a non-default server link")
	}
	_, fh := h.accept(l)
	fh.ls.OnUpdateAvailable("99.0.0")
	if got := h.s.snapshot().UpdateAvailable; got != "" {
		t.Fatalf("a non-default server planted update %q", got)
	}
}

// awakeCalls records KeepAwake calls; flush runs on the calling goroutine
// after each state change, so the log is complete once a call returns.
func (h *harness) awakeCalls() func() []bool {
	var mu sync.Mutex
	var calls []bool
	h.s.cfg.KeepAwake = func(a bool) { mu.Lock(); calls = append(calls, a); mu.Unlock() }
	return func() []bool { mu.Lock(); defer mu.Unlock(); return append([]bool(nil), calls...) }
}

func wantCalls(t *testing.T, got []bool, want ...bool) {
	t.Helper()
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("KeepAwake calls = %v, want %v", got, want)
	}
}

func TestKeepAwakeSendLifecycle(t *testing.T) {
	h := newHarness(t)
	calls := h.awakeCalls()
	id, _ := h.s.SendPaths([]string{"/x/a"}, SrcDrop)
	fh := h.core.lastHandle()
	fh.ls.OnLink("https://sp2p.io/r#"+testCode, testCode)
	h.waitTransfer(id, StatusWaiting)
	wantCalls(t, calls()) // waiting does not hold
	fh.ls.OnPeer("cli")
	h.waitTransfer(id, StatusConnecting)
	wantCalls(t, calls(), true)
	fh.ls.OnProgress(1, 10)
	h.waitTransfer(id, StatusTransferring)
	wantCalls(t, calls(), true)
	fh.ls.OnComplete(10, 5, "")
	h.waitTransfer(id, StatusDone)
	wantCalls(t, calls(), true, false)
}

func TestKeepAwakeOverlappingTransfers(t *testing.T) {
	h := newHarness(t)
	calls := h.awakeCalls()
	a, _ := h.s.SendPaths([]string{"/x/a"}, SrcDrop)
	fa := h.core.lastHandle()
	b, _ := h.s.SendPaths([]string{"/x/b"}, SrcDrop)
	fb := h.core.lastHandle()
	fa.ls.OnPeer("cli")
	fb.ls.OnPeer("cli")
	h.waitTransfer(a, StatusConnecting)
	h.waitTransfer(b, StatusConnecting)
	wantCalls(t, calls(), true)
	fa.ls.OnComplete(1, 1, "")
	h.waitTransfer(a, StatusDone)
	wantCalls(t, calls(), true)
	fb.ls.OnComplete(1, 1, "")
	h.waitTransfer(b, StatusDone)
	wantCalls(t, calls(), true, false)
}

func TestKeepAwakeFailureFromConnecting(t *testing.T) {
	h := newHarness(t)
	calls := h.awakeCalls()
	l := h.openReady(testCode)
	tid, fh := h.accept(l) // receives start in connecting
	wantCalls(t, calls(), true)
	fh.ls.OnError(appcore.CodeInternal, "boom", "")
	h.waitTransfer(tid, StatusFailed)
	wantCalls(t, calls(), true, false)
}

func TestUpdaterStatusInSnapshotAndEvents(t *testing.T) {
	h := newHarness(t)
	h.s.SetUpdateState("1.4.0", "", "")
	h.s.SetUpdateState("1.4.0", "1.4.0", "")
	snap := h.s.snapshot()
	if snap.UpdateAvailable != "1.4.0" || snap.UpdateReady != "1.4.0" || snap.UpdateError != "" {
		t.Fatalf("snapshot = %+v", snap)
	}
	// A lower version never lowers the known highest one.
	h.s.SetUpdateState("1.3.0", "", "The update could not be verified.")
	snap = h.s.snapshot()
	if snap.UpdateAvailable != "1.4.0" || snap.UpdateReady != "" || snap.UpdateError == "" {
		t.Fatalf("snapshot = %+v", snap)
	}
	var full int
	for _, ev := range h.eventsCopy() {
		if ev.UpdateStatus {
			full++
		}
	}
	if full != 3 {
		t.Fatalf("status events = %d, want 3", full)
	}
}

func TestBusyWhileATransferIsActive(t *testing.T) {
	h := newHarness(t)
	if h.s.Busy() {
		t.Fatal("idle service is busy")
	}
	h.s.SendPaths([]string{"/x/a"}, SrcDrop)
	if !h.s.Busy() {
		t.Fatal("a live share link is not busy")
	}
	h.core.lastHandle().ls.OnError("network", "gone", "")
	h.eventually("send finished", func() bool { return !h.s.Busy() })
}

func TestStepsFollowTheCore(t *testing.T) {
	h := newHarness(t)
	id, _ := h.s.SendPaths([]string{"/x/a"}, SrcDrop)
	fh := h.core.lastHandle()
	want := func(step string) TransferState {
		t.Helper()
		tr, _ := h.transfer(id)
		if tr.Step != step {
			t.Fatalf("step = %q, want %q", tr.Step, step)
		}
		return tr
	}
	fh.ls.OnPhase("connecting")
	want(StepServer)
	fh.ls.OnPhase("registered")
	fh.ls.OnLink("https://sp2p.io/r#"+testCode, testCode)
	want(StepPeer)
	fh.ls.OnPeer("browser")
	fh.ls.OnPhase("peer_joined") // never goes back
	want(StepKeys)
	fh.ls.OnVerifyCode("111 222")
	fh.ls.OnConnection("tcp", "failed", false, "x")
	fh.ls.OnConnection("webrtc", "trying", false, "x")
	if tr := want(StepRoute); tr.TCPState != "failed" || tr.WebRTCState != "trying" {
		t.Fatalf("attempts = %q, %q", tr.TCPState, tr.WebRTCState)
	}
	fh.ls.OnRearm("peer_left", 1, 3)
	if tr := want(StepPeer); tr.TCPState != "" || tr.WebRTCState != "" {
		t.Fatalf("attempts kept after a re-arm: %+v", tr)
	}
	fh.ls.OnPhase("p2p_connected")
	want(StepData)
}

func TestReceiverJoinsAfterReachingTheServer(t *testing.T) {
	h := newHarness(t)
	tid, fh := h.accept(h.openReady(testCode))
	if tr, _ := h.transfer(tid); tr.Step != StepServer {
		t.Fatalf("step = %q", tr.Step)
	}
	fh.ls.OnPhase("key_exchange") // sent before the session is joined
	if tr, _ := h.transfer(tid); tr.Step != StepPeer {
		t.Fatalf("step = %q", tr.Step)
	}
	fh.ls.OnPeer("cli")
	if tr, _ := h.transfer(tid); tr.Step != StepKeys {
		t.Fatalf("step = %q", tr.Step)
	}
}

func TestSpeedFollowsRecentProgress(t *testing.T) {
	h := newHarness(t)
	tid, fh := h.accept(h.openReady(testCode))
	speed := func() int64 { tr, _ := h.transfer(tid); return tr.SpeedBps }
	fh.ls.OnProgress(0, 10_000)
	if speed() != 0 {
		t.Fatalf("speed from one sample: %d", speed())
	}
	done := int64(0)
	step := func(n int, perSecond int64) {
		for range n {
			h.clk.advance(time.Second)
			done += perSecond
			fh.ls.OnProgress(done, 10_000)
		}
	}
	step(10, 100)
	if speed() != 100 {
		t.Fatalf("speed = %d, want 100", speed())
	}
	step(6, 1000) // the old speed leaves the window
	if speed() != 1000 {
		t.Fatalf("speed = %d, want 1000", speed())
	}
}
