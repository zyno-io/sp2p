// SPDX-License-Identifier: MIT

package service

import (
	"bytes"
	"crypto/rand"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/zyno-io/sp2p/internal/server"
)

// Real appcore plus an in-process signaling server. The server import is
// allowed in tests only; shipped code imports appcore alone.

type testServer struct {
	url        string
	noFileInfo atomic.Bool
}

func startServer(t *testing.T) *testServer {
	t.Helper()
	srv, err := server.New(server.Config{Addr: ":0", BaseURL: "http://localhost", ConfigDir: t.TempDir()})
	if err != nil {
		t.Fatalf("server.New: %v", err)
	}
	ts := &testServer{}
	hs := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if ts.noFileInfo.Load() && r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/api/file-info/") {
			http.NotFound(w, r)
			return
		}
		srv.Handler().ServeHTTP(w, r)
	}))
	t.Cleanup(hs.Close)
	ts.url = hs.URL
	return ts
}

// side is one real Service with a record of everything it emitted.
type side struct {
	svc     *Service
	dest    string
	mu      sync.Mutex
	events  []StateEvent
	reports []ReportEvent
}

func newSide(t *testing.T, ts *testServer) *side {
	t.Helper()
	sd := &side{dest: t.TempDir()}
	sd.svc = New(Config{
		ServerURL:    ts.url,
		AppVersion:   "0.0.0-test",
		DownloadsDir: sd.dest,
		Emit:         func(ev StateEvent) { sd.mu.Lock(); sd.events = append(sd.events, ev); sd.mu.Unlock() },
		Report:       func(r ReportEvent) { sd.mu.Lock(); sd.reports = append(sd.reports, r); sd.mu.Unlock() },
	})
	t.Cleanup(func() { sd.svc.Shutdown(3 * time.Second) })
	return sd
}

func (sd *side) transfer(id string) (TransferState, bool) {
	for _, tr := range sd.svc.snapshot().Transfers {
		if tr.ID == id {
			return tr, true
		}
	}
	return TransferState{}, false
}

func (sd *side) link(id string) (LinkState, bool) {
	for _, l := range sd.svc.snapshot().Links {
		if l.ID == id {
			return l, true
		}
	}
	return LinkState{}, false
}

func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(60 * time.Second)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", what)
}

func (sd *side) waitTransfer(t *testing.T, id, status string) TransferState {
	t.Helper()
	var got TransferState
	waitFor(t, "transfer "+status, func() bool {
		tr, ok := sd.transfer(id)
		got = tr
		if ok && tr.Status != status && (tr.Status == StatusFailed || tr.Status == StatusCancelled) && status != tr.Status {
			t.Fatalf("transfer ended as %s (%s) waiting for %s", tr.Status, tr.ErrorCode, status)
		}
		return ok && tr.Status == status
	})
	return got
}

func (sd *side) waitLink(t *testing.T, id, status string) LinkState {
	t.Helper()
	var got LinkState
	waitFor(t, "link "+status, func() bool {
		l, ok := sd.link(id)
		got = l
		return ok && l.Status == status
	})
	return got
}

func (sd *side) sawStatus(id, status string) bool {
	sd.mu.Lock()
	defer sd.mu.Unlock()
	for _, ev := range sd.events {
		if ev.Transfer != nil && ev.Transfer.ID == id && ev.Transfer.Status == status {
			return true
		}
	}
	return false
}

func randomFile(t *testing.T, path string, size int) []byte {
	t.Helper()
	data := make([]byte, size)
	_, _ = rand.Read(data)
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	return data
}

func startSend(t *testing.T, sd *side, paths ...string) TransferState {
	t.Helper()
	id, err := sd.svc.SendPaths(paths, SrcPicker)
	if err != nil {
		t.Fatal(err)
	}
	return sd.waitTransfer(t, id, StatusWaiting)
}

func TestAppToAppFile(t *testing.T) {
	ts := startServer(t)
	snd, rcv := newSide(t, ts), newSide(t, ts)
	src := filepath.Join(t.TempDir(), "payload.bin")
	data := randomFile(t, src, 3<<20)

	sender := startSend(t, snd, src)
	if !strings.HasPrefix(sender.ShareURL, ts.url+"/r#") {
		t.Fatalf("share URL %q", sender.ShareURL)
	}
	res := rcv.svc.OpenLink(sender.ShareURL, SrcPaste)
	l := rcv.waitLink(t, res.LinkID, LinkReady)
	if l.Name != "payload.bin" || l.Size != int64(len(data)) || !l.PostQuantum || !l.DefaultServer {
		t.Fatalf("preview: %+v", l)
	}
	acc := rcv.svc.AcceptLink(l.ID, l.PreviewRev)
	rt := rcv.waitTransfer(t, acc.TransferID, StatusDone)
	st := snd.waitTransfer(t, sender.ID, StatusDone)

	got, err := os.ReadFile(rt.SavedPath)
	if err != nil || !bytes.Equal(got, data) {
		t.Fatalf("received file differs: %v", err)
	}
	if rt.SavedPath != filepath.Join(rcv.dest, "payload.bin") {
		t.Fatalf("saved to %q", rt.SavedPath)
	}
	if rcv.sawStatus(acc.TransferID, StatusApproval) {
		t.Fatal("an approved preview asked again")
	}
	if rt.VerifyCode == "" || rt.VerifyCode != st.VerifyCode {
		t.Fatalf("verify codes %q vs %q", rt.VerifyCode, st.VerifyCode)
	}
	if rt.Method != "tcp" && rt.Method != "webrtc" {
		t.Fatalf("method = %q", rt.Method)
	}
	if p, ok := rcv.svc.SavedPath(acc.TransferID); !ok || p != rt.SavedPath {
		t.Fatalf("SavedPath: %q %v", p, ok)
	}
}

func TestAppToAppFolder(t *testing.T) {
	ts := startServer(t)
	snd, rcv := newSide(t, ts), newSide(t, ts)
	dir := filepath.Join(t.TempDir(), "tree")
	if err := os.MkdirAll(filepath.Join(dir, "sub"), 0o700); err != nil {
		t.Fatal(err)
	}
	a := randomFile(t, filepath.Join(dir, "a.bin"), 100_000)
	b := randomFile(t, filepath.Join(dir, "sub", "b.bin"), 5000)
	if err := os.WriteFile(filepath.Join(dir, "empty"), nil, 0o600); err != nil {
		t.Fatal(err)
	}

	sender := startSend(t, snd, dir)
	l := rcv.waitLink(t, rcv.svc.OpenLink(sender.ShareURL, SrcPaste).LinkID, LinkReady)
	if !l.IsFolder || l.FileCount != 3 {
		t.Fatalf("preview: %+v", l)
	}
	rt := rcv.waitTransfer(t, rcv.svc.AcceptLink(l.ID, l.PreviewRev).TransferID, StatusDone)
	for name, want := range map[string][]byte{"a.bin": a, "sub/b.bin": b, "empty": nil} {
		got, err := os.ReadFile(filepath.Join(rt.SavedPath, filepath.FromSlash(name)))
		if err != nil || !bytes.Equal(got, want) {
			t.Fatalf("%s: %v", name, err)
		}
	}
}

func TestAppToAppDeclineAndCancel(t *testing.T) {
	ts := startServer(t)
	snd, rcv := newSide(t, ts), newSide(t, ts)
	src := filepath.Join(t.TempDir(), "p.bin")
	randomFile(t, src, 10_000)
	sender := startSend(t, snd, src)

	l := rcv.waitLink(t, rcv.svc.OpenLink(sender.ShareURL, SrcPaste).LinkID, LinkReady)
	rcv.svc.DeclineLink(l.ID)
	time.Sleep(100 * time.Millisecond)
	if tr, _ := snd.transfer(sender.ID); tr.Status != StatusWaiting {
		t.Fatalf("a declined preview disturbed the sender: %s", tr.Status)
	}

	snd.svc.Cancel(sender.ID)
	snd.waitTransfer(t, sender.ID, StatusCancelled)
	again := rcv.svc.OpenLink(sender.ShareURL, SrcPaste)
	waitFor(t, "re-opened link to settle", func() bool {
		l, ok := rcv.link(again.LinkID)
		return ok && l.Status != LinkLoading
	})
	if l, _ := rcv.link(again.LinkID); l.Status == LinkReady {
		t.Fatal("a cancelled link still previews")
	}
}

func TestNoPreviewServerAsksForApproval(t *testing.T) {
	ts := startServer(t)
	ts.noFileInfo.Store(true)
	snd, rcv := newSide(t, ts), newSide(t, ts)
	src := filepath.Join(t.TempDir(), "p.bin")
	data := randomFile(t, src, 50_000)
	sender := startSend(t, snd, src)

	l := rcv.waitLink(t, rcv.svc.OpenLink(sender.ShareURL, SrcPaste).LinkID, LinkUnavailable)
	acc := rcv.svc.AcceptLink(l.ID, l.PreviewRev)
	tr := rcv.waitTransfer(t, acc.TransferID, StatusApproval)
	if tr.Approval == nil || tr.Approval.Name != "p.bin" || tr.Approval.Size != int64(len(data)) {
		t.Fatalf("approval: %+v", tr.Approval)
	}
	rcv.svc.Approve(acc.TransferID, true)
	rt := rcv.waitTransfer(t, acc.TransferID, StatusDone)
	if got, err := os.ReadFile(rt.SavedPath); err != nil || !bytes.Equal(got, data) {
		t.Fatalf("received file differs: %v", err)
	}
}

func TestNoPreviewDeclineEndsAsDeclined(t *testing.T) {
	ts := startServer(t)
	ts.noFileInfo.Store(true)
	snd, rcv := newSide(t, ts), newSide(t, ts)
	src := filepath.Join(t.TempDir(), "p.bin")
	randomFile(t, src, 1000)
	sender := startSend(t, snd, src)
	l := rcv.waitLink(t, rcv.svc.OpenLink(sender.ShareURL, SrcPaste).LinkID, LinkUnavailable)
	acc := rcv.svc.AcceptLink(l.ID, l.PreviewRev)
	rcv.waitTransfer(t, acc.TransferID, StatusApproval)
	rcv.svc.Approve(acc.TransferID, false)
	rt := rcv.waitTransfer(t, acc.TransferID, StatusFailed)
	if rt.ErrorCode != "declined" || rt.ErrorMessage != "You declined the transfer." {
		t.Fatalf("declined: %+v", rt)
	}
	if entries, _ := os.ReadDir(rcv.dest); len(entries) != 0 {
		t.Fatalf("a declined transfer wrote %d files", len(entries))
	}
}

func TestWrongCodeIsInvalid(t *testing.T) {
	ts := startServer(t)
	snd, rcv := newSide(t, ts), newSide(t, ts)
	src := filepath.Join(t.TempDir(), "p.bin")
	randomFile(t, src, 1000)
	sender := startSend(t, snd, src)

	code := sender.ShareURL[strings.Index(sender.ShareURL, "#")+1:]
	i := len(code) - 8
	wrong := code[:i] + string(rune(map[bool]byte{true: 'a', false: 'b'}[code[i] != 'a'])) + code[i+1:]
	res := rcv.svc.OpenLink(wrong, SrcInput)
	if res.LinkID == "" {
		return // refused while parsing: fine
	}
	l := rcv.waitLink(t, res.LinkID, LinkInvalid)
	if l.ErrorCode == "" || l.ErrorMessage == "" {
		t.Fatalf("invalid link: %+v", l)
	}
}

// ── leak test ────────────────────────────────────────────────────────────

func TestNoCodeOrSeedLeavesTheService(t *testing.T) {
	ts := startServer(t)
	snd, rcv := newSide(t, ts), newSide(t, ts)
	src := filepath.Join(t.TempDir(), "p.bin")
	randomFile(t, src, 20_000)
	sender := startSend(t, snd, src)
	code := sender.ShareURL[strings.Index(sender.ShareURL, "#")+1:]
	_, seed, ok := strings.Cut(code, "-")
	if !ok || len(seed) < 16 {
		t.Fatalf("unexpected code shape")
	}

	var blobs [][]byte
	enc := func(v any) { b, _ := json.Marshal(v); blobs = append(blobs, b) }

	// A full receive from the full link, one from the bare code, a decline,
	// and a wrong code: every path that handles the code.
	res := rcv.svc.OpenLink(sender.ShareURL, SrcPaste)
	enc(res)
	l := rcv.waitLink(t, res.LinkID, LinkReady)
	rcv.svc.DeclineLink(l.ID)

	res = rcv.svc.OpenLink(code, SrcInput)
	enc(res)
	l = rcv.waitLink(t, res.LinkID, LinkReady)
	enc(l)
	acc := rcv.svc.AcceptLink(l.ID, l.PreviewRev)
	enc(acc)
	rcv.waitTransfer(t, acc.TransferID, StatusDone)
	snd.waitTransfer(t, sender.ID, StatusDone)

	enc(rcv.svc.OpenLink("garbage "+code, SrcInput))
	enc(rcv.svc.OpenLink(code[:len(code)-3], SrcInput))
	rcv.svc.HandleArgs([]string{"sp2p://127.0.0.1:1/r#" + code[:len(code)-1]}, "/", SrcArgv)

	rcv.svc.UI().AppInfo()
	enc(rcv.svc.UI().AppInfo())
	enc(rcv.svc.snapshot())
	rcv.mu.Lock()
	enc(rcv.events)
	enc(rcv.reports)
	rcv.mu.Unlock()

	// The sender's side: everything but its own share URL.
	snd.mu.Lock()
	for _, ev := range snd.events {
		if ev.Transfer != nil {
			c := *ev.Transfer
			c.ShareURL = ""
			ev.Transfer = &c
		}
		enc(ev)
	}
	enc(snd.reports)
	snd.mu.Unlock()

	for i, b := range blobs {
		if bytes.Contains(b, []byte(seed)) || bytes.Contains(b, []byte(code)) {
			t.Fatalf("blob %d contains the code or seed: %.200s", i, b)
		}
	}
	if len(blobs) < 8 {
		t.Fatalf("only %d blobs checked", len(blobs))
	}
}

func TestSendShareURLOnlyInSendState(t *testing.T) {
	ts := startServer(t)
	snd, rcv := newSide(t, ts), newSide(t, ts)
	src := filepath.Join(t.TempDir(), "p.bin")
	randomFile(t, src, 1000)
	sender := startSend(t, snd, src)
	l := rcv.waitLink(t, rcv.svc.OpenLink(sender.ShareURL, SrcPaste).LinkID, LinkReady)
	acc := rcv.svc.AcceptLink(l.ID, l.PreviewRev)
	rcv.waitTransfer(t, acc.TransferID, StatusDone)
	rcv.mu.Lock()
	defer rcv.mu.Unlock()
	for _, ev := range rcv.events {
		if ev.Transfer != nil && ev.Transfer.ShareURL != "" {
			t.Fatalf("a receive carries a share URL")
		}
	}
	if _, ok := rcv.svc.ShareURL(acc.TransferID); ok {
		t.Fatal("ShareURL answered for a receive")
	}
}
