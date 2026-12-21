// SPDX-License-Identifier: MIT

package service

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func writeFile(t *testing.T, dir, name string) string {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func (h *harness) sendPaths() [][]string {
	h.core.mu.Lock()
	defer h.core.mu.Unlock()
	var out [][]string
	for _, s := range h.core.sends {
		out = append(out, s.Paths)
	}
	return out
}

func TestHandleArgsClassification(t *testing.T) {
	h := newHarness(t)
	cwd := t.TempDir()
	f1 := writeFile(t, cwd, "one.txt")
	writeFile(t, cwd, "two.txt")
	args := []string{
		"--selftest", "-x", // flags are never honored here
		"sp2p://127.0.0.1:9/r#" + testCode,
		"one.txt",                     // relative to cwd
		filepath.Join(cwd, "two.txt"), // absolute
		"does-not-exist",              // dropped
		"",
		codeFor(1), // a bare code
	}
	h.s.HandleArgs(args, cwd, SrcSecondInstance)

	sends := h.sendPaths()
	if len(sends) != 1 || len(sends[0]) != 2 || sends[0][0] != f1 {
		t.Fatalf("all paths must make one send, got %v", sends)
	}
	if n := len(h.s.snapshot().Links); n != 2 {
		t.Fatalf("links = %d", n)
	}
	if h.attn.Load() == 0 {
		t.Fatal("Attention not called")
	}
	var intent *ReportEvent
	for _, r := range h.reportsCopy() {
		if r.Event == "intent" {
			r := r
			intent = &r
		}
	}
	if intent == nil || intent.Source != "second_instance" || intent.Links != 2 || intent.Files != 2 {
		t.Fatalf("intent report: %+v", intent)
	}
}

func TestHandleArgsSp2pFirstArgumentIsExclusive(t *testing.T) {
	h := newHarness(t)
	cwd := t.TempDir()
	writeFile(t, cwd, "injected.txt")
	h.s.HandleArgs([]string{"sp2p://127.0.0.1:9/r#" + testCode, "injected.txt", codeFor(2)}, cwd, SrcArgv)
	if sends := h.sendPaths(); len(sends) != 0 {
		t.Fatalf("injected path was sent: %v", sends)
	}
	if n := len(h.s.snapshot().Links); n != 1 {
		t.Fatalf("links = %d, want only argv[1]", n)
	}
}

func TestHandleArgsCapsAndDedupe(t *testing.T) {
	h := newHarness(t)
	var args []string
	for i := 0; i < 12; i++ {
		args = append(args, "sp2p://h/r#"+codeFor(i))
	}
	// Only argv[1] counts when it is sp2p:, so use https links here.
	args = args[:0]
	for i := 0; i < 12; i++ {
		args = append(args, "https://h/r#"+codeFor(i))
	}
	h.s.HandleArgs(args, "/", SrcArgv)
	if n := len(h.s.snapshot().Links); n != maxLinksPerBatch {
		t.Fatalf("links = %d, want %d", n, maxLinksPerBatch)
	}

	first := h.s.OpenLink(testCode, SrcInput)
	again := h.s.OpenLink("https://elsewhere/r#"+testCode, SrcPaste)
	if first.LinkID == "" || first.LinkID != again.LinkID {
		t.Fatalf("same session opened twice: %+v %+v", first, again)
	}
	h.eventually("previews fetched", func() bool { return h.core.fetchN.Load() == int32(maxLinksPerBatch)+1 })
	time.Sleep(20 * time.Millisecond)
	if n := h.core.fetchN.Load(); n != int32(maxLinksPerBatch)+1 {
		t.Fatalf("previews fetched = %d (a duplicate link fetched again)", n)
	}
}

func TestOpenLinkCap(t *testing.T) {
	h := newHarness(t)
	for i := 0; i < maxOpenLinks; i++ {
		code := "k7m2p9x" + string(rune('a'+i%26)) + "-3kTMd92mB1x0Qw7RZeYh5A"
		if i >= 26 {
			code = "k7m2p98" + string(rune('a'+i%26)) + "-3kTMd92mB1x0Qw7RZeYh5A"
		}
		if res := h.s.OpenLink(code, SrcInput); res.LinkID == "" {
			t.Fatalf("link %d refused: %+v", i, res)
		}
	}
	res := h.s.OpenLink("k7m2p97a-3kTMd92mB1x0Qw7RZeYh5A", SrcInput)
	if res.ErrorCode != CodeTooMany {
		t.Fatalf("33rd link: %+v", res)
	}
}

func TestHandleURL(t *testing.T) {
	h := newHarness(t)
	h.s.HandleURL("https://example.com/r#" + testCode) // not ours
	if n := len(h.s.snapshot().Links); n != 0 {
		t.Fatalf("an https URL opened a link")
	}
	h.s.HandleURL("sp2p://127.0.0.1:9/r#" + testCode)
	if n := len(h.s.snapshot().Links); n != 1 {
		t.Fatalf("links = %d", n)
	}
	if h.attn.Load() != 2 {
		t.Fatalf("Attention calls = %d", h.attn.Load())
	}
}

func TestOpenFileCoalescingGivesOneSend(t *testing.T) {
	h := newHarness(t)
	for i := 0; i < 3; i++ {
		h.s.HandleOpenedFile("/f/" + string(rune('a'+i)))
		h.clk.advance(100 * time.Millisecond) // within the quiet period
	}
	if n := len(h.sendPaths()); n != 0 {
		t.Fatalf("sent before the quiet period: %d", n)
	}
	h.clk.advance(300 * time.Millisecond)
	sends := h.sendPaths()
	if len(sends) != 1 || len(sends[0]) != 3 {
		t.Fatalf("sends = %v", sends)
	}
	if h.attn.Load() != 3 {
		t.Fatalf("Attention calls = %d", h.attn.Load())
	}
	// The next file starts a new batch.
	h.s.HandleOpenedFile("/f/z")
	h.clk.advance(300 * time.Millisecond)
	if sends = h.sendPaths(); len(sends) != 2 || len(sends[1]) != 1 {
		t.Fatalf("second batch: %v", sends)
	}
}

func TestOpenFileMaxWait(t *testing.T) {
	h := newHarness(t)
	// A steady trickle never goes quiet; the batch is cut after 2 s.
	for i := 0; i < 10; i++ {
		h.s.HandleOpenedFile("/f/" + string(rune('a'+i)))
		h.clk.advance(200 * time.Millisecond)
	}
	sends := h.sendPaths()
	if len(sends) != 1 || len(sends[0]) != 10 {
		t.Fatalf("sends = %v", sends)
	}
	if h.clk.pending() != 0 {
		t.Fatal("timer left behind")
	}
}

func TestOpenFileStopsAfterShutdown(t *testing.T) {
	h := newHarness(t)
	h.s.HandleOpenedFile("/f/a")
	h.s.Shutdown(10 * time.Millisecond)
	h.clk.advance(time.Second)
	h.s.HandleOpenedFile("/f/b")
	h.clk.advance(time.Second)
	if n := len(h.sendPaths()); n != 0 {
		t.Fatalf("sent after Shutdown: %d", n)
	}
}

func TestHandleArgsSp2pArgumentIsNeverAPath(t *testing.T) {
	h := newHarness(t)
	root := t.TempDir()
	cwd := filepath.Join(root, "a", "b")
	if err := os.MkdirAll(cwd, 0o700); err != nil {
		t.Fatal(err)
	}
	writeFile(t, root, "secret.txt")
	h.s.HandleArgs([]string{"sp2p:../../secret.txt"}, cwd, SrcArgv)
	if sends := h.sendPaths(); len(sends) != 0 {
		t.Fatalf("an sp2p: argument was treated as a path: %v", sends)
	}
	if n := len(h.s.snapshot().Links); n != 1 {
		t.Fatalf("the bad link should become one dismissable card, got %d", n)
	}
}

func TestReopenAfterAcceptedReceiveEnded(t *testing.T) {
	h := newHarness(t)
	l := h.openReady(testCode)
	tid, fh := h.accept(l)
	fh.ls.OnError("peer_left", "left", "")
	h.waitTransfer(tid, StatusFailed)
	res := h.s.OpenLink(testCode, SrcInput)
	if res.LinkID == "" || res.LinkID == l.ID {
		t.Fatalf("re-opening after a failed receive returned %+v", res)
	}
}

func (h *harness) intents() []ReportEvent {
	var out []ReportEvent
	for _, r := range h.reportsCopy() {
		if r.Event == "intent" {
			out = append(out, r)
		}
	}
	return out
}

func TestShellMenuInvocationsBecomeOneSend(t *testing.T) {
	h := newHarness(t)
	cwd := t.TempDir()
	var want []string
	for i, name := range []string{"a.txt", "b.txt", "c.txt"} {
		want = append(want, writeFile(t, cwd, name))
		src := SrcSecondInstance
		if i == 0 {
			src = SrcArgv
		}
		h.s.HandleArgs([]string{"--shell-menu", want[i]}, cwd, src)
		h.clk.advance(50 * time.Millisecond)
	}
	if n := len(h.sendPaths()); n != 0 {
		t.Fatalf("sent before the quiet period: %d", n)
	}
	h.clk.advance(shellMenuQuiet)
	sends := h.sendPaths()
	if len(sends) != 1 || len(sends[0]) != 3 {
		t.Fatalf("sends = %v", sends)
	}
	for i, p := range want {
		if sends[0][i] != p {
			t.Fatalf("path %d = %q, want %q", i, sends[0][i], p)
		}
	}
	in := h.intents()
	if len(in) != 1 || in[0].Source != "shell_menu" || in[0].Files != 3 {
		t.Fatalf("intents = %+v", in)
	}
	if h.attn.Load() != 3 {
		t.Fatalf("Attention calls = %d", h.attn.Load())
	}
}

func TestShellMenuDropsMissingPathsAndLinks(t *testing.T) {
	h := newHarness(t)
	cwd := t.TempDir()
	good := writeFile(t, cwd, "ok.txt")
	h.s.HandleArgs([]string{"--shell-menu", filepath.Join(cwd, "missing")}, cwd, SrcSecondInstance)
	h.s.HandleArgs([]string{"--shell-menu", "sp2p://127.0.0.1:9/r#" + testCode}, cwd, SrcSecondInstance)
	h.s.HandleArgs([]string{"--shell-menu", "ok.txt"}, cwd, SrcSecondInstance) // relative to cwd
	h.clk.advance(shellMenuQuiet)
	sends := h.sendPaths()
	if len(sends) != 1 || len(sends[0]) != 1 || sends[0][0] != good {
		t.Fatalf("sends = %v", sends)
	}
	if n := len(h.s.snapshot().Links); n != 0 {
		t.Fatalf("links = %d, want 0", n)
	}
}

func TestShellMenuThenAppleEventFlushesSeparately(t *testing.T) {
	h := newHarness(t)
	cwd := t.TempDir()
	f := writeFile(t, cwd, "m.txt")
	h.s.HandleArgs([]string{"--shell-menu", f}, cwd, SrcSecondInstance)
	h.clk.advance(100 * time.Millisecond)
	// Another source flushes the shell-menu batch at once and starts its own.
	h.s.HandleOpenedFile("/f/apple")
	if sends := h.sendPaths(); len(sends) != 1 || sends[0][0] != f {
		t.Fatalf("after the Apple event: sends = %v", sends)
	}
	// The shell-menu batch's timer must not fire into the Apple batch: it
	// still waits its own quiet period.
	h.clk.advance(openFileQuiet - time.Millisecond)
	if sends := h.sendPaths(); len(sends) != 1 {
		t.Fatalf("Apple batch flushed early: sends = %v", sends)
	}
	h.clk.advance(time.Millisecond)
	sends := h.sendPaths()
	if len(sends) != 2 || len(sends[1]) != 1 || sends[1][0] != "/f/apple" {
		t.Fatalf("sends = %v", sends)
	}
	in := h.intents()
	if len(in) != 2 || in[0].Source != "shell_menu" || in[1].Source != "apple_event_file" {
		t.Fatalf("intents = %+v", in)
	}
	if h.clk.pending() != 0 {
		t.Fatal("timer left behind")
	}
}

func TestShellMenuWaitsLongerForColdStart(t *testing.T) {
	h := newHarness(t)
	cwd := t.TempDir()
	f1, f2 := writeFile(t, cwd, "a.txt"), writeFile(t, cwd, "b.txt")
	h.s.HandleArgs([]string{"--shell-menu", f1}, cwd, SrcArgv)
	h.clk.advance(shellMenuQuiet - 100*time.Millisecond) // the first instance is still starting up
	h.s.HandleArgs([]string{"--shell-menu", f2}, cwd, SrcSecondInstance)
	h.clk.advance(shellMenuQuiet)
	if sends := h.sendPaths(); len(sends) != 1 || len(sends[0]) != 2 {
		t.Fatalf("sends = %v", sends)
	}
}

func TestPlainMultiFileArgvStillSendsImmediately(t *testing.T) {
	h := newHarness(t)
	cwd := t.TempDir()
	writeFile(t, cwd, "x.txt")
	writeFile(t, cwd, "y.txt")
	h.s.HandleArgs([]string{"x.txt", "y.txt"}, cwd, SrcArgv)
	sends := h.sendPaths()
	if len(sends) != 1 || len(sends[0]) != 2 {
		t.Fatalf("sends = %v", sends)
	}
	in := h.intents()
	if len(in) != 1 || in[0].Source != "argv" || in[0].Files != 2 {
		t.Fatalf("intents = %+v", in)
	}
}
