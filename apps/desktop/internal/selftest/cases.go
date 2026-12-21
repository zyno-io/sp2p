// SPDX-License-Identifier: MIT

package selftest

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"io/fs"
	"math/rand"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"time"

	"github.com/zyno-io/sp2p/apps/desktop/internal/service"
)

// rig is one case's service plus a record of every state it emitted.
type rig struct {
	svc  *service.Service
	dir  string // scratch directory, removed on close
	dest string // where receives save

	mu       sync.Mutex
	statuses map[string][]string // transfer ID -> statuses seen, in order
}

func newRig(o Options, transport string) (*rig, error) {
	dir, err := os.MkdirTemp("", "sp2p-selftest-")
	if err != nil {
		return nil, fmt.Errorf("temp dir: %w", err)
	}
	r := &rig{dir: dir, dest: filepath.Join(dir, "received"), statuses: map[string][]string{}}
	if err := os.MkdirAll(r.dest, 0o700); err != nil {
		os.RemoveAll(dir)
		return nil, err
	}
	r.svc = service.New(service.Config{
		ServerURL:    o.Server,
		AppVersion:   o.Version,
		DownloadsDir: r.dest,
		Emit:         r.record,
		Transport:    transport,
	})
	return r, nil
}

func (r *rig) close() {
	r.svc.Shutdown(3 * time.Second)
	os.RemoveAll(r.dir)
}

func (r *rig) record(ev service.StateEvent) {
	if ev.Transfer == nil {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	s := r.statuses[ev.Transfer.ID]
	if len(s) == 0 || s[len(s)-1] != ev.Transfer.Status {
		r.statuses[ev.Transfer.ID] = append(s, ev.Transfer.Status)
	}
}

func (r *rig) sawStatus(id, status string) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, s := range r.statuses[id] {
		if s == status {
			return true
		}
	}
	return false
}

// wait polls until cond is true or ctx ends.
func wait(ctx context.Context, what string, cond func() bool) error {
	t := time.NewTicker(20 * time.Millisecond)
	defer t.Stop()
	for {
		if cond() {
			return nil
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("timed out waiting for %s", what)
		case <-t.C:
		}
	}
}

func (r *rig) transfer(id string) (service.TransferState, bool) {
	for _, t := range r.svc.UI().Snapshot().Transfers {
		if t.ID == id {
			return t, true
		}
	}
	return service.TransferState{}, false
}

func (r *rig) link(id string) (service.LinkState, bool) {
	for _, l := range r.svc.UI().Snapshot().Links {
		if l.ID == id {
			return l, true
		}
	}
	return service.LinkState{}, false
}

// waitTransfer waits for a status. A final failure on the way is an error.
func (r *rig) waitTransfer(ctx context.Context, id, status string) (service.TransferState, error) {
	var got service.TransferState
	var failure error
	err := wait(ctx, "transfer "+status, func() bool {
		t, ok := r.transfer(id)
		if !ok {
			failure = fmt.Errorf("transfer disappeared")
			return true
		}
		got = t
		if t.Status == status {
			return true
		}
		if t.Status == service.StatusFailed || t.Status == service.StatusCancelled || t.Status == service.StatusDone {
			failure = fmt.Errorf("transfer ended as %s (code=%q detail=%q) while waiting for %s", t.Status, t.ErrorCode, redact(t.ErrorDetail), status)
			return true
		}
		return false
	})
	if err != nil {
		return got, err
	}
	return got, failure
}

func (r *rig) waitLink(ctx context.Context, id, status string) (service.LinkState, error) {
	var got service.LinkState
	err := wait(ctx, "link "+status, func() bool {
		l, ok := r.link(id)
		got = l
		return ok && l.Status == status
	})
	return got, err
}

// send starts a send and waits until it has a share link.
func (r *rig) send(ctx context.Context, paths ...string) (string, service.TransferState, error) {
	id, err := r.svc.SendPaths(paths, service.SrcPicker)
	if err != nil {
		return "", service.TransferState{}, err
	}
	t, err := r.waitTransfer(ctx, id, service.StatusWaiting)
	if err == nil && t.ShareURL == "" {
		err = fmt.Errorf("send has no share link")
	}
	return id, t, err
}

// receive opens input, waits for the preview, accepts it and waits until done.
func (r *rig) receive(ctx context.Context, input string) (service.TransferState, error) {
	res := r.svc.OpenLink(input, service.SrcPaste)
	if res.LinkID == "" {
		return service.TransferState{}, fmt.Errorf("open link: %s", res.ErrorCode)
	}
	l, err := r.waitLink(ctx, res.LinkID, service.LinkReady)
	if err != nil {
		cur, _ := r.link(res.LinkID)
		return service.TransferState{}, fmt.Errorf("%w (link %s code=%q detail=%q)", err, cur.Status, cur.ErrorCode, redact(cur.ErrorDetail))
	}
	acc := r.svc.AcceptLink(l.ID, l.PreviewRev)
	if acc.TransferID == "" {
		return service.TransferState{}, fmt.Errorf("accept: %s", acc.ErrorCode)
	}
	t, err := r.waitTransfer(ctx, acc.TransferID, service.StatusDone)
	if err != nil {
		return t, err
	}
	if r.sawStatus(acc.TransferID, service.StatusApproval) {
		return t, fmt.Errorf("an approved preview must not ask again")
	}
	return t, nil
}

// ── files ────────────────────────────────────────────────────────────────

func writeRandom(path string, size int64, seed int64) error {
	f, err := os.Create(path)
	if err != nil {
		return err
	}
	rng := rand.New(rand.NewSource(seed))
	buf := make([]byte, 64<<10)
	for left := size; left > 0; {
		n := int64(len(buf))
		if left < n {
			n = left
		}
		rng.Read(buf[:n])
		if _, err := f.Write(buf[:n]); err != nil {
			f.Close()
			return err
		}
		left -= n
	}
	return f.Close()
}

func hashFile(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// treeHash lists every file and directory under root with a hash of each file.
func treeHash(root string) ([]string, error) {
	var out []string
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(root, p)
		if rel == "." {
			return nil
		}
		rel = filepath.ToSlash(rel)
		if d.IsDir() {
			out = append(out, "d "+rel)
			return nil
		}
		h, err := hashFile(p)
		if err != nil {
			return err
		}
		out = append(out, "f "+rel+" "+h)
		return nil
	})
	sort.Strings(out)
	return out, err
}

func sameTree(a, b []string) error {
	if len(a) != len(b) {
		return fmt.Errorf("trees differ: %d entries vs %d", len(a), len(b))
	}
	for i := range a {
		if a[i] != b[i] {
			return fmt.Errorf("trees differ at entry %d", i)
		}
	}
	return nil
}

func checkSame(want, got string) error {
	w, err := hashFile(want)
	if err != nil {
		return err
	}
	g, err := hashFile(got)
	if err != nil {
		return fmt.Errorf("received file: %w", err)
	}
	if w != g {
		return fmt.Errorf("SHA-256 mismatch")
	}
	return nil
}

// ── cases ────────────────────────────────────────────────────────────────

func caseAppAppFile(ctx context.Context, r *rig, o Options) (CaseResult, error) {
	src := filepath.Join(r.dir, "payload.bin")
	if err := writeRandom(src, o.Size, 1); err != nil {
		return CaseResult{}, err
	}
	sid, sender, err := r.send(ctx, src)
	if err != nil {
		return CaseResult{}, err
	}
	rt, err := r.receive(ctx, sender.ShareURL)
	if err != nil {
		return CaseResult{}, err
	}
	sdone, err := r.waitTransfer(ctx, sid, service.StatusDone)
	if err != nil {
		return CaseResult{}, err
	}
	res := CaseResult{Bytes: rt.Done, Method: rt.Method, Relayed: rt.Relayed}
	if rt.SavedPath == "" {
		return res, fmt.Errorf("no saved path")
	}
	if err := checkSame(src, rt.SavedPath); err != nil {
		return res, err
	}
	if rt.VerifyCode == "" || rt.VerifyCode != sdone.VerifyCode {
		return res, fmt.Errorf("verify codes differ or are empty")
	}
	return res, nil
}

// laneCase sends a file app to app with the connection lane forced, and
// requires that the lane actually used was that one, over a direct route.
func laneCase(lane string) func(context.Context, *rig, Options) (CaseResult, error) {
	return func(ctx context.Context, r *rig, o Options) (CaseResult, error) {
		res, err := caseAppAppFile(ctx, r, o)
		if err != nil {
			return res, err
		}
		if res.Method != lane {
			return res, fmt.Errorf("forced %s lane but the transfer used %q", lane, res.Method)
		}
		if res.Relayed {
			return res, fmt.Errorf("the %s lane reported a relayed route without a relay", lane)
		}
		return res, nil
	}
}

func caseAppAppFolder(ctx context.Context, r *rig, o Options) (CaseResult, error) {
	src := filepath.Join(r.dir, "tree")
	if err := os.MkdirAll(filepath.Join(src, "nested", "deeper"), 0o700); err != nil {
		return CaseResult{}, err
	}
	if err := writeRandom(filepath.Join(src, "one.bin"), 1<<20, 2); err != nil {
		return CaseResult{}, err
	}
	if err := os.WriteFile(filepath.Join(src, "empty"), nil, 0o600); err != nil {
		return CaseResult{}, err
	}
	if err := writeRandom(filepath.Join(src, "nested", "deeper", "n.bin"), 4096, 3); err != nil {
		return CaseResult{}, err
	}
	_, sender, err := r.send(ctx, src)
	if err != nil {
		return CaseResult{}, err
	}
	rt, err := r.receive(ctx, sender.ShareURL)
	if err != nil {
		return CaseResult{}, err
	}
	res := CaseResult{Bytes: rt.Done, Method: rt.Method}
	want, err := treeHash(src)
	if err != nil {
		return res, err
	}
	got, err := treeHash(rt.SavedPath)
	if err != nil {
		return res, fmt.Errorf("received tree: %w", err)
	}
	return res, sameTree(want, got)
}

func caseCancel(ctx context.Context, r *rig, o Options) (CaseResult, error) {
	src := filepath.Join(r.dir, "payload.bin")
	if err := writeRandom(src, 64<<10, 4); err != nil {
		return CaseResult{}, err
	}
	sid, sender, err := r.send(ctx, src)
	if err != nil {
		return CaseResult{}, err
	}
	res := r.svc.OpenLink(sender.ShareURL, service.SrcPaste)
	if res.LinkID == "" {
		return CaseResult{}, fmt.Errorf("open link: %s", res.ErrorCode)
	}
	if _, err := r.waitLink(ctx, res.LinkID, service.LinkReady); err != nil {
		return CaseResult{}, err
	}
	r.svc.DeclineLink(res.LinkID)
	time.Sleep(200 * time.Millisecond)
	if t, ok := r.transfer(sid); !ok || t.Status != service.StatusWaiting {
		return CaseResult{}, fmt.Errorf("declining a preview disturbed the sender (%s)", t.Status)
	}
	r.svc.Cancel(sid)
	if _, err := r.waitTransfer(ctx, sid, service.StatusCancelled); err != nil {
		return CaseResult{}, err
	}
	again := r.svc.OpenLink(sender.ShareURL, service.SrcPaste)
	if again.LinkID == "" {
		return CaseResult{}, nil // refused outright is fine
	}
	if err := wait(ctx, "the re-opened link to settle", func() bool {
		l, ok := r.link(again.LinkID)
		return ok && l.Status != service.LinkLoading
	}); err != nil {
		return CaseResult{}, err
	}
	if l, _ := r.link(again.LinkID); l.Status == service.LinkReady {
		return CaseResult{}, fmt.Errorf("a cancelled link still previews")
	}
	return CaseResult{}, nil
}
