// SPDX-License-Identifier: MIT

package appcore

import (
	"context"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/zyno-io/sp2p/internal/conn"
	"github.com/zyno-io/sp2p/internal/flow"
	"github.com/zyno-io/sp2p/internal/safetext"
	"github.com/zyno-io/sp2p/internal/transfer"
)

// Listener receives transfer events. Every call is delivered from a single
// dedicated goroutine, in order, never concurrently and never while the core
// holds internal locks. OnComplete or OnError is always the last call.
// Transfer.Await returns when the transfer ends and does not wait for
// delivery, so the final callback may arrive slightly after Await returns;
// both carry the same result.
//
// Phase strings (OnPhase): connecting, registered, peer_joined, key_exchange,
// p2p_connecting, p2p_connected, awaiting_approval, transferring, done.
//
// Signaling states (OnSignaling): reconnecting, reconnected,
// sender-reconnecting, waiting-for-sender.
type Listener interface {
	OnPhase(phase string)
	OnLink(shareURL, code string) // send: after registration, and again unchanged after a re-arm
	// OnLinkExpiry reports when a send's link expires, as Unix milliseconds on
	// this device's clock (measured against the server's clock, so skew does
	// not matter). It follows OnLink each time OnLink is sent, with the same
	// value: the deadline is fixed for the life of the link. It is not called
	// when the server gives no expiry (older servers).
	OnLinkExpiry(expiresAtMs int64)
	OnSignaling(state string)
	OnPeer(clientType string)
	OnVerifyCode(code string)
	// OnConnection reports a connection method's progress. method is a stable
	// token, "tcp" or "webrtc"; state is "trying", "connected", "failed",
	// "skipped" or "selected". "selected" is sent once, and is the
	// authoritative route in use (a losing method may still report
	// "connected" after it is chosen); relayed is true only on "connected" and
	// "selected" events whose route goes through a TURN relay. detail is a
	// human-readable display string (for example "Direct TCP", an address, or
	// an error; empty on "selected") and may change.
	OnConnection(method, state string, relayed bool, detail string)
	OnMetadata(name string, size int64, isFolder bool, fileCount int64)
	// OnApprovalNeeded asks the user to accept an incoming transfer that did
	// not match an approved preview. name is the file name that will be used
	// (before any " (n)" suffix). size is -1 when the sender is streaming and
	// the size is unknown. The app must call Transfer.Approve.
	OnApprovalNeeded(name string, size int64, isFolder bool, fileCount int64)
	OnProgress(done, total int64)
	OnRelayPrompt()       // the app must call Transfer.AnswerRelay
	OnRelayPromptClosed() // a pending relay prompt was withdrawn unanswered (re-arm, peer left, error, cancel); dismiss it
	OnRearm(reason string, attempt, max int64)
	// OnUpdateAvailable reports that the server runs a newer version than
	// Options.ClientVersion (never called when ClientVersion is empty).
	OnUpdateAvailable(latestVersion string)
	OnComplete(totalBytes, durationMs int64, savedPath string)
	// OnError ends the transfer. message is a user-facing sentence that may
	// be shown as is; detail is the technical cause for logs (see ErrorDetail).
	OnError(code, message, detail string)
}

const progressInterval = 100 * time.Millisecond

// Transfer is a running send or receive.
type Transfer struct {
	cancel    context.CancelFunc
	cancelled atomic.Bool
	done      chan struct{}
	err       error // set before done closes

	q *dispatcher

	mu            sync.Mutex
	finished      bool
	relayWait     chan bool // non-nil while a relay prompt is pending
	approveCh     chan bool // non-nil while an approval is pending
	total         int64
	rearmed       bool
	linkURL       string
	linkCode      string
	linkExpiresMs int64 // 0 when the server gave no expiry
	lastProg      time.Time
	totalBytes    int64
	durationMs    int64
}

func newTransfer(l Listener) (*Transfer, context.Context) {
	ctx, cancel := context.WithCancel(context.Background())
	t := &Transfer{cancel: cancel, done: make(chan struct{}), q: newDispatcher(l)}
	return t, ctx
}

// Cancel stops the transfer; Await then returns a "cancelled" error. It is
// idempotent, safe from any goroutine, and a no-op after completion.
func (t *Transfer) Cancel() {
	t.mu.Lock()
	finished := t.finished
	if !finished {
		t.cancelled.Store(true)
	}
	t.mu.Unlock()
	if !finished {
		t.cancel()
	}
}

// AnswerRelay answers the pending relay prompt. It is a no-op when no prompt
// is pending.
func (t *Transfer) AnswerRelay(allow bool) {
	t.mu.Lock()
	ch := t.relayWait
	t.relayWait = nil
	t.mu.Unlock()
	if ch != nil {
		ch <- allow
	}
}

// Approve answers the pending approval request (OnApprovalNeeded). It is a
// no-op when none is pending.
func (t *Transfer) Approve(allow bool) {
	t.mu.Lock()
	ch := t.approveCh
	t.approveCh = nil
	t.mu.Unlock()
	if ch != nil {
		ch <- allow
	}
}

// Await blocks until the transfer ends and returns the final error (nil on
// success). It does not wait for callback delivery: the final callback (the
// same result) may arrive slightly after Await returns, so it is safe to call
// Await from a callback or a coroutine the listener feeds.
func (t *Transfer) Await() error {
	<-t.done
	if t.err == nil {
		return nil
	}
	return t.err
}

// Done reports whether the transfer has ended.
func (t *Transfer) Done() bool {
	select {
	case <-t.done:
		return true
	default:
		return false
	}
}

// finish reports the outcome through the listener and marks the transfer
// done. The final callback is queued after anything already queued, and
// nothing is delivered after it.
func (t *Transfer) finish(err error, savedPath string) {
	t.mu.Lock()
	t.finished = true
	pendingRelay := t.relayWait != nil
	t.relayWait, t.approveCh = nil, nil
	totalBytes, durationMs := t.totalBytes, t.durationMs
	cancelled := t.cancelled.Load()
	t.mu.Unlock()

	if pendingRelay {
		t.q.push(func(l Listener) { l.OnRelayPromptClosed() })
	}
	if err != nil {
		ce := mapError(err, cancelled)
		t.err = ce
		t.q.pushFinal(func(l Listener) { l.OnError(ce.code, ce.msg, ce.detail) })
	} else {
		t.q.pushFinal(func(l Listener) { l.OnComplete(totalBytes, durationMs, savedPath) })
	}
	t.cancel()
	close(t.done)
}

// handler adapts flow's Handler (and optional interfaces) to a Listener.
type handler struct {
	t        *Transfer
	approver func(ctx context.Context, meta *transfer.Metadata) error
	version  atomic.Int32 // protocol version reported by the flow
}

func (h *handler) OnPhaseChanged(phase flow.Phase) {
	h.t.q.push(func(l Listener) { l.OnPhase(string(phase)) })
	if phase == flow.PhaseRegistered {
		h.t.mu.Lock()
		again := h.t.rearmed
		h.t.rearmed = false
		url, code, exp := h.t.linkURL, h.t.linkCode, h.t.linkExpiresMs
		h.t.mu.Unlock()
		if again && url != "" {
			h.t.q.push(func(l Listener) { l.OnLink(url, code) })
			if exp > 0 {
				h.t.q.push(func(l Listener) { l.OnLinkExpiry(exp) })
			}
		}
	}
}

func (h *handler) OnTransferCode(code, baseURL string) {
	url := strings.TrimRight(baseURL, "/") + "/r#" + code
	h.t.mu.Lock()
	h.t.linkURL, h.t.linkCode = url, code
	h.t.mu.Unlock()
	h.t.q.push(func(l Listener) { l.OnLink(url, code) })
}

// OnLinkExpiry implements flow.LinkExpiryHandler. flow calls it right after
// OnTransferCode, so it lands after the first OnLink.
func (h *handler) OnLinkExpiry(expiresAt time.Time) {
	ms := expiresAt.UnixMilli()
	h.t.mu.Lock()
	h.t.linkExpiresMs = ms
	h.t.mu.Unlock()
	h.t.q.push(func(l Listener) { l.OnLinkExpiry(ms) })
}

func (h *handler) OnConnectionStatus(s conn.MethodStatus) {
	method, relayed, detail := methodToken(s.Method), s.Relayed, s.Detail
	if detail == "" {
		detail = s.Method // the display name ("Direct TCP", "TCP", "WebRTC")
	}
	h.t.q.push(func(l Listener) { l.OnConnection(method, s.State, relayed, detail) })
}

// methodToken maps conn's display method names to the stable tokens.
func methodToken(m string) string {
	switch strings.ToLower(m) {
	case "webrtc":
		return "webrtc"
	case "tcp", "direct tcp":
		return "tcp"
	}
	return strings.ToLower(m)
}

func (h *handler) OnConnectionMethodsReset() {}

// OnConnectionSelected implements flow.ConnectionSelectedHandler: the
// authoritative route, reported once the winner is chosen.
func (h *handler) OnConnectionSelected(method string, relayed bool) {
	h.t.q.push(func(l Listener) { l.OnConnection(method, "selected", relayed, "") })
}

func (h *handler) OnMetadata(meta *transfer.Metadata) {
	size := int64(meta.Size)
	h.t.mu.Lock()
	if meta.StreamMode {
		h.t.total = 0 // the declared size is not enforced: report an unknown total
	} else {
		h.t.total = size
	}
	h.t.mu.Unlock()
	name, folder, count := displayName(meta.Name), meta.IsFolder, int64(meta.FileCount)
	if meta.StreamMode {
		size = -1
	}
	h.t.q.push(func(l Listener) { l.OnMetadata(name, size, folder, count) })
}

func (h *handler) OnProgress(n uint64) {
	h.t.mu.Lock()
	total := h.t.total
	now := time.Now()
	final := total > 0 && int64(n) >= total
	if !final && now.Sub(h.t.lastProg) < progressInterval {
		h.t.mu.Unlock()
		return
	}
	h.t.lastProg = now
	h.t.mu.Unlock()
	h.t.q.pushProgress(int64(n), total)
}

func (h *handler) OnVerifyCode(code string) {
	h.t.q.push(func(l Listener) { l.OnVerifyCode(code) })
}

func (h *handler) OnComplete(totalBytes uint64, d time.Duration) {
	h.t.mu.Lock()
	h.t.totalBytes, h.t.durationMs = int64(totalBytes), d.Milliseconds()
	h.t.mu.Unlock()
}

// OnUpdateAvailable forwards the server's newer version.
func (h *handler) OnUpdateAvailable(_, serverVersion string) {
	h.t.q.push(func(l Listener) { l.OnUpdateAvailable(serverVersion) })
}

func (h *handler) OnError(string)          {}
func (h *handler) OnParallelStreams(int)   {}
func (h *handler) OnVerbose(string)        {}
func (h *handler) OnProtocolVersion(v int) { h.version.Store(int32(v)) }

// PromptRelay is only reached by flows that predate RelayPromptHandler.
func (h *handler) PromptRelay() bool {
	return h.PromptRelayAnswer(context.Background()) == conn.RelayAllow
}

// PromptRelayAnswer asks the app and blocks until AnswerRelay or ctx ends.
func (h *handler) PromptRelayAnswer(ctx context.Context) conn.RelayAnswer {
	ch := make(chan bool, 1)
	h.t.mu.Lock()
	h.t.relayWait = ch
	h.t.mu.Unlock()
	h.t.q.push(func(l Listener) { l.OnRelayPrompt() })
	select {
	case allow := <-ch:
		if allow {
			return conn.RelayAllow
		}
		return conn.RelayDeny
	case <-ctx.Done():
		h.t.withdrawRelay(ch)
		return conn.RelayUnavailable
	}
}

// withdrawRelay closes a pending relay prompt that was not answered. A nil ch
// withdraws whichever prompt is pending. It reports the withdrawal exactly once.
func (t *Transfer) withdrawRelay(ch chan bool) {
	t.mu.Lock()
	pending := t.relayWait != nil && (ch == nil || t.relayWait == ch)
	if pending {
		t.relayWait = nil
	}
	t.mu.Unlock()
	if pending {
		t.q.push(func(l Listener) { l.OnRelayPromptClosed() })
	}
}

// OnSignalingState implements flow.SignalingStateHandler.
func (h *handler) OnSignalingState(state string) {
	h.t.q.push(func(l Listener) { l.OnSignaling(state) })
}

// OnRearm implements flow.RearmHandler.
func (h *handler) OnRearm(reason string, attempt, max int) {
	h.t.mu.Lock()
	h.t.rearmed = true
	h.t.mu.Unlock()
	h.t.withdrawRelay(nil)
	h.t.q.push(func(l Listener) { l.OnRearm(reason, int64(attempt), int64(max)) })
}

// OnPeerClientType implements flow.PeerHandler.
func (h *handler) OnPeerClientType(clientType string) {
	h.t.q.push(func(l Listener) { l.OnPeer(clientType) })
}

// ApproveMetadata implements flow.MetadataApprover. Senders leave approver nil.
func (h *handler) ApproveMetadata(ctx context.Context, meta *transfer.Metadata) error {
	if h.approver == nil {
		return nil
	}
	return h.approver(ctx, meta)
}

// askUser emits OnApprovalNeeded and blocks until Approve or ctx ends.
func (h *handler) askUser(ctx context.Context, meta *transfer.Metadata) error {
	ch := make(chan bool, 1)
	h.t.mu.Lock()
	h.t.approveCh = ch
	h.t.mu.Unlock()
	name, size, folder, count := savedBase(meta.Name), int64(meta.Size), meta.IsFolder, int64(meta.FileCount)
	name = safetext.Sanitize(name)
	if meta.StreamMode {
		size = -1
	}
	h.t.q.push(func(l Listener) { l.OnApprovalNeeded(name, size, folder, count) })
	select {
	case allow := <-ch:
		if !allow {
			return newError(CodeDeclined, "")
		}
		return nil
	case <-ctx.Done():
		h.t.mu.Lock()
		h.t.approveCh = nil
		h.t.mu.Unlock()
		return ctx.Err()
	}
}

// savedBase is the name the receiver will save under, before any " (n)"
// suffix: filepath.Base of the sender's name, with "." and ".." replaced.
func savedBase(name string) string {
	name = strings.ReplaceAll(name, "\x00", "")
	b := filepath.Base(name)
	if b == "." || b == "/" || b == ".." || b == string(filepath.Separator) {
		return "received-file"
	}
	return b
}

// displayName is the sanitized name shown to the user for what will be saved.
func displayName(name string) string { return safetext.Sanitize(savedBase(name)) }

// sameTransferIgnoringName reports whether size, folder flag and file count
// match the preview (file count only when both sides know it).
func sameTransferIgnoringName(p *Preview, meta *transfer.Metadata) bool {
	if meta.StreamMode || p == nil || int64(meta.Size) != p.Size || meta.IsFolder != p.IsFolder {
		return false
	}
	return !(p.FileCount > 0 && meta.FileCount > 0 && int64(meta.FileCount) != p.FileCount)
}

// matchesPreview reports whether the sender's metadata is exactly what the
// app-approved preview promised. Stream mode never matches. The name must also
// survive sanitizing unchanged and equal what the receiver will save, so a
// name the user saw differently from what is written never auto-approves.
// FileCount is compared only when both sides know it.
func matchesPreview(p *Preview, meta *transfer.Metadata) bool {
	if !sameTransferIgnoringName(p, meta) {
		return false
	}
	base := savedBase(meta.Name)
	return safetext.Sanitize(base) == base && base == p.Name
}

// sameUpToNameCleaning reports whether everything but the display form of the
// name matches: the preview's own name cleaning applied to the sender's name
// gives the previewed name. Such a transfer is the one that was previewed, but
// the name the user will get differs from what they saw, so they are asked.
func sameUpToNameCleaning(p *Preview, meta *transfer.Metadata) bool {
	return sameTransferIgnoringName(p, meta) && flow.PreviewName(meta.Name) == p.Name
}

// dispatcher delivers listener calls in order from one goroutine.
type dispatcher struct {
	l        Listener
	mu       sync.Mutex
	cond     *sync.Cond
	queue    []func(Listener)
	closed   bool
	progress struct {
		pending     bool
		done, total int64
	}
	finished chan struct{}
}

func newDispatcher(l Listener) *dispatcher {
	d := &dispatcher{l: l, finished: make(chan struct{})}
	d.cond = sync.NewCond(&d.mu)
	go d.run()
	return d
}

func (d *dispatcher) push(f func(Listener)) {
	d.mu.Lock()
	if !d.closed {
		d.queue = append(d.queue, f)
		d.cond.Signal()
	}
	d.mu.Unlock()
}

// pushFinal queues the last event and closes the queue in one step, so
// nothing can be delivered after it.
func (d *dispatcher) pushFinal(f func(Listener)) {
	d.mu.Lock()
	if !d.closed {
		d.queue = append(d.queue, f)
		d.closed = true
		d.cond.Signal()
	}
	d.mu.Unlock()
}

// pushProgress queues a progress event, replacing one that is still queued.
func (d *dispatcher) pushProgress(done, total int64) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.closed {
		return
	}
	d.progress.done, d.progress.total = done, total
	if d.progress.pending {
		return
	}
	d.progress.pending = true
	d.queue = append(d.queue, func(l Listener) {
		d.mu.Lock()
		done, total := d.progress.done, d.progress.total
		d.progress.pending = false
		d.mu.Unlock()
		l.OnProgress(done, total)
	})
	d.cond.Signal()
}

func (d *dispatcher) wait() { <-d.finished }

func (d *dispatcher) run() {
	defer close(d.finished)
	for {
		d.mu.Lock()
		for len(d.queue) == 0 && !d.closed {
			d.cond.Wait()
		}
		if len(d.queue) == 0 {
			d.mu.Unlock()
			return
		}
		f := d.queue[0]
		d.queue = d.queue[1:]
		d.mu.Unlock()
		if d.l != nil {
			f(d.l)
		}
	}
}
