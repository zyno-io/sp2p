// SPDX-License-Identifier: MIT

// Package service is the desktop app's logic: it drives appcore, keeps the
// state the UI renders, and turns OS intents (files, links, drops) into
// actions. It has no UI toolkit dependencies, so it is tested with -race on
// Linux. The shell binds only the UI facade (ui.go) to JavaScript.
package service

import (
	"errors"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"sync"
	"time"

	"github.com/zyno-io/sp2p/appcore"
	"github.com/zyno-io/sp2p/apps/desktop/internal/platform"
)

const (
	maxOpenLinks   = 32
	freeSpaceKeep  = 256 << 20
	maxReceiveCap  = 1 << 40
	fallbackMaxRcv = 64 << 30
	readyTimeout   = 5 * time.Second
)

type linkEntry struct {
	st      LinkState
	link    parsedLink
	preview *appcore.Preview
	// gen guards late results: it changes whenever the in-flight fetch is
	// superseded or abandoned. fetch is that fetch (cancelled on decline,
	// dismissal, retry and shutdown); gen stays as a second guard for a
	// result that was already on its way when the cancel landed.
	gen   int
	fetch previewFetch
	// reported is the last status sent to the report sink.
	reported string
}

type transferEntry struct {
	st        TransferState
	h         handle
	ready     chan struct{} // closed once the handle is set or Start failed
	final     chan struct{} // closed once the entry is final
	isFinal   bool
	cancelReq bool // a Cancel that arrived before Start returned; applied by attach
	// trusted is true when the transfer runs against the app's default server
	// (sends always; receives only for default-server links). Only such
	// transfers may report an update.
	trusted    bool
	linkID     string // receive: the link this came from
	sessionID  string
	items      int
	prevStatus string // status before a relay prompt
	reported   string
	speed      speedMeter
}

type outItem struct {
	ev    *StateEvent
	rep   *ReportEvent
	awake *bool // KeepAwake transition
}

// Service is the desktop app's state machine. All methods are safe for
// concurrent use.
type Service struct {
	cfg  Config
	core core
	clk  clock

	mu        sync.Mutex
	rev       int64
	seq       int64
	links     map[string]*linkEntry
	transfers map[string]*transferEntry
	closed    bool
	update    string // highest valid version reported by the updater or a default-server transfer, or ""
	updReady  string // version the updater has verified and staged, or ""
	updError  string // the updater's failure message, or ""
	readySeen bool
	out       []outItem
	awake     bool // KeepAwake last asked to hold the assertion
	emitMu    sync.Mutex

	coal coalescer

	// readyWait bounds how long Approve/AnswerRelay wait for a transfer
	// whose Start has not returned yet.
	readyWait time.Duration
}

// New returns a Service. cfg.Emit must be set.
func New(cfg Config) *Service {
	s := &Service{
		cfg:       cfg,
		core:      cfg.core,
		clk:       cfg.clock,
		links:     map[string]*linkEntry{},
		transfers: map[string]*transferEntry{},
		readyWait: readyTimeout,
	}
	if s.core == nil {
		s.core = realCore{}
	}
	if s.clk == nil {
		s.clk = realClock{}
	}
	if s.cfg.freeSpace == nil {
		s.cfg.freeSpace = platform.FreeSpace
	}
	if s.cfg.Emit == nil {
		s.cfg.Emit = func(StateEvent) {}
	}
	return s
}

// UI returns the facade that is bound to JavaScript.
func (s *Service) UI() *UI { return &UI{s: s} }

func (s *Service) defaultServer() string {
	if s.cfg.ServerURL != "" {
		return s.cfg.ServerURL
	}
	return appcore.DefaultServerURL
}

// DefaultServer returns the server whose update notices the app trusts and
// whose download links it opens.
func (s *Service) DefaultServer() string { return s.defaultServer() }

func (s *Service) downloadsDir() string {
	if s.cfg.DownloadsDir != "" {
		return s.cfg.DownloadsDir
	}
	return platform.DownloadsDir()
}

func (s *Service) options() *appcore.Options {
	o := appcore.NewOptions()
	o.ServerURL = s.cfg.ServerURL
	o.ClientApp = "desktop"
	o.ClientVersion = s.cfg.AppVersion
	if s.cfg.Transport != "" {
		_ = o.SetTransport(s.cfg.Transport) // invalid values stay on auto
	}
	return o
}

func (s *Service) nowMs() int64 { return s.clk.Now().UnixMilli() }

// ── outbox ───────────────────────────────────────────────────────────────

// queueLocked appends to the outbox. Items are appended in rev order under
// s.mu and flushed in that order.
func (s *Service) queueLocked(it outItem) { s.out = append(s.out, it) }

// flush delivers queued events and reports, in order, outside s.mu. The Emit
// and Report callbacks must not call any Service or UI method (flush is not
// re-entrant).
func (s *Service) flush() {
	s.emitMu.Lock()
	defer s.emitMu.Unlock()
	for {
		s.mu.Lock()
		batch := s.out
		s.out = nil
		s.mu.Unlock()
		if len(batch) == 0 {
			return
		}
		for _, it := range batch {
			if it.ev != nil {
				s.cfg.Emit(*it.ev)
			}
			if it.rep != nil && s.cfg.Report != nil {
				s.cfg.Report(*it.rep)
			}
			if it.awake != nil && s.cfg.KeepAwake != nil {
				s.cfg.KeepAwake(*it.awake)
			}
		}
	}
}

func (s *Service) reportLocked(r ReportEvent) {
	if s.cfg.Report != nil {
		s.queueLocked(outItem{rep: &r})
	}
}

func copyLink(st LinkState) *LinkState { c := st; return &c }

func copyTransfer(st TransferState) *TransferState {
	c := st
	if st.Approval != nil {
		a := *st.Approval
		c.Approval = &a
	}
	if st.Rearm != nil {
		r := *st.Rearm
		c.Rearm = &r
	}
	return &c
}

// stampLinkLocked bumps the revision, stamps the entry and queues its event.
func (s *Service) stampLinkLocked(e *linkEntry) {
	s.rev++
	e.st.Rev = s.rev
	s.queueLocked(outItem{ev: &StateEvent{Rev: s.rev, Link: copyLink(e.st)}})
	if e.st.Status != e.reported {
		e.reported = e.st.Status
		s.reportLocked(ReportEvent{Event: "link", SessionID: e.st.SessionID, Host: e.st.Host, Status: e.st.Status, ErrorCode: e.st.ErrorCode})
	}
}

func (s *Service) stampTransferLocked(e *transferEntry) {
	s.rev++
	e.st.Rev = s.rev
	s.queueLocked(outItem{ev: &StateEvent{Rev: s.rev, Transfer: copyTransfer(e.st)}})
	s.syncAwakeLocked()
	if e.st.Status != e.reported {
		e.reported = e.st.Status
		if e.st.Kind == KindSend {
			s.reportLocked(ReportEvent{Event: "send", ID: e.st.ID, Status: e.st.Status, Items: e.items, SessionID: e.sessionID})
		}
		s.reportLocked(ReportEvent{Event: "transfer", ID: e.st.ID, Kind: e.st.Kind, Status: e.st.Status, ErrorCode: e.st.ErrorCode})
	}
}

// activeStatus reports whether a transfer in this status keeps the computer
// awake. Preparing and waiting do not: a sender can wait hours for a receiver.
func activeStatus(st string) bool {
	switch st {
	case StatusConnecting, StatusApproval, StatusRelay, StatusTransferring:
		return true
	}
	return false
}

// syncAwakeLocked queues a KeepAwake call when the number of active
// transfers moves between zero and non-zero.
func (s *Service) syncAwakeLocked() {
	if s.cfg.KeepAwake == nil {
		return
	}
	active := false
	for _, t := range s.transfers {
		if activeStatus(t.st.Status) {
			active = true
			break
		}
	}
	if active && s.closed {
		active = false // shutting down: never take the assertion again
	}
	if active != s.awake {
		s.awake = active
		s.queueLocked(outItem{awake: &active})
	}
}

func (s *Service) removedLocked(id string) {
	s.rev++
	s.queueLocked(outItem{ev: &StateEvent{Rev: s.rev, Removed: id}})
}

func (s *Service) nextSeqLocked() int64 { s.seq++; return s.seq }

// ── snapshot ─────────────────────────────────────────────────────────────

// snapshot returns the whole state; the first call also reports that the
// frontend is up.
func (s *Service) snapshot() Snapshot {
	s.mu.Lock()
	snap := Snapshot{Rev: s.rev, UpdateAvailable: s.update, UpdateReady: s.updReady, UpdateError: s.updError, Links: []LinkState{}, Transfers: []TransferState{}}
	for _, e := range s.links {
		snap.Links = append(snap.Links, e.st)
	}
	for _, e := range s.transfers {
		snap.Transfers = append(snap.Transfers, *copyTransfer(e.st))
	}
	if !s.readySeen {
		s.readySeen = true
		s.reportLocked(ReportEvent{Event: "frontend_ready"})
	}
	s.mu.Unlock()
	sort.Slice(snap.Links, func(i, j int) bool { return snap.Links[i].Seq < snap.Links[j].Seq })
	sort.Slice(snap.Transfers, func(i, j int) bool { return snap.Transfers[i].Seq < snap.Transfers[j].Seq })
	s.flush()
	return snap
}

func (s *Service) appInfo(version, coreVersion, platformName string) AppInfo {
	return AppInfo{Version: version, CoreVersion: coreVersion, Server: s.defaultServer(), Platform: platformName, DownloadsDir: s.downloadsDir()}
}

// ── links (receive side) ─────────────────────────────────────────────────

func (s *Service) openLinkCount() int {
	n := 0
	for _, e := range s.links {
		if e.st.Status != LinkAccepted {
			n++
		}
	}
	return n
}

// OpenLink starts previewing a link or bare code. It is the entry point for
// typed or pasted text and for links that arrive from the OS.
func (s *Service) OpenLink(input string, src Source) OpenResult {
	res := s.openLink(input, src)
	s.flush()
	return res
}

func (s *Service) openLink(input string, src Source) OpenResult {
	if src == SrcPaste {
		s.mu.Lock()
		s.reportLocked(ReportEvent{Event: "intent", Source: string(src), Links: 1})
		s.mu.Unlock()
	}
	l, perr := s.core.Parse(input, s.defaultServer())
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return OpenResult{ErrorCode: CodeInvalidState, ErrorMessage: copyFor(CodeInvalidState)}
	}
	if perr != nil {
		code := errorCode(perr)
		if code == "" {
			code = appcore.CodeInvalidLink
		}
		msg, _ := errorTexts(perr, code)
		res := OpenResult{ErrorCode: code, ErrorMessage: msg}
		// A link the OS handed us has no input field to show the error in,
		// so it becomes a card the user can dismiss.
		if (src == SrcArgv || src == SrcSecondInstance || src == SrcAppleEventURL) && s.openLinkCount() < maxOpenLinks {
			e := &linkEntry{st: LinkState{
				ID: s.newIDLocked("l"), Seq: s.nextSeqLocked(), Source: string(src), Status: LinkInvalid,
				ErrorCode: code, ErrorMessage: res.ErrorMessage,
			}}
			s.links[e.st.ID] = e
			s.stampLinkLocked(e)
			res.LinkID = e.st.ID
		}
		return res
	}
	sid := l.SessionID()
	for _, e := range s.links {
		if e.st.SessionID == sid && e.st.Status != LinkInvalid && e.st.Status != LinkAccepted {
			return OpenResult{LinkID: e.st.ID}
		}
	}
	for _, t := range s.transfers {
		if t.sessionID == sid && !t.isFinal && t.st.Kind == KindReceive {
			return OpenResult{LinkID: t.linkID}
		}
	}
	if s.openLinkCount() >= maxOpenLinks {
		return OpenResult{ErrorCode: CodeTooMany, ErrorMessage: copyFor(CodeTooMany)}
	}
	e := &linkEntry{
		link: l,
		gen:  1,
		st: LinkState{
			ID: s.newIDLocked("l"), Seq: s.nextSeqLocked(), Source: string(src), SessionID: sid, Host: l.Host(),
			DefaultServer: l.IsDefaultServer(s.defaultServer()), PostQuantum: l.PostQuantum(),
			Status: LinkLoading, DestDir: s.downloadsDir(),
		},
	}
	s.links[e.st.ID] = e
	s.stampLinkLocked(e)
	pf := s.newFetchLocked(e)
	go s.fetchPreview(e, e.gen, pf)
	return OpenResult{LinkID: e.st.ID}
}

var idCounter struct {
	sync.Mutex
	n int64
}

func (s *Service) newIDLocked(prefix string) string {
	idCounter.Lock()
	defer idCounter.Unlock()
	idCounter.n++
	return prefix + strconv.FormatInt(idCounter.n, 10)
}

// newFetchLocked creates the entry's preview fetch (no I/O until Run).
func (s *Service) newFetchLocked(e *linkEntry) previewFetch {
	pf, err := s.core.NewPreviewFetch(s.options(), e.link)
	if err != nil {
		pf = failedFetch{err: err}
	}
	e.fetch = pf
	return pf
}

// failedFetch reports a fetch that could not be created.
type failedFetch struct{ err error }

func (f failedFetch) Run() (*appcore.Preview, error) { return nil, f.err }
func (failedFetch) Cancel()                          {}

// abandonFetchLocked stops the entry's in-flight fetch and drops its result.
func (e *linkEntry) abandonFetchLocked() {
	e.gen++
	if e.fetch != nil {
		e.fetch.Cancel()
		e.fetch = nil
	}
}

func (s *Service) fetchPreview(e *linkEntry, gen int, pf previewFetch) {
	p, err := pf.Run()
	s.mu.Lock()
	if s.links[e.st.ID] != e || e.gen != gen || e.st.Status != LinkLoading {
		s.mu.Unlock()
		return // declined, retried or evicted meanwhile
	}
	e.fetch = nil
	switch {
	case err == nil && p != nil:
		e.preview = p
		e.st.Status = LinkReady
		e.st.Name, e.st.Size, e.st.IsFolder, e.st.FileCount = p.Name, p.Size, p.IsFolder, p.FileCount
		e.st.ErrorCode, e.st.ErrorMessage, e.st.ErrorDetail = "", "", ""
	default:
		code := errorCode(err)
		if code == "" {
			code = appcore.CodeInternal
		}
		if deadLinkCode(code) {
			e.st.Status = LinkInvalid
		} else {
			e.st.Status = LinkUnavailable
		}
		msg, detail := errorTexts(err, code)
		e.st.ErrorCode, e.st.ErrorMessage, e.st.ErrorDetail = code, msg, detail
	}
	s.rev++ // PreviewRev is unique to this result
	e.st.PreviewRev = s.rev
	s.stampLinkLocked(e)
	s.mu.Unlock()
	s.flush()
}

// RetryPreview fetches the preview again for a link that could not get one.
func (s *Service) RetryPreview(linkID string) {
	s.mu.Lock()
	e := s.links[linkID]
	if e == nil || e.st.Status != LinkUnavailable {
		s.mu.Unlock()
		return
	}
	e.abandonFetchLocked()
	e.st.Status = LinkLoading
	e.st.ErrorCode, e.st.ErrorMessage, e.st.ErrorDetail = "", "", ""
	s.stampLinkLocked(e)
	gen := e.gen
	pf := s.newFetchLocked(e)
	s.mu.Unlock()
	go s.fetchPreview(e, gen, pf)
	s.flush()
}

// DeclineLink drops a link that has not been accepted.
func (s *Service) DeclineLink(linkID string) {
	s.mu.Lock()
	e := s.links[linkID]
	if e == nil || e.st.Status == LinkAccepted {
		s.mu.Unlock()
		return
	}
	e.abandonFetchLocked()
	delete(s.links, linkID)
	s.removedLocked(linkID)
	s.mu.Unlock()
	s.flush()
}

// SetDestination sets where a link's transfer is saved. dir must be an
// absolute path to an existing directory.
func (s *Service) SetDestination(linkID, dir string) error {
	if !filepath.IsAbs(dir) {
		return errors.New(CodeInvalidDestination)
	}
	if fi, err := os.Stat(dir); err != nil || !fi.IsDir() {
		return errors.New(CodeInvalidDestination)
	}
	s.mu.Lock()
	e := s.links[linkID]
	if e == nil {
		s.mu.Unlock()
		return errors.New(CodeNotFound)
	}
	if e.st.Status == LinkAccepted || e.st.Status == LinkInvalid {
		s.mu.Unlock()
		return errors.New(CodeInvalidState)
	}
	e.st.DestDir = dir
	s.stampLinkLocked(e)
	s.mu.Unlock()
	s.flush()
	return nil
}

// maxBytes is the receive cap: the free space on the destination minus a
// margin, at most 1 TiB, and always positive (streaming senders are refused
// otherwise).
func (s *Service) maxBytes(dest string) int64 {
	free, err := s.cfg.freeSpace(dest)
	if err != nil {
		return fallbackMaxRcv
	}
	if free <= freeSpaceKeep {
		return 1
	}
	n := free - freeSpaceKeep
	if n > maxReceiveCap {
		n = maxReceiveCap
	}
	return int64(n)
}

// AcceptLink starts the receive for a previewed link. previewRev must be the
// PreviewRev of the preview the user saw.
func (s *Service) AcceptLink(linkID string, previewRev int64) AcceptResult {
	s.mu.Lock()
	e := s.links[linkID]
	if e == nil {
		s.mu.Unlock()
		return AcceptResult{ErrorCode: CodeNotFound}
	}
	if e.st.Status == LinkAccepted {
		id := e.st.TransferID
		s.mu.Unlock()
		return AcceptResult{TransferID: id}
	}
	if s.closed || (e.st.Status != LinkReady && e.st.Status != LinkUnavailable) {
		s.mu.Unlock()
		return AcceptResult{ErrorCode: CodeInvalidState}
	}
	if previewRev != e.st.PreviewRev {
		s.mu.Unlock()
		return AcceptResult{ErrorCode: CodeStalePreview}
	}
	dest := e.st.DestDir
	var approved *appcore.Preview
	if e.st.Status == LinkReady {
		approved = e.preview // the exact object the UI rendered
	}
	t := &transferEntry{
		ready: make(chan struct{}), final: make(chan struct{}), linkID: linkID, sessionID: e.st.SessionID, trusted: e.st.DefaultServer,
		st: TransferState{
			ID: s.newIDLocked("t"), Seq: s.nextSeqLocked(), Kind: KindReceive, Status: StatusConnecting, Step: StepServer,
			Name: e.st.Name, Size: e.st.Size, IsFolder: e.st.IsFolder, FileCount: e.st.FileCount,
			StartedMs: s.nowMs(),
		},
	}
	s.transfers[t.st.ID] = t
	e.st.Status = LinkAccepted
	e.st.TransferID = t.st.ID
	s.stampLinkLocked(e)
	s.stampTransferLocked(t)
	link := e.link
	s.mu.Unlock()
	s.flush()

	params := receiveParams{OutputDir: dest, MaxBytes: s.maxBytes(dest), Approved: approved}
	h, err := s.core.StartReceive(s.options(), link, params, &listener{s: s, e: t})
	s.attach(t, h, err)
	return AcceptResult{TransferID: t.st.ID}
}

// ── sends ────────────────────────────────────────────────────────────────

// SendPaths starts one send of all paths and returns its transfer ID.
func (s *Service) SendPaths(paths []string, src Source) (string, error) {
	if len(paths) == 0 {
		return "", errors.New("nothing to send")
	}
	name, size, isFolder := describePaths(paths)
	s.mu.Lock()
	if src == SrcDrop || src == SrcPicker {
		s.reportLocked(ReportEvent{Event: "intent", Source: string(src), Files: len(paths)})
	}
	if s.closed {
		s.mu.Unlock()
		return "", errors.New(CodeInvalidState)
	}
	t := &transferEntry{
		ready: make(chan struct{}), final: make(chan struct{}), items: len(paths), trusted: true,
		st: TransferState{
			ID: s.newIDLocked("t"), Seq: s.nextSeqLocked(), Kind: KindSend, Status: StatusPreparing, Step: StepServer,
			Name: name, Size: size, IsFolder: isFolder, FileCount: int64(len(paths)), StartedMs: s.nowMs(),
		},
	}
	s.transfers[t.st.ID] = t
	s.stampTransferLocked(t)
	s.mu.Unlock()
	s.flush()

	// StartSend returns at once; the core walks the paths on the transfer.
	h, err := s.core.StartSend(s.options(), sendParams{Paths: append([]string(nil), paths...)}, &listener{s: s, e: t})
	s.attach(t, h, err)
	return t.st.ID, nil
}

func describePaths(paths []string) (name string, size int64, isFolder bool) {
	if len(paths) != 1 {
		return strconv.Itoa(len(paths)) + " items", 0, false
	}
	name = filepath.Base(paths[0])
	if fi, err := os.Stat(paths[0]); err == nil {
		isFolder = fi.IsDir()
		if !isFolder {
			size = fi.Size()
		}
	}
	return name, size, isFolder
}

// attach records the outcome of Start: the handle or a synchronous failure.
func (s *Service) attach(t *transferEntry, h handle, err error) {
	s.mu.Lock()
	if err != nil {
		code := errorCode(err)
		if code == "" {
			code = appcore.CodeInternal
		}
		msg, detail := errorTexts(err, code)
		s.finishLocked(t, StatusFailed, code, msg, detail)
		close(t.ready)
		s.mu.Unlock()
		s.flush()
		return
	}
	t.h = h
	cancel := t.cancelReq
	close(t.ready)
	s.mu.Unlock()
	if cancel {
		h.Cancel()
	}
}

// finishLocked puts an entry into its final state. It is the only place
// that does, and it runs once.
func (s *Service) finishLocked(t *transferEntry, status, code, message, detail string) {
	if t.isFinal {
		return
	}
	t.isFinal = true
	t.st.Status = status
	t.st.Approval, t.st.Relay, t.st.Rearm = nil, false, nil
	t.st.Signaling = ""
	if code != "" {
		t.st.ErrorCode = code
		if message == "" {
			message = copyFor(code)
		}
		t.st.ErrorMessage = message
		if detail != message {
			t.st.ErrorDetail = detail
		}
	}
	now := s.nowMs()
	t.st.FinishedMs = now
	if t.st.DurationMs == 0 && t.st.StartedMs > 0 {
		t.st.DurationMs = now - t.st.StartedMs
	}
	s.stampTransferLocked(t)
	close(t.final)
}

// ── transfer actions ─────────────────────────────────────────────────────

func (s *Service) transfer(id string) *transferEntry {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.transfers[id]
}

// waitHandle returns the transfer's handle, waiting briefly if Start has not
// returned yet. It returns nil if there is none.
func (s *Service) waitHandle(t *transferEntry) handle {
	select {
	case <-t.ready:
	case <-time.After(s.readyWait):
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return t.h
}

// Cancel stops a transfer (for a send waiting for a receiver, "Stop
// sharing"). A cancel that arrives before Start returns is stored and applied
// as soon as the handle is set, so it is never lost.
func (s *Service) Cancel(id string) {
	s.mu.Lock()
	t := s.transfers[id]
	if t == nil || t.isFinal {
		s.mu.Unlock()
		return
	}
	t.cancelReq = true
	h := t.h
	s.mu.Unlock()
	if h != nil {
		h.Cancel()
	}
}

// AnswerRelay answers a relay prompt.
func (s *Service) AnswerRelay(id string, allow bool) {
	t := s.transfer(id)
	if t == nil {
		return
	}
	h := s.waitHandle(t)
	if h == nil {
		return
	}
	s.mu.Lock()
	if !t.isFinal && t.st.Relay {
		t.st.Relay = false
		s.restoreAfterRelayLocked(t)
		s.stampTransferLocked(t)
	}
	s.mu.Unlock()
	h.AnswerRelay(allow)
	s.flush()
}

func (s *Service) restoreAfterRelayLocked(t *transferEntry) {
	if t.st.Status == StatusRelay {
		st := t.prevStatus
		if st == "" || st == StatusRelay {
			st = StatusConnecting
		}
		t.st.Status = st
	}
}

// Approve answers an approval prompt for an incoming transfer.
func (s *Service) Approve(id string, allow bool) {
	t := s.transfer(id)
	if t == nil {
		return
	}
	h := s.waitHandle(t)
	if h == nil {
		return
	}
	s.mu.Lock()
	if !t.isFinal && t.st.Approval != nil {
		t.st.Approval = nil
		if allow {
			t.st.Status = StatusTransferring
		}
		s.stampTransferLocked(t)
	}
	s.mu.Unlock()
	h.Approve(allow)
	s.flush()
}

// Dismiss removes a finished transfer or a dead link.
func (s *Service) Dismiss(id string) {
	s.mu.Lock()
	if t := s.transfers[id]; t != nil && t.isFinal {
		delete(s.transfers, id)
		s.removedLocked(id)
		if t.linkID != "" {
			if l := s.links[t.linkID]; l != nil {
				delete(s.links, t.linkID)
				s.removedLocked(t.linkID)
			}
		}
	} else if l := s.links[id]; l != nil && l.st.Status == LinkInvalid {
		l.abandonFetchLocked()
		delete(s.links, id)
		s.removedLocked(id)
	}
	s.mu.Unlock()
	s.flush()
}

// ShareURL returns the share link of a send, for Copy. It never leaves Go
// except through the clipboard and the send's own card.
func (s *Service) ShareURL(transferID string) (string, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	t := s.transfers[transferID]
	if t == nil || t.st.Kind != KindSend || t.st.ShareURL == "" {
		return "", false
	}
	return t.st.ShareURL, true
}

// SavedPath returns where a finished receive was saved, for Reveal.
func (s *Service) SavedPath(transferID string) (string, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	t := s.transfers[transferID]
	if t == nil || t.st.Kind != KindReceive || t.st.Status != StatusDone || t.st.SavedPath == "" {
		return "", false
	}
	return t.st.SavedPath, true
}

// Shutdown stops new work, cancels every transfer that is not final and
// waits up to grace for them to end, so senders get their cancel out.
func (s *Service) Shutdown(grace time.Duration) {
	s.mu.Lock()
	s.closed = true
	for _, e := range s.links {
		e.abandonFetchLocked()
	}
	var pending []*transferEntry
	for _, t := range s.transfers {
		if !t.isFinal {
			pending = append(pending, t)
		}
	}
	s.mu.Unlock()
	s.coal.stop()
	for _, t := range pending {
		s.Cancel(t.st.ID)
	}
	deadline := time.NewTimer(grace)
	defer deadline.Stop()
	for _, t := range pending {
		select {
		case <-t.final:
		case <-deadline.C:
			return
		}
	}
}

// ── listener ─────────────────────────────────────────────────────────────

// listener adapts appcore's callbacks to state changes. Each callback runs on
// appcore's single dispatcher goroutine for the transfer.
type listener struct {
	s *Service
	e *transferEntry
}

// update runs f on a non-final entry under the lock, stamps it and flushes.
func (l *listener) update(f func(t *transferEntry)) {
	s := l.s
	s.mu.Lock()
	if l.e.isFinal {
		s.mu.Unlock()
		return
	}
	f(l.e)
	s.stampTransferLocked(l.e)
	s.mu.Unlock()
	s.flush()
}

func (l *listener) OnPhase(phase string) {
	l.update(func(t *transferEntry) {
		t.st.Phase = phase
		t.advance(stepForPhase(t.st.Kind, phase))
	})
}

func (l *listener) OnLink(shareURL, code string) {
	l.update(func(t *transferEntry) {
		t.st.ShareURL = shareURL
		if pl, err := l.s.core.Parse(shareURL, l.s.defaultServer()); err == nil {
			t.sessionID = pl.SessionID()
		}
		t.st.Status = StatusWaiting
		t.st.Signaling = ""
		t.advance(StepPeer)
	})
}

func (l *listener) OnLinkExpiry(expiresAtMs int64) {
	l.update(func(t *transferEntry) { t.st.ExpiresMs = expiresAtMs })
}

func (l *listener) OnSignaling(state string) {
	l.update(func(t *transferEntry) {
		if state == "reconnected" {
			state = ""
		}
		t.st.Signaling = state
	})
}

func (l *listener) OnPeer(clientType string) {
	l.update(func(t *transferEntry) {
		t.st.PeerType = clientType
		t.advance(StepKeys)
		if t.st.Status == StatusWaiting || t.st.Status == StatusPreparing {
			t.st.Status = StatusConnecting
		}
	})
}

func (l *listener) OnVerifyCode(code string) {
	l.update(func(t *transferEntry) {
		t.st.VerifyCode = code
		t.advance(StepRoute)
		if t.st.Status == StatusWaiting {
			t.st.Status = StatusConnecting
		}
	})
}

func (l *listener) OnConnection(method, state string, relayed bool, detail string) {
	if method != "tcp" && method != "webrtc" {
		return
	}
	l.update(func(t *transferEntry) {
		// Only "selected" is authoritative; the others are per-method progress
		// and a losing method can report "connected" after the winner is chosen.
		switch {
		case state == "selected":
			t.st.Method, t.st.Relayed = method, relayed
		case method == "tcp":
			t.st.TCPState = state
		default:
			t.st.WebRTCState = state
		}
	})
}

// SetUpdateState records the updater's status and sends it to the UI. The
// version can only raise the known highest version, never lower it.
func (s *Service) SetUpdateState(available, ready, errMsg string) {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return
	}
	if available != "" && appcore.IsNewerVersion("0.0.0", available) &&
		(s.update == "" || appcore.IsNewerVersion(s.update, available)) {
		s.update = available
	}
	s.updReady, s.updError = ready, errMsg
	s.rev++
	s.queueLocked(outItem{ev: &StateEvent{
		Rev: s.rev, UpdateStatus: true, UpdateAvailable: s.update, UpdateReady: ready, UpdateError: errMsg,
	}})
	s.mu.Unlock()
	s.flush()
}

// Busy reports whether any transfer is still running or a share link is live,
// so the app must not restart now.
func (s *Service) Busy() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, t := range s.transfers {
		if !t.isFinal {
			return true
		}
	}
	return false
}

// OnUpdateAvailable remembers the highest version reported. Only transfers
// against the app's default server count (a link to another server must not
// be able to plant an update notice), and the value must be a real version.
// The snapshot and a state event carry it to the update banner.
func (l *listener) OnUpdateAvailable(latestVersion string) {
	s := l.s
	s.mu.Lock()
	if !l.e.trusted || !appcore.IsNewerVersion("0.0.0", latestVersion) ||
		(s.update != "" && !appcore.IsNewerVersion(s.update, latestVersion)) {
		s.mu.Unlock()
		return
	}
	s.update = latestVersion
	s.rev++
	s.queueLocked(outItem{ev: &StateEvent{Rev: s.rev, UpdateAvailable: latestVersion}})
	s.mu.Unlock()
	s.flush()
}

func (l *listener) OnMetadata(name string, size int64, isFolder bool, fileCount int64) {
	l.update(func(t *transferEntry) {
		t.st.Name, t.st.Size, t.st.IsFolder, t.st.FileCount = name, size, isFolder, fileCount
		if size > 0 {
			t.st.Total = size
		}
	})
}

func (l *listener) OnApprovalNeeded(name string, size int64, isFolder bool, fileCount int64) {
	l.update(func(t *transferEntry) {
		t.st.Approval = &Approval{Name: name, Size: size, IsFolder: isFolder, FileCount: fileCount}
		t.st.Status = StatusApproval
	})
}

func (l *listener) OnProgress(done, total int64) {
	l.update(func(t *transferEntry) {
		t.st.Done = done
		t.advance(StepData)
		t.st.SpeedBps = t.speed.add(done, l.s.clk.Now())
		if total > 0 {
			t.st.Total = total
		}
		t.st.Approval = nil
		t.st.Rearm = nil
		if t.st.Status != StatusRelay {
			t.st.Status = StatusTransferring
		}
	})
}

func (l *listener) OnRelayPrompt() {
	l.update(func(t *transferEntry) {
		if t.st.Status != StatusRelay {
			t.prevStatus = t.st.Status
		}
		t.st.Relay = true
		t.st.Status = StatusRelay
	})
}

func (l *listener) OnRelayPromptClosed() {
	l.update(func(t *transferEntry) {
		t.st.Relay = false
		l.s.restoreAfterRelayLocked(t)
	})
}

func (l *listener) OnRearm(reason string, attempt, max int64) {
	l.update(func(t *transferEntry) {
		t.st.Rearm = &Rearm{Reason: reason, Attempt: attempt, Max: max}
		t.st.Relay, t.st.Approval = false, nil
		t.st.VerifyCode, t.st.PeerType, t.st.Method, t.st.Relayed = "", "", "", false
		t.st.Done, t.st.SpeedBps, t.speed = 0, 0, speedMeter{}
		t.st.Step, t.st.TCPState, t.st.WebRTCState = StepPeer, "", ""
		t.st.Status = StatusWaiting
	})
}

func (l *listener) OnComplete(totalBytes, durationMs int64, savedPath string) {
	s := l.s
	s.mu.Lock()
	t := l.e
	if t.isFinal {
		s.mu.Unlock()
		return
	}
	t.st.Done, t.st.Total = totalBytes, totalBytes
	if t.st.Kind == KindReceive {
		t.st.SavedPath = savedPath
	}
	t.st.DurationMs = durationMs
	s.finishLocked(t, StatusDone, "", "", "")
	s.mu.Unlock()
	s.flush()
}

func (l *listener) OnError(code, message, detail string) {
	s := l.s
	s.mu.Lock()
	if l.e.isFinal {
		s.mu.Unlock()
		return
	}
	status := StatusFailed
	if code == appcore.CodeCancelled {
		status = StatusCancelled
	}
	s.finishLocked(l.e, status, code, message, detail)
	s.mu.Unlock()
	s.flush()
}

var _ appcore.Listener = (*listener)(nil)
