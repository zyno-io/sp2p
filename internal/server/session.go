// SPDX-License-Identifier: MIT

package server

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"log/slog"
	"sync"
	"sync/atomic"
	"time"

	"github.com/coder/websocket"
	"github.com/zyno-io/sp2p/internal/signal"
)

const (
	sessionIDLength         = 8
	sessionMaxAge           = 1 * time.Hour
	sessionIdleMax          = 5 * time.Minute
	reapInterval            = 30 * time.Second
	DefaultMaxSessionsPerIP = 10   // max concurrent sessions per client IP
	DefaultMaxTotalSessions = 1000 // global session cap
)

var (
	ErrTooManySessions      = errors.New("server at session capacity")
	ErrTooManySessionsForIP = errors.New("too many sessions for this IP")
	ErrSessionNotFound      = errors.New("session not found")
	ErrSessionFull          = errors.New("session already has a receiver")
	ErrPeerVersion          = errors.New("protocol version mismatch with sender")
	ErrSenderReconnecting   = errors.New("sender is reconnecting")
	ErrLinkClosed           = errors.New("link was closed by its sender")
	ErrSessionIDTaken       = errors.New("session ID is taken by another session")
	ErrSessionBusy          = errors.New("session already has a receiver")
	ErrResumeRateLimited    = errors.New("too many resumes for this session")
)

const (
	// DefaultLinkTTL is how long a resumable link stays valid.
	DefaultLinkTTL = 24 * time.Hour
	// DefaultSenderGrace is how long a waiting session survives without its sender socket.
	DefaultSenderGrace = 10 * time.Minute

	maxResumesPerMinute = 10

	// DefaultMaxTombstones caps the closed-link marker map.
	DefaultMaxTombstones = 100_000
)

// DetachResult describes what Detach did with a session.
type DetachResult int

const (
	// DetachStale means the socket was superseded or the session is gone; nothing changed.
	DetachStale DetachResult = iota
	// DetachKept means the session stays alive, waiting for its sender to resume.
	DetachKept
	// DetachRemoved means the session was deleted.
	DetachRemoved
)

// Unambiguous alphabet: excludes 0, 1, i, l, o to avoid confusion.
const alphabet = "23456789abcdefghjkmnpqrstuvwxyz"

// Session represents a signaling session between a sender and receiver.
type Session struct {
	ID               string
	IP               string // client IP for rate limiting
	SenderClientType string // "cli", "browser", or ""
	SenderClientApp  string // "desktop", "ios", "android", or "" (normalized)
	SenderVersion    int    // protocol version from hello
	CreatedAt        time.Time
	LastSeen         time.Time // guarded by SessionManager.mu
	sender           atomic.Pointer[websocket.Conn]
	receiver         atomic.Pointer[websocket.Conn]
	joinedAt         atomic.Int64           // unix nanos when receiver joined (0 = not yet joined)
	fileInfo         atomic.Pointer[string] // encrypted file metadata (set by sender, read via HTTP)
	receiverApp      atomic.Pointer[string] // receiver's native app id, "" if none
	turnOnce         sync.Once
	turnServers      []signal.ICEServer

	// Resume state, guarded by SessionManager.mu.
	Resumable         bool
	Nonce             [8]byte
	ExpiresAt         time.Time // link expiry (resumable only)
	DetachedAt        time.Time // zero while a sender socket is attached
	resumePending     bool      // resumed, but the sender has not been sent its Welcome yet
	resumeWindowStart time.Time
	resumeCount       int
}

// Sender returns the sender connection, or nil while detached (safe for concurrent access).
func (s *Session) Sender() *websocket.Conn {
	return s.sender.Load()
}

func (s *Session) setSender(conn *websocket.Conn) {
	s.sender.Store(conn)
}

// CloseConns closes both sender and receiver WebSocket connections (best-effort).
func (s *Session) CloseConns() {
	if sender := s.Sender(); sender != nil {
		sender.Close(websocket.StatusGoingAway, "session ended")
	}
	if recv := s.Receiver(); recv != nil {
		recv.Close(websocket.StatusGoingAway, "session ended")
	}
}

// Receiver returns the receiver connection (safe for concurrent access).
func (s *Session) Receiver() *websocket.Conn {
	return s.receiver.Load()
}

// SetReceiver sets the receiver connection (safe for concurrent access).
func (s *Session) SetReceiver(conn *websocket.Conn) {
	s.receiver.Store(conn)
	s.joinedAt.Store(time.Now().UnixNano())
}

// JoinedAt returns when the receiver joined, or zero time if not yet joined.
func (s *Session) JoinedAt() time.Time {
	if ns := s.joinedAt.Load(); ns != 0 {
		return time.Unix(0, ns)
	}
	return time.Time{}
}

// ReceiverClientApp returns the joined receiver's native app id ("" for CLI
// and browser receivers).
func (s *Session) ReceiverClientApp() string {
	if p := s.receiverApp.Load(); p != nil {
		return *p
	}
	return ""
}

// SetReceiverClientApp records the receiver's (already normalized) app id.
func (s *Session) SetReceiverClientApp(app string) {
	s.receiverApp.Store(&app)
}

// FileInfoData returns the encrypted file metadata (safe for concurrent access).
func (s *Session) FileInfoData() string {
	if p := s.fileInfo.Load(); p != nil {
		return *p
	}
	return ""
}

// SetFileInfo stores the encrypted file metadata (safe for concurrent access).
func (s *Session) SetFileInfo(data string) {
	s.fileInfo.Store(&data)
}

// SessionManager manages in-memory signaling sessions.
type SessionManager struct {
	mu               sync.RWMutex
	sessions         map[string]*Session
	ipCounts         map[string]int // per-IP active session count
	maxTotalSessions int
	maxSessionsPerIP int
	done             chan struct{}
	stopOnce         sync.Once
	linkTTL          time.Duration
	senderGrace      time.Duration
	tombstones       map[string]time.Time // closed resumable link ID -> link expiry
	maxTombstones    int
	genID            func() (string, error) // session ID generator (injectable for tests)
	now              func() time.Time
}

// NewSessionManager creates a new session manager and starts the reaper.
// Pass 0 for either limit to use the default.
func NewSessionManager(maxTotal, maxPerIP int) *SessionManager {
	if maxTotal <= 0 {
		maxTotal = DefaultMaxTotalSessions
	}
	if maxPerIP <= 0 {
		maxPerIP = DefaultMaxSessionsPerIP
	}
	sm := &SessionManager{
		sessions:         make(map[string]*Session),
		ipCounts:         make(map[string]int),
		maxTotalSessions: maxTotal,
		maxSessionsPerIP: maxPerIP,
		done:             make(chan struct{}),
		linkTTL:          DefaultLinkTTL,
		senderGrace:      DefaultSenderGrace,
		tombstones:       make(map[string]time.Time),
		maxTombstones:    DefaultMaxTombstones,
		genID:            func() (string, error) { return generateID(sessionIDLength) },
		now:              time.Now,
	}
	go sm.reapLoop()
	return sm
}

// SetResumePolicy sets the link lifetime and the grace period a waiting
// session survives without its sender. Zero values keep the defaults.
func (sm *SessionManager) SetResumePolicy(linkTTL, grace time.Duration) {
	sm.mu.Lock()
	defer sm.mu.Unlock()
	if linkTTL > 0 {
		sm.linkTTL = linkTTL
	}
	if grace > 0 {
		sm.senderGrace = grace
	}
}

// Create creates a new session for the given sender connection.
// Returns ErrTooManySessions or ErrTooManySessionsForIP if limits are exceeded.
func (sm *SessionManager) Create(sender *websocket.Conn, ip string, hello ...signal.Hello) (*Session, error) {
	sm.mu.Lock()
	defer sm.mu.Unlock()

	if len(sm.sessions) >= sm.maxTotalSessions {
		return nil, ErrTooManySessions
	}
	if sm.ipCounts[ip] >= sm.maxSessionsPerIP {
		return nil, ErrTooManySessionsForIP
	}

	var id string
	for {
		var err error
		id, err = sm.genID()
		if err != nil {
			return nil, err
		}
		if _, exists := sm.sessions[id]; exists {
			continue
		}
		if _, closed := sm.tombstones[id]; closed {
			continue
		}
		break
	}

	now := sm.now()
	s := &Session{
		ID:        id,
		IP:        ip,
		CreatedAt: now,
		LastSeen:  now,
	}
	s.setSender(sender)
	if len(hello) != 0 {
		s.SenderClientType = hello[0].ClientType
		s.SenderClientApp = signal.NormalizeClientApp(hello[0].ClientApp)
		s.SenderVersion = hello[0].Version
		if hello[0].Resume {
			s.Resumable = true
			if _, err := rand.Read(s.Nonce[:]); err != nil {
				return nil, fmt.Errorf("crypto/rand: %w", err)
			}
			s.ExpiresAt = now.Add(sm.linkTTL)
		}
	}
	sm.sessions[id] = s
	sm.ipCounts[ip]++
	return s, nil
}

// Join adds a receiver to an existing session.
// Returns ErrSessionNotFound if the session does not exist,
// or ErrSessionFull if a receiver has already joined.
func (sm *SessionManager) Join(id string, receiver *websocket.Conn, version ...int) (*Session, error) {
	sm.mu.Lock()
	defer sm.mu.Unlock()

	s, ok := sm.sessions[id]
	if !ok {
		return nil, ErrSessionNotFound
	}
	if !s.DetachedAt.IsZero() || s.resumePending {
		return nil, ErrSenderReconnecting
	}
	if len(version) != 0 && version[0] != s.SenderVersion {
		return nil, ErrPeerVersion
	}
	if s.Receiver() != nil {
		return nil, ErrSessionFull
	}
	s.SetReceiver(receiver)
	s.LastSeen = sm.now()
	return s, nil
}

// IsClosed reports whether id is a link its sender closed (tombstoned).
func (sm *SessionManager) IsClosed(id string) bool {
	sm.mu.RLock()
	defer sm.mu.RUnlock()
	_, ok := sm.tombstones[id]
	return ok
}

// Get retrieves a session by ID.
func (sm *SessionManager) Get(id string) *Session {
	sm.mu.RLock()
	defer sm.mu.RUnlock()
	return sm.sessions[id]
}

// Touch updates the last-seen timestamp for a session.
func (sm *SessionManager) Touch(id string) {
	sm.mu.Lock()
	defer sm.mu.Unlock()
	if s, ok := sm.sessions[id]; ok {
		s.LastSeen = sm.now()
	}
}

// Remove deletes a session and closes peer connections.
func (sm *SessionManager) Remove(id string) {
	sm.mu.Lock()
	s, ok := sm.sessions[id]
	if ok {
		delete(sm.sessions, id)
		sm.decIP(s.IP)
	}
	sm.mu.Unlock()
	// Close connections outside the lock to avoid blocking.
	if ok {
		s.CloseConns()
	}
}

// RemoveSession deletes s only if it is still the registered session for its
// ID (IDs are reused by Resume), and closes its connections.
func (sm *SessionManager) RemoveSession(s *Session) {
	sm.mu.Lock()
	cur, ok := sm.sessions[s.ID]
	ok = ok && cur == s
	if ok {
		delete(sm.sessions, s.ID)
		sm.decIP(s.IP)
	}
	sm.mu.Unlock()
	if ok {
		s.CloseConns()
	}
}

// Unregister removes s from the manager, like RemoveSession, but closes no
// connections. Returns false if s is no longer the registered session.
func (sm *SessionManager) Unregister(s *Session) bool {
	sm.mu.Lock()
	defer sm.mu.Unlock()
	if cur, ok := sm.sessions[s.ID]; !ok || cur != s {
		return false
	}
	delete(sm.sessions, s.ID)
	sm.decIP(s.IP)
	return true
}

func (sm *SessionManager) decIP(ip string) {
	if ip == "" {
		return
	}
	sm.ipCounts[ip]--
	if sm.ipCounts[ip] <= 0 {
		delete(sm.ipCounts, ip)
	}
}

// Stop stops the reaper goroutine. Safe to call multiple times.
func (sm *SessionManager) Stop() {
	sm.stopOnce.Do(func() { close(sm.done) })
}

func (sm *SessionManager) reapLoop() {
	ticker := time.NewTicker(reapInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ticker.C:
			sm.reap()
		case <-sm.done:
			return
		}
	}
}

func (sm *SessionManager) reap() {
	sm.mu.Lock()
	now := sm.now()
	var expired []*Session
	for id, s := range sm.sessions {
		if sm.sessionExpired(s, now) {
			expired = append(expired, s)
			delete(sm.sessions, id)
			sm.decIP(s.IP)
		}
	}
	for id, exp := range sm.tombstones {
		if !now.Before(exp) {
			delete(sm.tombstones, id)
		}
	}
	sm.mu.Unlock()
	// Close connections outside the lock to avoid blocking.
	for _, s := range expired {
		slog.Info("session reaped", "session", s.ID, "age", now.Sub(s.CreatedAt).Round(time.Second), "idle", now.Sub(s.LastSeen).Round(time.Second))
		s.CloseConns()
	}
}

// sessionExpired reports whether the reaper should remove s. Caller holds sm.mu.
func (sm *SessionManager) sessionExpired(s *Session, now time.Time) bool {
	if !s.Resumable {
		return now.Sub(s.CreatedAt) > sessionMaxAge || now.Sub(s.LastSeen) > sessionIdleMax
	}
	if !now.Before(s.ExpiresAt) {
		return true
	}
	if !s.DetachedAt.IsZero() {
		return now.Sub(s.DetachedAt) > sm.senderGrace
	}
	if now.Sub(s.LastSeen) > sessionIdleMax {
		return true
	}
	if joined := s.JoinedAt(); !joined.IsZero() && now.Sub(joined) > sessionMaxAge {
		return true
	}
	return false
}

// Detach handles a sender socket going away. A resumable, unpaired, unexpired
// session is kept (detached) so the sender can resume; anything else is
// removed. Callers send peer-left and close the receiver after DetachRemoved.
func (sm *SessionManager) Detach(id string, conn *websocket.Conn) DetachResult {
	sm.mu.Lock()
	defer sm.mu.Unlock()
	s, ok := sm.sessions[id]
	if !ok || s.Sender() != conn {
		return DetachStale
	}
	now := sm.now()
	if s.Resumable && s.Receiver() == nil && now.Before(s.ExpiresAt) {
		s.setSender(nil)
		s.DetachedAt = now
		s.resumePending = false
		return DetachKept
	}
	delete(sm.sessions, id)
	sm.decIP(s.IP)
	return DetachRemoved
}

// Resume re-attaches a sender to session id, recreating the session if the
// server no longer has it (for example after a restart). It returns the
// previous sender connection, if any, so the caller can close it.
func (sm *SessionManager) Resume(id string, nonce [8]byte, exp time.Time, conn *websocket.Conn, ip string, info signal.Resume) (*Session, *websocket.Conn, error) {
	sm.mu.Lock()
	defer sm.mu.Unlock()

	if _, closed := sm.tombstones[id]; closed {
		return nil, nil, ErrLinkClosed
	}
	now := sm.now()
	s, ok := sm.sessions[id]
	if !ok {
		if len(sm.sessions) >= sm.maxTotalSessions {
			return nil, nil, ErrTooManySessions
		}
		if sm.ipCounts[ip] >= sm.maxSessionsPerIP {
			return nil, nil, ErrTooManySessionsForIP
		}
		s = &Session{
			ID:               id,
			IP:               ip,
			SenderClientType: info.ClientType,
			SenderClientApp:  signal.NormalizeClientApp(info.ClientApp),
			SenderVersion:    info.Version,
			CreatedAt:        now,
			LastSeen:         now,
			Resumable:        true,
			Nonce:            nonce,
			ExpiresAt:        exp,
			resumePending:    true,
		}
		s.setSender(conn)
		sm.sessions[id] = s
		sm.ipCounts[ip]++
		return s, nil, nil
	}

	if !s.Resumable || s.Nonce != nonce {
		return nil, nil, ErrSessionIDTaken
	}
	if s.Receiver() != nil {
		return nil, nil, ErrSessionBusy
	}
	if s.resumeWindowStart.IsZero() || now.Sub(s.resumeWindowStart) >= time.Minute {
		s.resumeWindowStart, s.resumeCount = now, 0
	}
	s.resumeCount++
	if s.resumeCount > maxResumesPerMinute {
		return nil, nil, ErrResumeRateLimited
	}
	if s.IP != ip {
		if sm.ipCounts[ip] >= sm.maxSessionsPerIP {
			return nil, nil, ErrTooManySessionsForIP
		}
		sm.decIP(s.IP)
		sm.ipCounts[ip]++
		s.IP = ip
	}
	old := s.Sender()
	s.setSender(conn)
	s.DetachedAt = time.Time{}
	s.resumePending = true
	s.LastSeen = now
	s.SenderClientType = info.ClientType
	s.SenderClientApp = signal.NormalizeClientApp(info.ClientApp)
	s.SenderVersion = info.Version
	return s, old, nil
}

// CloseLink permanently closes a link at the sender's request. Only the
// session's sender socket may do this. The ID is tombstoned until the link
// would have expired, so it cannot be resumed or reissued.
//
// The session may already be gone: once paired, a receiver that leaves
// signaling first removes it, and the sender's close{done} arrives after.
// The link must still be tombstoned then, or its token could re-create it.
// A session that a later resume re-created under the same ID is left alone.
func (sm *SessionManager) CloseLink(s *Session, conn *websocket.Conn) bool {
	id := s.ID
	sm.mu.Lock()
	cur, ok := sm.sessions[id]
	if s.Sender() != conn || (ok && cur != s) {
		sm.mu.Unlock()
		return false
	}
	if !ok {
		if s.Resumable {
			sm.addTombstone(id, s.ExpiresAt)
		}
		sm.mu.Unlock()
		return true
	}
	delete(sm.sessions, id)
	sm.decIP(s.IP)
	// Only resumable links have a token to block; non-resumable IDs are
	// not tombstoned so clients cannot fill the map.
	if s.Resumable {
		sm.addTombstone(id, s.ExpiresAt)
	}
	sm.mu.Unlock()
	if recv := s.Receiver(); recv != nil {
		notifyCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		sendMessage(notifyCtx, recv, signal.TypePeerLeft, signal.PeerLeft{})
		cancel()
		recv.Close(websocket.StatusGoingAway, "session ended")
	}
	return true
}

// FinishResume makes a resumed session joinable once its sender has been
// sent the resume Welcome. Until then receivers get ErrSenderReconnecting,
// so a peer-joined can never reach the sender ahead of its Welcome.
func (sm *SessionManager) FinishResume(s *Session, conn *websocket.Conn) {
	sm.mu.Lock()
	defer sm.mu.Unlock()
	if s.Sender() == conn {
		s.resumePending = false
	}
}

// addTombstone records a closed link. At the cap it first drops expired
// entries, then evicts the entry with the earliest expiry. Caller holds sm.mu.
func (sm *SessionManager) addTombstone(id string, exp time.Time) {
	if _, ok := sm.tombstones[id]; !ok && len(sm.tombstones) >= sm.maxTombstones {
		now := sm.now()
		for k, v := range sm.tombstones {
			if !now.Before(v) {
				delete(sm.tombstones, k)
			}
		}
	}
	if _, ok := sm.tombstones[id]; !ok && len(sm.tombstones) >= sm.maxTombstones {
		var oldID string
		var oldExp time.Time
		first := true
		for k, v := range sm.tombstones {
			if first || v.Before(oldExp) {
				oldID, oldExp, first = k, v, false
			}
		}
		delete(sm.tombstones, oldID)
	}
	sm.tombstones[id] = exp
}

// CloseAll closes every sender and receiver connection without deleting
// sessions. Used on shutdown so clients see a restart and can resume. The
// closes run in parallel; connections that have not completed the close
// handshake when ctx ends are dropped.
func (sm *SessionManager) CloseAll(ctx context.Context, code websocket.StatusCode, reason string) {
	sm.mu.RLock()
	var conns []*websocket.Conn
	for _, s := range sm.sessions {
		if c := s.Sender(); c != nil {
			conns = append(conns, c)
		}
		if c := s.Receiver(); c != nil {
			conns = append(conns, c)
		}
	}
	sm.mu.RUnlock()
	var wg sync.WaitGroup
	for _, c := range conns {
		wg.Add(1)
		go func() {
			defer wg.Done()
			c.Close(code, reason)
		}()
	}
	done := make(chan struct{})
	go func() { wg.Wait(); close(done) }()
	select {
	case <-done:
	case <-ctx.Done():
		// A Close stuck in its handshake cannot be interrupted (CloseNow
		// waits behind it), so stop waiting; the process exit drops them.
		for _, c := range conns {
			go c.CloseNow()
		}
	}
}

func generateID(length int) (string, error) {
	// Use rejection sampling to avoid modulo bias.
	// alphabet has 29 chars; we reject bytes >= 29*8=232 to ensure uniform distribution.
	maxValid := byte(256 - 256%len(alphabet))
	id := make([]byte, length)
	buf := make([]byte, 1)
	for i := 0; i < length; i++ {
		for {
			if _, err := rand.Read(buf); err != nil {
				return "", fmt.Errorf("crypto/rand: %w", err)
			}
			if buf[0] < maxValid {
				break
			}
		}
		id[i] = alphabet[int(buf[0])%len(alphabet)]
	}
	return string(id), nil
}
