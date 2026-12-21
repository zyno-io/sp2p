// SPDX-License-Identifier: MIT

package signal

import (
	"context"
	"errors"
	"fmt"
	"math/rand/v2"
	"strings"
	"sync"
	"time"
)

// ErrLinkExpired is returned by WaitForPeer when the resumable link's
// lifetime passed while the sender was trying to reconnect.
var ErrLinkExpired = errors.New("share link expired")

// errConnectionLost matches the message flow reported before resume existed.
var errConnectionLost = errors.New("signaling connection lost")

// errCodeServerBusy is sent by the server at capacity; it has no exported
// constant because it predates the additive codes.
const errCodeServerBusy = "server_busy"

// Tunables; package-level so tests can shrink them.
var (
	// watchdogInterval is how often WaitForPeer checks for missed pings.
	watchdogInterval = 15 * time.Second
	// watchdogTimeout is how long without a server ping before the
	// connection is considered dead (the server pings every 30 s).
	watchdogTimeout = 75 * time.Second
	// rearmBackoffBase and rearmBackoffMax bound the short backoff used while
	// re-arming (a receiver may be waiting for the link to come back).
	rearmBackoffBase = 100 * time.Millisecond
	rearmBackoffMax  = 500 * time.Millisecond
	// rearmFastWindow is how long after a Rearm call the short backoff applies
	// (to session_busy and connection-level failures only); after it, and for
	// rate-limit/busy replies at any time, the normal reconnect backoff rules.
	rearmFastWindow = 20 * time.Second
	// rearmAnnounceAfter is how long a re-arm may take before the
	// "reconnecting" state is reported.
	rearmAnnounceAfter = 3 * time.Second
	// reconnectBase and reconnectMax bound the full-jitter backoff.
	reconnectBase = 500 * time.Millisecond
	reconnectMax  = 30 * time.Second
	// resumeReplyTimeout bounds how long a resume attempt waits for the
	// server's first reply (and for the dial).
	resumeReplyTimeout = 15 * time.Second
	// cancelCloseTimeout bounds the best-effort close{cancel} write.
	cancelCloseTimeout = time.Second
	// cancelResumeTimeout bounds the resume + close{cancel} made when the
	// user cancels while the link is disconnected.
	cancelResumeTimeout = 2 * time.Second
	// stableAfter is how long a resumed connection must stay up before the
	// reconnect backoff resets.
	stableAfter = 30 * time.Second
)

// ServerError is an error envelope received from the signaling server.
type ServerError struct {
	Code         string
	Message      string
	RetryAfterMs int
}

func (e *ServerError) Error() string {
	return fmt.Sprintf("server error: %s", e.Message)
}

// SenderLink is a sender's signaling session that survives socket drops
// while it waits for a receiver. Against servers that do not issue resume
// tokens it degrades to a plain Client.
type SenderLink struct {
	serverURL string
	hello     Hello
	onState   func(state string)

	mu        sync.Mutex
	client    *Client
	sessionID string
	token     string
	expiresAt time.Time // local-clock deadline derived from server time
	fileInfo  *FileInfo
	welcome   *Welcome      // most recent Welcome
	resumedAt time.Time     // when the current connection was established
	stable    bool          // previous connection stayed up long enough
	backoff   time.Duration // next unstable-reconnect backoff ceiling
}

// OpenSenderLink connects, registers a resumable session and returns the
// link with the server's Welcome. Errors from the server are *ServerError.
// onState (optional) is called with "reconnecting" and "reconnected".
func OpenSenderLink(ctx context.Context, serverURL string, hello Hello, onState func(state string)) (*SenderLink, *Welcome, error) {
	hello.Resume = true
	client, err := Connect(ctx, serverURL)
	if err != nil {
		return nil, nil, err
	}
	if err := client.Send(ctx, TypeHello, hello); err != nil {
		client.Close()
		return nil, nil, fmt.Errorf("sending hello: %w", err)
	}
	welcome, err := readWelcome(ctx, client, 0)
	if err != nil {
		client.Close()
		return nil, nil, err
	}
	l := &SenderLink{
		serverURL: serverURL,
		hello:     hello,
		onState:   onState,
		client:    client,
		sessionID: welcome.SessionID,
		token:     welcome.ResumeToken,
		resumedAt: time.Now(),
		stable:    true,
	}
	l.applyWelcomeLocked(welcome)
	return l, welcome, nil
}

// readWelcome reads the first envelope, which must be a Welcome. A zero
// timeout waits only for ctx.
func readWelcome(ctx context.Context, c *Client, timeout time.Duration) (*Welcome, error) {
	var timer <-chan time.Time
	if timeout > 0 {
		t := time.NewTimer(timeout)
		defer t.Stop()
		timer = t.C
	}
	select {
	case env := <-c.Incoming:
		if env == nil {
			return nil, errConnectionLost
		}
		if env.Type == TypeError {
			return nil, serverError(env)
		}
		if env.Type != TypeWelcome {
			return nil, fmt.Errorf("unexpected message: %s", env.Type)
		}
		var w Welcome
		if err := env.ParsePayload(&w); err != nil {
			return nil, fmt.Errorf("parsing welcome: %w", err)
		}
		return &w, nil
	case <-timer:
		return nil, errors.New("timed out waiting for the server")
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

func serverError(env *Envelope) error {
	var e Error
	if err := env.ParsePayload(&e); err != nil {
		return fmt.Errorf("server error (malformed payload)")
	}
	return &ServerError{Code: e.Code, Message: e.Message, RetryAfterMs: e.RetryAfterMs}
}

// applyWelcomeLocked records a Welcome. The link deadline is derived from the
// server's clock (ServerTime) so local clock skew does not matter.
func (l *SenderLink) applyWelcomeLocked(w *Welcome) {
	l.welcome = w
	if w.ResumeToken != "" {
		l.token = w.ResumeToken
	}
	if w.LinkExpiresAt > 0 {
		if w.ServerTime > 0 {
			l.expiresAt = time.Now().Round(0).Add(time.Duration(w.LinkExpiresAt-w.ServerTime) * time.Second) // wall clock: the monotonic clock stops during sleep
		} else {
			l.expiresAt = time.Unix(w.LinkExpiresAt, 0)
		}
	}
}

// ExpiresAt returns when the link expires, on the local clock (derived from
// the server's clock, so skew does not matter). It is zero when the server
// sent no expiry (a non-resumable link).
func (l *SenderLink) ExpiresAt() time.Time {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.expiresAt
}

// Welcome returns the most recent Welcome (initial or from the last resume).
// Use it for ICE servers and TURN availability after WaitForPeer returns.
func (l *SenderLink) Welcome() *Welcome {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.welcome
}

// Client returns the current signaling client. It changes after a reconnect.
func (l *SenderLink) Client() *Client {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.client
}

func (l *SenderLink) resumable() bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.token != ""
}

// SetFileInfo remembers the encrypted file preview and sends it now. It is
// re-sent after every resume, since the server does not keep it.
func (l *SenderLink) SetFileInfo(ctx context.Context, fi FileInfo) error {
	l.mu.Lock()
	l.fileInfo = &fi
	c := l.client
	l.mu.Unlock()
	return c.Send(ctx, TypeFileInfo, fi)
}

// WaitForPeer blocks until a receiver joins, transparently resuming the
// session if the socket drops. It returns the client that is current at that
// point; use it exactly as a plain Client from then on.
func (l *SenderLink) WaitForPeer(ctx context.Context) (*Client, *PeerJoined, error) {
	ticker := time.NewTicker(watchdogInterval)
	defer ticker.Stop()
	for {
		c := l.Client()
		var env *Envelope
		select {
		case env = <-c.Incoming:
		case <-ticker.C:
			if l.resumable() && time.Since(c.LastPing()) > watchdogTimeout {
				c.Close() // closes Incoming; handled as a lost connection
			}
			continue
		case <-ctx.Done():
			l.closeCancelled()
			return nil, nil, ctx.Err()
		}
		if env == nil {
			if !l.resumable() {
				return nil, nil, errConnectionLost
			}
			if err := l.reconnect(ctx); err != nil {
				return nil, nil, err
			}
			continue
		}
		switch env.Type {
		case TypePeerJoined:
			var pj PeerJoined
			_ = env.ParsePayload(&pj)
			return c, &pj, nil
		case TypePong:
		case TypeError:
			return nil, nil, serverError(env)
		case TypePeerLeft:
			return nil, nil, errors.New("peer left before joining")
		}
	}
}

// CanRearm reports whether Rearm can resume this link, which requires the
// server to have issued a resume token.
func (l *SenderLink) CanRearm() bool { return l.resumable() }

// Rearm abandons the current signaling client, typically paired with a
// receiver whose pairing failed, without telling the server the sender gave
// up, then resumes the same session on a new socket. It returns once the link
// is waiting for a peer again, so WaitForPeer can be called again. The
// session ID, seed and share URL stay valid; file info is re-sent. Terminal
// errors match reconnect: ErrLinkExpired, a non-retryable *ServerError
// (link closed, not recognized), or the context error.
func (l *SenderLink) Rearm(ctx context.Context) error {
	if !l.resumable() {
		return errors.New("share link cannot be re-armed: server issued no resume token")
	}
	// Closing the old client ends its read loop; the link only ever reads
	// the current client, so nothing from it can reach the new one.
	_ = l.Client().Close()
	return l.reconnectWith(ctx, true)
}

// Cancel best-effort tells the server the sender gave up, so receivers do not
// wait out the reconnect grace period and the link stops working. It is a
// no-op against servers without resume support.
func (l *SenderLink) Cancel() {
	if !l.resumable() {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), cancelCloseTimeout)
	err := l.Client().Send(ctx, TypeClose, Close{Reason: CloseReasonCancel})
	cancel()
	if err != nil {
		l.cancelWhileDisconnected()
	}
}

// closeCancelled tells the server the sender gave up so receivers do not
// wait out the reconnect grace period.
func (l *SenderLink) closeCancelled() {
	if !l.resumable() {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), cancelCloseTimeout)
	defer cancel()
	_ = l.Client().Send(ctx, TypeClose, Close{Reason: CloseReasonCancel})
}

// CloseDone best-effort ends the link once P2P is established. It is a no-op
// against servers without resume support.
func (l *SenderLink) CloseDone(ctx context.Context) {
	if !l.resumable() {
		return
	}
	_ = l.Client().Send(ctx, TypeClose, Close{Reason: CloseReasonDone})
}

// Close closes the current client.
func (l *SenderLink) Close() error {
	return l.Client().Close()
}

func (l *SenderLink) setState(state string) {
	if l.onState != nil {
		l.onState(state)
	}
}

// reconnect resumes the session on a fresh socket, retrying with backoff.
func (l *SenderLink) reconnect(ctx context.Context) error {
	return l.reconnectWith(ctx, false)
}

// reconnectWith is reconnect. rearm marks a deliberate re-arm rather than an
// outage: it starts immediately with a fresh, short backoff, and reports the
// "reconnecting"/"reconnected" states only if the link is not back within
// rearmAnnounceAfter.
func (l *SenderLink) reconnectWith(ctx context.Context, rearm bool) error {
	// finish ends the announce window; it reports "reconnected" only if
	// "reconnecting" was reported.
	finish := func(ok bool) {}
	if rearm {
		var annMu sync.Mutex
		var announced, done bool
		timer := time.AfterFunc(rearmAnnounceAfter, func() {
			annMu.Lock()
			defer annMu.Unlock()
			if !done {
				announced = true
				l.setState("reconnecting")
			}
		})
		finish = func(ok bool) {
			timer.Stop()
			annMu.Lock()
			defer annMu.Unlock()
			done = true
			if ok && announced {
				l.setState("reconnected")
			}
		}
	} else {
		l.setState("reconnecting")
		finish = func(ok bool) {
			if ok {
				l.setState("reconnected")
			}
		}
	}
	defer finish(false)
	l.mu.Lock()
	var stable bool
	var backoff time.Duration
	if rearm {
		stable, backoff = true, reconnectBase
		l.backoff = reconnectBase
	} else {
		// A connection that dropped quickly after its resume is not healthy:
		// keep backing off instead of retrying immediately.
		l.stable = l.stable || time.Since(l.resumedAt) >= stableAfter
		stable = l.stable
		if stable || l.backoff < reconnectBase {
			l.backoff = reconnectBase // a healthy connection resets the backoff
		}
		backoff = l.backoff
	}
	l.mu.Unlock()
	rearmStart := time.Now()
	fastBackoff := rearmBackoffBase
	var wait time.Duration // first attempt is immediate only after a stable connection
	if !stable {
		wait = time.Duration(rand.Int64N(int64(backoff) + 1))
		backoff = min(backoff*2, reconnectMax)
		l.mu.Lock()
		l.backoff = backoff
		l.mu.Unlock()
	}
	for {
		if wait > 0 {
			t := time.NewTimer(wait)
			select {
			case <-t.C:
			case <-ctx.Done():
				t.Stop()
				l.cancelWhileDisconnected()
				return ctx.Err()
			}
		}
		l.mu.Lock()
		expired := !l.expiresAt.IsZero() && time.Now().After(l.expiresAt)
		l.mu.Unlock()
		if expired {
			return ErrLinkExpired
		}
		retryAfter, err := l.tryResume(ctx, true)
		if err == nil {
			l.mu.Lock()
			l.stable = false
			l.mu.Unlock()
			finish(true)
			return nil
		}
		if ctx.Err() != nil {
			l.cancelWhileDisconnected()
			return ctx.Err()
		}
		var se *ServerError
		if errors.As(err, &se) && !retryableCode(se.Code) {
			return se
		}
		// The expected teardown race after a re-arm (session_busy) and plain
		// connection failures retry quickly for a short while. Rate-limit and
		// busy replies, and everything after the window, use the normal
		// backoff and honor the server's retry hint.
		if rearm && time.Since(rearmStart) < rearmFastWindow && fastRetry(se, err) {
			wait = time.Duration(rand.Int64N(int64(fastBackoff) + 1))
			fastBackoff = min(fastBackoff*2, rearmBackoffMax)
			if se != nil {
				retryAfter = min(retryAfter, rearmBackoffMax)
			}
			if retryAfter > wait {
				wait = retryAfter
			}
			continue
		}
		wait = time.Duration(rand.Int64N(int64(backoff) + 1))
		if retryAfter > wait {
			wait = retryAfter
		}
		backoff = min(backoff*2, reconnectMax)
		l.mu.Lock()
		l.backoff = backoff
		l.mu.Unlock()
	}
}

// cancelWhileDisconnected makes one best-effort resume followed by
// close{cancel}, so receivers do not wait out the grace period after Ctrl-C.
func (l *SenderLink) cancelWhileDisconnected() {
	ctx, cancel := context.WithTimeout(context.Background(), cancelResumeTimeout)
	defer cancel()
	if _, err := l.tryResume(ctx, false); err != nil {
		return
	}
	_ = l.Client().Send(ctx, TypeClose, Close{Reason: CloseReasonCancel})
}

// fastRetry reports whether a failed resume during a re-arm's fast window
// may retry quickly: session_busy, or a connection-level failure that is not
// an HTTP 429/503 refusal.
func fastRetry(se *ServerError, err error) bool {
	if se != nil {
		return se.Code == ErrCodeSessionBusy
	}
	msg := err.Error()
	return !strings.Contains(msg, "got 429") && !strings.Contains(msg, "got 503")
}

func retryableCode(code string) bool {
	switch code {
	case ErrCodeRateLimited, ErrCodeSessionBusy, errCodeServerBusy:
		return true
	}
	return false
}

// tryResume makes one resume attempt. On success it swaps in the new client.
func (l *SenderLink) tryResume(ctx context.Context, resendFileInfo bool) (time.Duration, error) {
	l.mu.Lock()
	res := Resume{
		Version:    l.hello.Version,
		SessionID:  l.sessionID,
		Token:      l.token,
		ClientType: l.hello.ClientType,
		ClientOS:   l.hello.ClientOS,
		ClientArch: l.hello.ClientArch,
		ClientApp:  l.hello.ClientApp,
	}
	l.mu.Unlock()

	actx, cancel := context.WithTimeout(ctx, resumeReplyTimeout)
	defer cancel()
	c, err := Connect(actx, l.serverURL)
	if err != nil {
		return 0, err
	}
	if err := c.Send(actx, TypeResume, res); err != nil {
		c.Close()
		return 0, fmt.Errorf("sending resume: %w", err)
	}
	w, err := readWelcome(actx, c, resumeReplyTimeout)
	if err != nil {
		c.Close()
		var se *ServerError
		if errors.As(err, &se) {
			return time.Duration(se.RetryAfterMs) * time.Millisecond, err
		}
		return 0, err
	}
	if w.SessionID != "" && w.SessionID != res.SessionID {
		c.Close()
		return 0, &ServerError{Code: ErrCodeResumeRejected, Message: "server resumed a different session"}
	}

	l.mu.Lock()
	old := l.client
	l.client = c
	l.resumedAt = time.Now()
	l.applyWelcomeLocked(w)
	fi := l.fileInfo
	l.mu.Unlock()
	old.Close()
	if fi != nil && resendFileInfo {
		// Best-effort: a dead socket is detected by the wait loop.
		_ = c.Send(ctx, TypeFileInfo, *fi)
	}
	return 0, nil
}
