// SPDX-License-Identifier: MIT

package flow

import (
	"context"
	"errors"
	"sync"
	"time"

	"github.com/zyno-io/sp2p/internal/conn"
)

// defaultKeyExchangeTimeout bounds how long a re-arming sender waits for a
// joined peer's key exchange (SendConfig.KeyExchangeTimeout overrides it).
const defaultKeyExchangeTimeout = 30 * time.Second

// errKeyExchangeTimeout is returned when the peer never sent its key exchange.
var errKeyExchangeTimeout = errors.New("timed out waiting for the receiver's key exchange")

// terminalPairing marks a pairing failure that re-arming cannot fix (the
// link ended, a server error, a local error). It is transparent to callers:
// Error and Unwrap defer to the wrapped error.
type terminalPairing struct{ err error }

func (e *terminalPairing) Error() string { return e.err.Error() }
func (e *terminalPairing) Unwrap() error { return e.err }

// classifyPairing reports whether a failure before key confirmation may be
// recovered by re-arming the link, and the OnRearm reason. Context
// the local user declining the relay and errors marked terminalPairing are
// never recoverable. Real cancellation is the caller's ctx.Err() check: an
// internal timeout that surfaces context.DeadlineExceeded is a failed
// pairing like any other. A peer that asks for a relay this side cannot
// provide is the peer's doing, so it re-arms too.
func classifyPairing(err error) (reason string, rearmable bool) {
	var t *terminalPairing
	switch {
	case err == nil,
		errors.As(err, &t),
		errors.Is(err, conn.ErrRelayNotAllowed):
		return "", false
	case errors.Is(err, conn.ErrPeerLeft):
		return RearmPeerLeft, true
	case errors.Is(err, conn.ErrPeerDeclinedRelay):
		return RearmPeerDeclinedRelay, true
	case errors.Is(err, conn.ErrPeerRelayTimeout), errors.Is(err, conn.ErrTURNCredentialsTimeout), errors.Is(err, conn.ErrPeerRelayUnusable):
		return RearmRelayUnavailable, true
	default:
		return RearmPairingFailed, true
	}
}

// pairingHandler wraps a Handler for one pairing attempt of a re-arming
// sender: it holds back OnError messages, which are only meaningful if the
// attempt turns out to be the last. It always reports PromptRelayAnswer so the
// wrapped handler's richer relay prompt, when it has one, is preserved.
type pairingHandler struct {
	Handler
	mu   sync.Mutex
	errs []string
}

func (p *pairingHandler) OnError(msg string) {
	p.mu.Lock()
	p.errs = append(p.errs, msg)
	p.mu.Unlock()
}

// flush reports the held-back errors to the wrapped handler.
func (p *pairingHandler) flush() {
	p.mu.Lock()
	errs := p.errs
	p.errs = nil
	p.mu.Unlock()
	for _, m := range errs {
		p.Handler.OnError(m)
	}
}

func (p *pairingHandler) PromptRelayAnswer(ctx context.Context) conn.RelayAnswer {
	return buildRelayPrompt(p.Handler)(ctx)
}

// OnConnectionSelected forwards the authoritative route to the wrapped handler.
func (p *pairingHandler) OnConnectionSelected(method string, relayed bool) {
	if sh, ok := p.Handler.(ConnectionSelectedHandler); ok {
		sh.OnConnectionSelected(method, relayed)
	}
}
