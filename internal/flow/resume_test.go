// SPDX-License-Identifier: MIT

package flow

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/coder/websocket"
	"github.com/zyno-io/sp2p/internal/crypto"
	"github.com/zyno-io/sp2p/internal/signal"
	"github.com/zyno-io/sp2p/internal/transfer"
)

type stateHandler struct {
	relayPromptTestHandler
	mu     sync.Mutex
	states []string
}

func newStateHandler() *stateHandler {
	return &stateHandler{relayPromptTestHandler: relayPromptTestHandler{errors: make(chan string, 16)}}
}

func (h *stateHandler) OnSignalingState(state string) {
	h.mu.Lock()
	h.states = append(h.states, state)
	h.mu.Unlock()
}

func (h *stateHandler) get() []string {
	h.mu.Lock()
	defer h.mu.Unlock()
	return append([]string(nil), h.states...)
}

func TestSendOldServerWithoutTokenFailsAsBefore(t *testing.T) {
	var conns atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, err := websocket.Accept(w, r, nil)
		if err != nil {
			return
		}
		conns.Add(1)
		ctx := r.Context()
		_, _, _ = c.Read(ctx) // hello
		env, _ := signal.NewEnvelope(signal.TypeWelcome, signal.Welcome{SessionID: "abc"})
		data, _ := json.Marshal(env)
		c.Write(ctx, websocket.MessageText, data)
		c.Close(websocket.StatusGoingAway, "")
	}))
	defer srv.Close()

	h := newStateHandler()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	err := Send(ctx, SendConfig{ServerURL: "ws" + strings.TrimPrefix(srv.URL, "http"), Meta: &transfer.Metadata{Name: "x"}}, h)
	if err == nil || err.Error() != "signaling connection lost" {
		t.Fatalf("err = %v, want signaling connection lost", err)
	}
	if got := h.get(); len(got) != 0 {
		t.Errorf("states = %v, want none", got)
	}
	if n := conns.Load(); n != 1 {
		t.Errorf("connections = %d, want 1 (no resume)", n)
	}
}

func TestReceiverRetriesWhileSenderReconnecting(t *testing.T) {
	var joins atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, err := websocket.Accept(w, r, nil)
		if err != nil {
			return
		}
		defer c.CloseNow()
		ctx := r.Context()
		_, _, err = c.Read(ctx) // join
		if err != nil {
			return
		}
		n := joins.Add(1)
		if n == 1 {
			env, _ := signal.NewEnvelope(signal.TypeError, signal.Error{Code: signal.ErrCodeSenderReconnecting, Message: "wait", RetryAfterMs: 1})
			data, _ := json.Marshal(env)
			c.Write(ctx, websocket.MessageText, data)
			return
		}
		// Second attempt: check the pipelined crypto arrived, then end.
		_, data, err := c.Read(ctx)
		if err != nil || !strings.Contains(string(data), `"crypto"`) {
			t.Errorf("retry did not re-send crypto: %v %s", err, data)
		}
		env, _ := signal.NewEnvelope(signal.TypeError, signal.Error{Code: signal.ErrCodeSessionNotFound, Message: "gone"})
		out, _ := json.Marshal(env)
		c.Write(ctx, websocket.MessageText, out)
	}))
	defer srv.Close()

	h := newStateHandler()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	seed, _, err := crypto.GenerateTransferSeed(false)
	if err != nil {
		t.Fatal(err)
	}
	code := crypto.FormatCode("abcdefgh", seed)
	_, err = Receive(ctx, ReceiveConfig{ServerURL: "ws" + strings.TrimPrefix(srv.URL, "http"), Code: code}, h)
	if err == nil {
		t.Fatal("expected error")
	}
	if n := joins.Load(); n != 2 {
		t.Fatalf("joins = %d, want 2", n)
	}
	if got := h.get(); len(got) != 1 || got[0] != SignalingSenderReconnecting {
		t.Errorf("states = %v", got)
	}
}

func TestSenderRetryDelayClamp(t *testing.T) {
	for in, want := range map[int]time.Duration{0: 2 * time.Second, 1: time.Second, 3000: 3 * time.Second, 60000: 15 * time.Second} {
		if got := senderRetryDelay(in); got != want {
			t.Errorf("senderRetryDelay(%d) = %v, want %v", in, got, want)
		}
	}
}
