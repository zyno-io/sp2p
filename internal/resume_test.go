// SPDX-License-Identifier: MIT

package internal

import (
	"bytes"
	"context"
	"errors"
	"io"
	"math/rand/v2"
	"net"
	"net/http/httptest"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/zyno-io/sp2p/internal/conn"
	"github.com/zyno-io/sp2p/internal/crypto"
	"github.com/zyno-io/sp2p/internal/flow"
	"github.com/zyno-io/sp2p/internal/server"
	"github.com/zyno-io/sp2p/internal/signal"
	"github.com/zyno-io/sp2p/internal/transfer"
)

// cuttableProxy forwards TCP to target. Cut closes every live connection and
// refuses new ones for a while, like a network outage in front of a server.
type cuttableProxy struct {
	ln     net.Listener
	target string

	mu     sync.Mutex
	conns  []net.Conn
	downTo time.Time
	s2c    bytes.Buffer // bytes seen flowing server -> client
}

func newCuttableProxy(t *testing.T, target string) *cuttableProxy {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	p := &cuttableProxy{ln: ln, target: target}
	t.Cleanup(func() {
		ln.Close()
		p.closeAll()
	})
	go p.serve()
	return p
}

func (p *cuttableProxy) Addr() string { return p.ln.Addr().String() }

func (p *cuttableProxy) closeAll() {
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, c := range p.conns {
		c.Close()
	}
	p.conns = nil
}

// Cut drops all connections and refuses new ones for down.
func (p *cuttableProxy) Cut(down time.Duration) {
	p.mu.Lock()
	p.downTo = time.Now().Add(down)
	p.mu.Unlock()
	p.closeAll()
}

type proxyRecorder struct{ p *cuttableProxy }

func (r proxyRecorder) Write(b []byte) (int, error) {
	r.p.mu.Lock()
	r.p.s2c.Write(b)
	r.p.mu.Unlock()
	return len(b), nil
}

// lastResumeToken returns the newest resume token seen in a server Welcome.
// Server frames are unmasked, uncompressed text, so it can be read off the wire.
func (p *cuttableProxy) lastResumeToken() string {
	p.mu.Lock()
	defer p.mu.Unlock()
	m := regexp.MustCompile(`"resumeToken":"([^"]+)"`).FindAllSubmatch(p.s2c.Bytes(), -1)
	if len(m) == 0 {
		return ""
	}
	return string(m[len(m)-1][1])
}

func (p *cuttableProxy) serve() {
	for {
		c, err := p.ln.Accept()
		if err != nil {
			return
		}
		p.mu.Lock()
		down := time.Now().Before(p.downTo)
		p.mu.Unlock()
		if down {
			c.Close()
			continue
		}
		up, err := net.Dial("tcp", p.target)
		if err != nil {
			c.Close()
			continue
		}
		p.mu.Lock()
		p.conns = append(p.conns, c, up)
		p.mu.Unlock()
		go func() { io.Copy(up, c); up.Close() }()
		go func() {
			io.Copy(c, io.TeeReader(up, proxyRecorder{p}))
			c.Close()
		}()
	}
}

type resumeHandler struct {
	mu     sync.Mutex
	code   chan string
	states []string
	errs   []string
	rearms []string
	phases chan flow.Phase
}

func newResumeHandler() *resumeHandler { return &resumeHandler{code: make(chan string, 1)} }

func (h *resumeHandler) OnPhaseChanged(p flow.Phase) {
	if h.phases != nil && p == flow.PhaseRegistered {
		select {
		case h.phases <- p:
		default:
		}
	}
}
func (h *resumeHandler) OnTransferCode(code, _ string)        { h.code <- code }
func (h *resumeHandler) OnConnectionStatus(conn.MethodStatus) {}
func (h *resumeHandler) OnConnectionMethodsReset()            {}
func (h *resumeHandler) OnMetadata(*transfer.Metadata)        {}
func (h *resumeHandler) OnProgress(uint64)                    {}
func (h *resumeHandler) OnVerifyCode(string)                  {}
func (h *resumeHandler) OnComplete(uint64, time.Duration)     {}
func (h *resumeHandler) OnUpdateAvailable(string, string)     {}
func (h *resumeHandler) OnParallelStreams(int)                {}
func (h *resumeHandler) OnVerbose(string)                     {}
func (h *resumeHandler) PromptRelay() bool                    { return false }
func (h *resumeHandler) OnError(msg string)                   { h.mu.Lock(); h.errs = append(h.errs, msg); h.mu.Unlock() }
func (h *resumeHandler) OnRearm(reason string, attempt, max int) {
	h.mu.Lock()
	h.rearms = append(h.rearms, reason)
	h.mu.Unlock()
}
func (h *resumeHandler) rearmReasons() []string {
	h.mu.Lock()
	defer h.mu.Unlock()
	return append([]string(nil), h.rearms...)
}
func (h *resumeHandler) OnSignalingState(state string) {
	h.mu.Lock()
	h.states = append(h.states, state)
	h.mu.Unlock()
}
func (h *resumeHandler) snapshot() ([]string, []string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	return append([]string(nil), h.states...), append([]string(nil), h.errs...)
}

// TestResume_SenderSurvivesSocketCutAndReceiverRetries cuts the sender's
// signaling connection while it waits, has a receiver join during the
// detached window (it must retry), and checks the transfer completes over the
// original share code.
func TestResume_SenderSurvivesSocketCutAndReceiverRetries(t *testing.T) {
	srv, err := server.New(server.Config{Addr: ":0", BaseURL: "http://localhost", SenderGrace: time.Minute})
	if err != nil {
		t.Fatalf("server.New: %v", err)
	}
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()
	direct := "ws" + strings.TrimPrefix(ts.URL, "http") + "/ws"
	proxy := newCuttableProxy(t, strings.TrimPrefix(ts.URL, "http://"))
	viaProxy := "ws://" + proxy.Addr() + "/ws"

	payload := make([]byte, 256*1024)
	for i := range payload {
		payload[i] = byte(rand.IntN(256))
	}

	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()

	sh := newResumeHandler()
	sendErr := make(chan error, 1)
	go func() {
		sendErr <- flow.Send(ctx, flow.SendConfig{
			ServerURL: viaProxy,
			BaseURL:   "http://localhost",
			Meta:      &transfer.Metadata{Name: "resume.bin", Size: uint64(len(payload)), Type: "application/octet-stream"},
			Reader:    bytes.NewReader(payload),
			Transport: conn.TransportTCP,
			Parallel:  1,
		}, sh)
	}()

	var code string
	select {
	case code = <-sh.code:
	case err := <-sendErr:
		t.Fatalf("send ended early: %v", err)
	case <-ctx.Done():
		t.Fatal("no transfer code")
	}
	sessionID, _, err := crypto.ParseCode(code)
	if err != nil {
		t.Fatal(err)
	}

	// Cut the sender's socket and keep it down long enough for a receiver to
	// land in the detached window.
	proxy.Cut(1500 * time.Millisecond)
	time.Sleep(300 * time.Millisecond)

	var out bytes.Buffer
	rh := newResumeHandler()
	recvErr := make(chan error, 1)
	go func() {
		_, err := flow.Receive(ctx, flow.ReceiveConfig{
			ServerURL: direct,
			Code:      code,
			Writer:    &out,
			Transport: conn.TransportTCP,
			Parallel:  1,
		}, rh)
		recvErr <- err
	}()

	for name, ch := range map[string]chan error{"send": sendErr, "receive": recvErr} {
		select {
		case err := <-ch:
			if err != nil {
				_, errs := sh.snapshot()
				_, rerrs := rh.snapshot()
				t.Fatalf("%s: %v (sender errors %v, receiver errors %v)", name, err, errs, rerrs)
			}
		case <-ctx.Done():
			t.Fatalf("%s timed out", name)
		}
	}

	if !bytes.Equal(out.Bytes(), payload) {
		t.Fatalf("received %d bytes, want %d identical bytes", out.Len(), len(payload))
	}
	sStates, _ := sh.snapshot()
	if len(sStates) != 2 || sStates[0] != flow.SignalingReconnecting || sStates[1] != flow.SignalingReconnected {
		t.Errorf("sender states = %v", sStates)
	}
	rStates, _ := rh.snapshot()
	if len(rStates) != 1 || rStates[0] != flow.SignalingSenderReconnecting {
		t.Errorf("receiver states = %v", rStates)
	}

	// The sender must have ended the link with close{done} after P2P was up:
	// a later resume with its last token is refused as link_closed.
	token := proxy.lastResumeToken()
	if token == "" {
		t.Fatal("no resume token seen on the wire")
	}
	deadline := time.Now().Add(10 * time.Second)
	for {
		rc, err := signal.Connect(ctx, direct)
		if err != nil {
			t.Fatal(err)
		}
		rc.Send(ctx, signal.TypeResume, signal.Resume{Version: signal.ProtocolVersion, SessionID: sessionID, Token: token})
		env := <-rc.Incoming
		rc.Close()
		if env != nil && env.Type == signal.TypeError {
			var e signal.Error
			env.ParsePayload(&e)
			if e.Code != signal.ErrCodeLinkClosed {
				t.Fatalf("resume after completion: error %s, want link_closed", e.Code)
			}
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("link was never closed by the sender (no close{done})")
		}
		time.Sleep(100 * time.Millisecond)
	}
}

// rearmEnv is a server plus a sender running with MaxRearms.
type rearmEnv struct {
	t       *testing.T
	ctx     context.Context
	direct  string
	code    string
	session string
	seed    []byte
	sh      *resumeHandler
	sendErr chan error
	payload []byte
}

func startRearmSend(t *testing.T, ctx context.Context, maxRearms int, keyTimeout time.Duration) *rearmEnv {
	t.Helper()
	srv, err := server.New(server.Config{Addr: ":0", BaseURL: "http://localhost", SenderGrace: time.Minute})
	if err != nil {
		t.Fatalf("server.New: %v", err)
	}
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)
	e := &rearmEnv{t: t, ctx: ctx, direct: "ws" + strings.TrimPrefix(ts.URL, "http") + "/ws", sendErr: make(chan error, 1)}
	e.payload = make([]byte, 128*1024)
	for i := range e.payload {
		e.payload[i] = byte(rand.IntN(256))
	}
	e.sh = newResumeHandler()
	e.sh.phases = make(chan flow.Phase, 16)
	go func() {
		e.sendErr <- flow.Send(ctx, flow.SendConfig{
			ServerURL: e.direct,
			BaseURL:   "http://localhost",
			Meta:      &transfer.Metadata{Name: "rearm.bin", Size: uint64(len(e.payload)), Type: "application/octet-stream"},
			Reader:    bytes.NewReader(e.payload),
			Transport: conn.TransportTCP,
			Parallel:  1,
			MaxRearms: maxRearms,

			KeyExchangeTimeout: keyTimeout,
		}, e.sh)
	}()
	select {
	case e.code = <-e.sh.code:
	case err := <-e.sendErr:
		t.Fatalf("send ended early: %v", err)
	case <-ctx.Done():
		t.Fatal("no transfer code")
	}
	var seedEncoded string
	e.session, seedEncoded, err = crypto.ParseCode(e.code)
	if err != nil {
		t.Fatal(err)
	}
	if e.seed, err = crypto.DecodeTransferSeed(seedEncoded); err != nil {
		t.Fatal(err)
	}
	<-e.sh.phases // initial registration
	return e
}

// join connects a raw receiver, retrying while the sender is not yet
// accepting, and returns it after the server's welcome.
func (e *rearmEnv) join() *signal.Client {
	e.t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for {
		c, err := signal.Connect(e.ctx, e.direct)
		if err != nil {
			e.t.Fatal(err)
		}
		c.Send(e.ctx, signal.TypeJoin, signal.Join{Version: signal.ProtocolVersion, SessionID: e.session, ClientType: signal.ClientTypeCLI})
		env := <-c.Incoming
		if env != nil && env.Type == signal.TypeWelcome {
			return c
		}
		c.Close()
		if time.Now().After(deadline) {
			e.t.Fatalf("join never accepted (last: %v)", env)
		}
		time.Sleep(50 * time.Millisecond)
	}
}

// waitRearmed blocks until the sender has re-armed n times and is waiting again.
func (e *rearmEnv) waitRearmed(n int) {
	e.t.Helper()
	for i := 0; i < n; i++ {
		select {
		case <-e.sh.phases:
		case err := <-e.sendErr:
			e.t.Fatalf("send ended while waiting for re-arm %d: %v", i+1, err)
		case <-e.ctx.Done():
			e.t.Fatalf("timed out waiting for re-arm %d", i+1)
		}
	}
}

func (e *rearmEnv) realReceiverCompletes() {
	e.t.Helper()
	var out bytes.Buffer
	rh := newResumeHandler()
	recvErr := make(chan error, 1)
	go func() {
		_, err := flow.Receive(e.ctx, flow.ReceiveConfig{ServerURL: e.direct, Code: e.code, Writer: &out, Transport: conn.TransportTCP, Parallel: 1}, rh)
		recvErr <- err
	}()
	for name, ch := range map[string]chan error{"send": e.sendErr, "receive": recvErr} {
		select {
		case err := <-ch:
			if err != nil {
				_, errs := e.sh.snapshot()
				e.t.Fatalf("%s: %v (sender errors %v)", name, err, errs)
			}
		case <-e.ctx.Done():
			e.t.Fatalf("%s timed out", name)
		}
	}
	if !bytes.Equal(out.Bytes(), e.payload) {
		e.t.Fatalf("received %d bytes, want %d identical bytes", out.Len(), len(e.payload))
	}
}

func garbageCrypto(e *rearmEnv, c *signal.Client) {
	c.Send(e.ctx, signal.TypeCrypto, signal.CryptoExchange{PublicKey: []byte{1, 2, 3}})
}

func TestRearm_StrangerGarbageCryptoThenRealReceiver(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	e := startRearmSend(t, ctx, 5, 0)
	stranger := e.join()
	garbageCrypto(e, stranger)
	e.waitRearmed(1)
	stranger.Close()
	e.realReceiverCompletes()
	if got := e.sh.rearmReasons(); len(got) != 1 || got[0] != flow.RearmPairingFailed {
		t.Errorf("rearms = %v, want [pairing_failed]", got)
	}
	if _, errs := e.sh.snapshot(); len(errs) != 0 {
		t.Errorf("sender errors reported across a re-arm: %v", errs)
	}
}

func TestRearm_ReceiverKilledMidHandshake(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	e := startRearmSend(t, ctx, 5, 0)
	first := e.join()
	first.Close() // joined, then died before sending its key exchange
	e.waitRearmed(1)
	e.realReceiverCompletes()
	if got := e.sh.rearmReasons(); len(got) != 1 || got[0] != flow.RearmPeerLeft {
		t.Errorf("rearms = %v, want [peer_left]", got)
	}
	if _, errs := e.sh.snapshot(); len(errs) != 0 {
		t.Errorf("errors reported across a re-arm: %v", errs)
	}
}

func TestRearm_SilentStrangerTimesOut(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	e := startRearmSend(t, ctx, 5, 300*time.Millisecond)
	silent := e.join()
	defer silent.Close()
	e.waitRearmed(1)
	e.realReceiverCompletes()
}

func TestRearm_ExhaustionCancelsLink(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	e := startRearmSend(t, ctx, 5, 0)
	for i := 0; i < 5; i++ {
		c := e.join()
		garbageCrypto(e, c)
		e.waitRearmed(1)
		c.Close()
	}
	c := e.join()
	garbageCrypto(e, c)
	defer c.Close()
	select {
	case err := <-e.sendErr:
		if err == nil {
			t.Fatal("send succeeded")
		}
	case <-ctx.Done():
		t.Fatal("send did not fail after exhausting re-arms")
	}
	if got := e.sh.rearmReasons(); len(got) != 5 {
		t.Errorf("rearms = %v, want 5", got)
	}
	if _, errs := e.sh.snapshot(); len(errs) != 0 {
		t.Logf("sender errors: %v", errs)
	}
	// The link is cancelled: a late join is refused.
	deadline := time.Now().Add(10 * time.Second)
	for {
		late, err := signal.Connect(ctx, e.direct)
		if err != nil {
			t.Fatal(err)
		}
		late.Send(ctx, signal.TypeJoin, signal.Join{Version: signal.ProtocolVersion, SessionID: e.session, ClientType: signal.ClientTypeCLI})
		env := <-late.Incoming
		late.Close()
		if env != nil && env.Type == signal.TypeError {
			var se signal.Error
			env.ParsePayload(&se)
			if se.Code == signal.ErrCodeSessionNotFound || se.Code == signal.ErrCodeLinkClosed {
				// A cancelled link is tombstoned: no retry hint. A merely
				// detached one would say to retry.
				if se.RetryAfterMs != 0 {
					t.Fatalf("late join got a retry hint (%dms): the link was detached, not cancelled", se.RetryAfterMs)
				}
				return
			}
		}
		if time.Now().After(deadline) {
			t.Fatalf("late join was not refused as not-found/closed (last: %+v)", env)
		}
		time.Sleep(100 * time.Millisecond)
	}
}

func TestRearm_DisabledFailsLikeBefore(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	e := startRearmSend(t, ctx, 0, 0)
	c := e.join()
	defer c.Close()
	garbageCrypto(e, c)
	select {
	case err := <-e.sendErr:
		if err == nil || err.Error() != "invalid receiver public key" {
			t.Fatalf("err = %v, want invalid receiver public key", err)
		}
	case <-ctx.Done():
		t.Fatal("send did not fail")
	}
	if got := e.sh.rearmReasons(); len(got) != 0 {
		t.Errorf("rearmed with MaxRearms=0: %v", got)
	}
}

func validCrypto(e *rearmEnv, c *signal.Client) {
	e.t.Helper()
	kp, err := crypto.GenerateTransferReceiver(e.seed)
	if err != nil {
		e.t.Fatal(err)
	}
	c.Send(e.ctx, signal.TypeCrypto, signal.CryptoExchange{PublicKey: kp.Public, MLKEM768: kp.KEMPublic})
}

// awaitSenderCrypto reads c's messages until the sender's key exchange reply.
func awaitSenderCrypto(e *rearmEnv, c *signal.Client) {
	e.t.Helper()
	for {
		select {
		case env := <-c.Incoming:
			if env == nil {
				e.t.Fatal("stranger's signaling closed before the sender's key exchange")
			}
			if env.Type == signal.TypeCrypto {
				return
			}
		case <-e.ctx.Done():
			e.t.Fatal("timed out waiting for the sender's key exchange")
		}
	}
}

// A stranger that sends a well-formed key exchange and then goes silent makes
// connection establishment time out (an internal context deadline); that must
// re-arm, not end the send.
func TestRearm_SilentAfterCryptoThenRealReceiver(t *testing.T) {
	if testing.Short() {
		t.Skip("waits out the 30 s connection timeout")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
	defer cancel()
	e := startRearmSend(t, ctx, 5, 0)
	stranger := e.join()
	defer stranger.Close()
	validCrypto(e, stranger)
	e.waitRearmed(1)
	e.realReceiverCompletes()
	if got := e.sh.rearmReasons(); len(got) != 1 || got[0] != flow.RearmPairingFailed {
		t.Errorf("rearms = %v, want [pairing_failed]", got)
	}
}

func TestRearm_CallerCancelDuringPairingDoesNotRearm(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	sctx, scancel := context.WithCancel(ctx)
	defer scancel()
	e := startRearmSend(t, sctx, 5, 0)
	stranger := e.join()
	defer stranger.Close()
	validCrypto(e, stranger)
	time.Sleep(300 * time.Millisecond) // sender is now establishing P2P
	scancel()
	select {
	case err := <-e.sendErr:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("err = %v, want context canceled", err)
		}
	case <-ctx.Done():
		t.Fatal("send did not stop")
	}
	if got := e.sh.rearmReasons(); len(got) != 0 {
		t.Errorf("rearmed after caller cancel: %v", got)
	}
}

// A stranger asking for a relay the server cannot provide must not cancel the
// link: the sender re-arms and a real receiver still completes.
func TestRearm_StrangerRelayRequestWithoutTURN(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	e := startRearmSend(t, ctx, 5, 0)
	stranger := e.join()
	defer stranger.Close()
	validCrypto(e, stranger)
	// Like a real receiver, ask for the relay only after the sender's key
	// exchange reply. The sender subscribes to relay-retry after the peer
	// joins; a relay-retry sent right behind the stranger's crypto can reach
	// the sender's socket before that subscription and land in Incoming,
	// where nothing reads it. The sender then waits out the 30 s connection
	// timeout and re-arms with pairing_failed instead of relay_unavailable.
	awaitSenderCrypto(e, stranger)
	stranger.Send(ctx, signal.TypeRelayRetry, signal.RelayRetry{Consent: signal.RelayConsentPending})
	e.waitRearmed(1)
	e.realReceiverCompletes()
	if got := e.sh.rearmReasons(); len(got) != 1 || got[0] != flow.RearmRelayUnavailable {
		t.Errorf("rearms = %v, want [relay_unavailable]", got)
	}
}
