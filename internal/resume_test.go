// SPDX-License-Identifier: MIT

package internal

import (
	"bytes"
	"context"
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
}

func newResumeHandler() *resumeHandler { return &resumeHandler{code: make(chan string, 1)} }

func (h *resumeHandler) OnPhaseChanged(flow.Phase)            { /* unused */ }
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
