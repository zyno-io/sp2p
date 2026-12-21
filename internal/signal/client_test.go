// SPDX-License-Identifier: MIT

package signal

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/coder/websocket"
)

// wsServer creates an httptest server that accepts a single WebSocket
// connection and returns the server-side conn. The caller must close the
// returned conn and server.
func wsServer(t *testing.T) (*httptest.Server, func() *websocket.Conn) {
	t.Helper()
	connCh := make(chan *websocket.Conn, 1)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, err := websocket.Accept(w, r, nil)
		if err != nil {
			t.Logf("wsServer accept: %v", err)
			return
		}
		connCh <- c
	}))
	return srv, func() *websocket.Conn {
		t.Helper()
		select {
		case c := <-connCh:
			return c
		case <-time.After(5 * time.Second):
			t.Fatal("timed out waiting for server-side WebSocket conn")
			return nil
		}
	}
}

func connectClient(t *testing.T, srvURL string) *Client {
	t.Helper()
	wsURL := strings.Replace(srvURL, "http://", "ws://", 1)
	c, err := Connect(context.Background(), wsURL)
	if err != nil {
		t.Fatalf("Connect: %v", err)
	}
	return c
}

// sendEnvelope writes a JSON envelope on the server-side conn.
func sendEnvelope(t *testing.T, srvConn *websocket.Conn, msgType string, payload any) {
	t.Helper()
	env, err := NewEnvelope(msgType, payload)
	if err != nil {
		t.Fatalf("NewEnvelope: %v", err)
	}
	data, err := json.Marshal(env)
	if err != nil {
		t.Fatalf("Marshal envelope: %v", err)
	}
	if err := srvConn.Write(context.Background(), websocket.MessageText, data); err != nil {
		t.Fatalf("server write: %v", err)
	}
}

// ── Subscribe / Unsubscribe ────────────────────────────────────────────────

func TestSubscribe_FilteredDelivery(t *testing.T) {
	srv, getConn := wsServer(t)
	defer srv.Close()

	client := connectClient(t, srv.URL)
	defer client.Close()

	srvConn := getConn()
	defer srvConn.Close(websocket.StatusNormalClosure, "")

	offerCh := client.Subscribe(TypeOffer)
	defer client.Unsubscribe(TypeOffer, offerCh)

	// Send an offer and a candidate from the server.
	sendEnvelope(t, srvConn, TypeOffer, &SDP{SDP: "v=0\r\n", Type: "offer"})
	sendEnvelope(t, srvConn, TypeCandidate, &Candidate{Candidate: "candidate:1"})

	// Offer should arrive on the subscription channel.
	select {
	case env := <-offerCh:
		if env.Type != TypeOffer {
			t.Fatalf("expected offer, got %s", env.Type)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for offer on subscription")
	}

	// Candidate should arrive on the Incoming channel (not subscribed).
	select {
	case env := <-client.Incoming:
		if env.Type != TypeCandidate {
			t.Fatalf("expected candidate, got %s", env.Type)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for candidate on Incoming")
	}
}

func TestUnsubscribe_ResumesIncoming(t *testing.T) {
	srv, getConn := wsServer(t)
	defer srv.Close()

	client := connectClient(t, srv.URL)
	defer client.Close()

	srvConn := getConn()
	defer srvConn.Close(websocket.StatusNormalClosure, "")

	ch := client.Subscribe(TypeOffer)

	// Unsubscribe immediately.
	client.Unsubscribe(TypeOffer, ch)

	// Now offers should go to Incoming.
	sendEnvelope(t, srvConn, TypeOffer, &SDP{SDP: "v=0\r\n", Type: "offer"})

	select {
	case env := <-client.Incoming:
		if env.Type != TypeOffer {
			t.Fatalf("expected offer on Incoming, got %s", env.Type)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for offer on Incoming after unsubscribe")
	}
}

func TestSubscribeTypes_DeliversMultipleTypesInOrder(t *testing.T) {
	srv, getConn := wsServer(t)
	defer srv.Close()

	client := connectClient(t, srv.URL)
	defer client.Close()

	srvConn := getConn()
	defer srvConn.Close(websocket.StatusNormalClosure, "")

	ch := client.SubscribeTypes(TypeRelayDenied, TypePeerLeft)
	defer client.UnsubscribeTypes(ch, TypeRelayDenied, TypePeerLeft)

	// Interleave with a type that is NOT subscribed, to prove only the
	// requested types land on ch, in the order the server sent them.
	sendEnvelope(t, srvConn, TypeCandidate, &Candidate{Candidate: "candidate:1"})
	sendEnvelope(t, srvConn, TypeRelayDenied, &RelayDenied{Reason: RelayDeniedDeclined})
	sendEnvelope(t, srvConn, TypePeerLeft, &PeerLeft{})

	select {
	case env := <-ch:
		if env.Type != TypeRelayDenied {
			t.Fatalf("expected relay-denied first, got %s", env.Type)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for relay-denied on SubscribeTypes channel")
	}
	select {
	case env := <-ch:
		if env.Type != TypePeerLeft {
			t.Fatalf("expected peer-left second, got %s", env.Type)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for peer-left on SubscribeTypes channel")
	}

	// The unsubscribed candidate went to Incoming, not ch.
	select {
	case env := <-client.Incoming:
		if env.Type != TypeCandidate {
			t.Fatalf("expected candidate on Incoming, got %s", env.Type)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for candidate on Incoming")
	}

	// After unsubscribing, both types go back to Incoming.
	client.UnsubscribeTypes(ch, TypeRelayDenied, TypePeerLeft)
	sendEnvelope(t, srvConn, TypeRelayDenied, &RelayDenied{})
	select {
	case env := <-client.Incoming:
		if env.Type != TypeRelayDenied {
			t.Fatalf("expected relay-denied on Incoming after unsubscribe, got %s", env.Type)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for relay-denied on Incoming after UnsubscribeTypes")
	}
}

// ── Done channel ───────────────────────────────────────────────────────────

func TestDone_ClosesOnServerDisconnect(t *testing.T) {
	srv, getConn := wsServer(t)
	defer srv.Close()

	client := connectClient(t, srv.URL)
	defer client.Close()

	srvConn := getConn()

	// Close the server-side connection to trigger read loop exit.
	srvConn.Close(websocket.StatusNormalClosure, "bye")

	select {
	case <-client.Done():
		// Success — done channel closed.
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for Done()")
	}
}

// ── Send ───────────────────────────────────────────────────────────────────

func TestSend_DeliversToServer(t *testing.T) {
	srv, getConn := wsServer(t)
	defer srv.Close()

	client := connectClient(t, srv.URL)
	defer client.Close()

	srvConn := getConn()
	defer srvConn.Close(websocket.StatusNormalClosure, "")

	// Client sends a hello message.
	err := client.Send(context.Background(), TypeHello, &Hello{Version: 1, ClientType: "cli"})
	if err != nil {
		t.Fatalf("Send: %v", err)
	}

	// Read it on the server side.
	_, data, err := srvConn.Read(context.Background())
	if err != nil {
		t.Fatalf("server Read: %v", err)
	}

	var env Envelope
	if err := json.Unmarshal(data, &env); err != nil {
		t.Fatalf("Unmarshal: %v", err)
	}
	if env.Type != TypeHello {
		t.Fatalf("expected hello, got %s", env.Type)
	}

	var hello Hello
	if err := env.ParsePayload(&hello); err != nil {
		t.Fatalf("ParsePayload: %v", err)
	}
	if hello.Version != 1 || hello.ClientType != "cli" {
		t.Fatalf("hello = %+v, want version=1 clientType=cli", hello)
	}
}

func TestSend_ConcurrentSafe(t *testing.T) {
	srv, getConn := wsServer(t)
	defer srv.Close()

	client := connectClient(t, srv.URL)
	defer client.Close()

	srvConn := getConn()
	defer srvConn.Close(websocket.StatusNormalClosure, "")

	const n = 20
	var wg sync.WaitGroup
	wg.Add(n)

	errCh := make(chan error, n)
	for i := 0; i < n; i++ {
		go func() {
			defer wg.Done()
			errCh <- client.Send(context.Background(), TypeHello, &Hello{Version: 1})
		}()
	}
	wg.Wait()
	close(errCh)

	for err := range errCh {
		if err != nil {
			t.Fatalf("concurrent Send error: %v", err)
		}
	}

	// Drain all messages on the server side.
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	count := 0
	for count < n {
		_, _, err := srvConn.Read(ctx)
		if err != nil {
			break
		}
		count++
	}
	if count != n {
		t.Fatalf("received %d messages, want %d", count, n)
	}
}

// ── Incoming channel ───────────────────────────────────────────────────────

func TestIncoming_ReceivesUnsubscribedMessages(t *testing.T) {
	srv, getConn := wsServer(t)
	defer srv.Close()

	client := connectClient(t, srv.URL)
	defer client.Close()

	srvConn := getConn()
	defer srvConn.Close(websocket.StatusNormalClosure, "")

	// No subscriptions — everything goes to Incoming.
	sendEnvelope(t, srvConn, TypeWelcome, &Welcome{SessionID: "abc123"})

	select {
	case env := <-client.Incoming:
		if env.Type != TypeWelcome {
			t.Fatalf("expected welcome, got %s", env.Type)
		}
		var w Welcome
		if err := env.ParsePayload(&w); err != nil {
			t.Fatalf("ParsePayload: %v", err)
		}
		if w.SessionID != "abc123" {
			t.Fatalf("sessionId = %q, want abc123", w.SessionID)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for Incoming message")
	}
}

// ── Envelope / Messages ────────────────────────────────────────────────────

func TestNewEnvelope_RoundTrip(t *testing.T) {
	hello := &Hello{Version: 1, ClientType: "cli"}
	env, err := NewEnvelope(TypeHello, hello)
	if err != nil {
		t.Fatalf("NewEnvelope: %v", err)
	}
	if env.Type != TypeHello {
		t.Fatalf("type = %s, want hello", env.Type)
	}

	var decoded Hello
	if err := env.ParsePayload(&decoded); err != nil {
		t.Fatalf("ParsePayload: %v", err)
	}
	if decoded.Version != 1 || decoded.ClientType != "cli" {
		t.Fatalf("decoded = %+v, want version=1 clientType=cli", decoded)
	}
}

func TestEnvelope_JSONMarshal(t *testing.T) {
	env, _ := NewEnvelope(TypeError, &Error{Code: ErrCodeSessionFull, Message: "session is full"})
	data, err := json.Marshal(env)
	if err != nil {
		t.Fatalf("Marshal: %v", err)
	}

	var decoded Envelope
	if err := json.Unmarshal(data, &decoded); err != nil {
		t.Fatalf("Unmarshal: %v", err)
	}
	if decoded.Type != TypeError {
		t.Fatalf("type = %s, want error", decoded.Type)
	}

	var errMsg Error
	if err := decoded.ParsePayload(&errMsg); err != nil {
		t.Fatalf("ParsePayload: %v", err)
	}
	if errMsg.Code != ErrCodeSessionFull {
		t.Fatalf("code = %s, want session_full", errMsg.Code)
	}
}

// A caller canceling its context while its Send is mid-write must not close
// the shared signaling connection (websocket.Conn.Write would).
func TestSend_CancelMidWriteKeepsConnection(t *testing.T) {
	srv, getConn := wsServer(t)
	defer srv.Close()
	client := connectClient(t, srv.URL)
	defer client.Close()
	srvConn := getConn() // not read yet, so the client's writes back up
	defer srvConn.CloseNow()
	srvConn.SetReadLimit(-1)

	big := strings.Repeat("x", 1<<20)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	sent := make(chan error, 1)
	go func() {
		for {
			if err := client.Send(ctx, TypeCandidate, &Candidate{Candidate: big}); err != nil {
				sent <- err
				return
			}
		}
	}()
	// Wait until a write is stuck on full socket buffers, then cancel it.
	time.Sleep(500 * time.Millisecond)
	cancel()
	select {
	case <-client.Done():
		t.Fatal("canceling a Send closed the signaling connection")
	case <-time.After(300 * time.Millisecond):
	}
	// Drain on the server: the stuck write completes and the loop stops on
	// the canceled context, not on a closed connection.
	go func() {
		for {
			if _, _, err := srvConn.Read(context.Background()); err != nil {
				return
			}
		}
	}()
	select {
	case err := <-sent:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("Send err = %v, want context canceled", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("Send did not return after the server drained")
	}
	if err := client.Send(context.Background(), TypePong, nil); err != nil {
		t.Fatalf("Send after cancel: %v", err)
	}
}

// A canceled Send whose context has no deadline must not hang on a stalled
// connection: after cancelWriteGrace it is abandoned, and other Sends proceed.
func TestSend_CanceledStalledWriteIsBounded(t *testing.T) {
	old := cancelWriteGrace
	cancelWriteGrace = 300 * time.Millisecond
	defer func() { cancelWriteGrace = old }()

	srv, getConn := wsServer(t)
	defer srv.Close()
	client := connectClient(t, srv.URL)
	defer client.Close()
	srvConn := getConn() // never read: the client's writes stall
	defer srvConn.CloseNow()

	big := strings.Repeat("x", 1<<20)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	sent := make(chan error, 1)
	go func() {
		for {
			if err := client.Send(ctx, TypeCandidate, &Candidate{Candidate: big}); err != nil {
				sent <- err
				return
			}
		}
	}()
	time.Sleep(500 * time.Millisecond) // a write is now stuck on full buffers
	cancel()
	select {
	case <-sent:
	case <-time.After(5 * time.Second):
		t.Fatal("a canceled Send stayed blocked on a stalled connection")
	}
	// The lock is free again: a bounded Send returns promptly (it fails, since
	// abandoning the write closed the connection).
	done := make(chan struct{})
	go func() {
		sctx, scancel := context.WithTimeout(context.Background(), time.Second)
		defer scancel()
		_ = client.Send(sctx, TypePong, nil)
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("a later Send stayed blocked behind the abandoned write")
	}
}
