// SPDX-License-Identifier: MIT

package flow

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"
	"github.com/zyno-io/sp2p/internal/crypto"
	"github.com/zyno-io/sp2p/internal/signal"
	"github.com/zyno-io/sp2p/internal/transfer"
)

// firstMessage starts a websocket server that records the first client
// message and then drops the connection.
func firstMessage(t *testing.T) (wsURL string, got <-chan []byte) {
	t.Helper()
	ch := make(chan []byte, 4)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, err := websocket.Accept(w, r, nil)
		if err != nil {
			return
		}
		defer c.CloseNow()
		_, data, err := c.Read(r.Context())
		if err != nil {
			return
		}
		ch <- data
	}))
	t.Cleanup(srv.Close)
	return "ws" + strings.TrimPrefix(srv.URL, "http"), ch
}

func TestSendAndReceiveForwardClientApp(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	wsURL, got := firstMessage(t)
	_ = Send(ctx, SendConfig{ServerURL: wsURL, ClientApp: signal.ClientAppIOS, Meta: &transfer.Metadata{Name: "x"}}, newStateHandler())
	var env signal.Envelope
	if err := json.Unmarshal(<-got, &env); err != nil || env.Type != signal.TypeHello {
		t.Fatalf("first send message = %+v, %v", env, err)
	}
	var hello signal.Hello
	if err := env.ParsePayload(&hello); err != nil || hello.ClientApp != signal.ClientAppIOS {
		t.Fatalf("hello = %+v, %v", hello, err)
	}

	wsURL, got = firstMessage(t)
	seed, _, err := crypto.GenerateTransferSeed(false)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = Receive(ctx, ReceiveConfig{ServerURL: wsURL, Code: crypto.FormatCode("abcdefgh", seed), ClientApp: signal.ClientAppAndroid}, newStateHandler())
	if err := json.Unmarshal(<-got, &env); err != nil || env.Type != signal.TypeJoin {
		t.Fatalf("first receive message = %+v, %v", env, err)
	}
	var join signal.Join
	if err := env.ParsePayload(&join); err != nil || join.ClientApp != signal.ClientAppAndroid {
		t.Fatalf("join = %+v, %v", join, err)
	}
}

func TestSendWithoutClientAppOmitsIt(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	wsURL, got := firstMessage(t)
	_ = Send(ctx, SendConfig{ServerURL: wsURL, Meta: &transfer.Metadata{Name: "x"}}, newStateHandler())
	if data := <-got; strings.Contains(string(data), "clientApp") {
		t.Fatalf("hello carries clientApp: %s", data)
	}
}
