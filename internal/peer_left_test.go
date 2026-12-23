// SPDX-License-Identifier: MIT

package internal

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/coder/websocket"
	"github.com/zyno-io/sp2p/internal/signal"
)

// Releases before v0.10.0 can lose their signaling connection the moment they
// select a P2P connection. The server then reports peer-left while the other
// side is still finishing that same connection, which must not end the transfer.
func TestE2E_PeerLeftDuringConnectionDoesNotEndTransfer(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping protocol e2e in short mode")
	}
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	bin := buildBinary(t)

	for told, name := range map[int32]string{1: "sender", 2: "receiver"} {
		t.Run(name, func(t *testing.T) {
			upstreamURL := startSignalServer(t)
			var clients, injected atomic.Int32
			// The proxy tells one side that its peer left, just before the
			// peer's first TCP address.
			proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				down, err := websocket.Accept(w, r, nil)
				if err != nil {
					return
				}
				defer down.CloseNow()
				inject := clients.Add(1) == told // the sender connects first
				ctx, cancel := context.WithCancel(r.Context())
				defer cancel()
				up, _, err := websocket.Dial(ctx, upstreamURL, nil)
				if err != nil {
					t.Error(err)
					return
				}
				defer up.CloseNow()
				go func() {
					defer cancel()
					for {
						kind, data, err := down.Read(ctx)
						if err != nil || up.Write(ctx, kind, data) != nil {
							return
						}
					}
				}()
				for {
					kind, data, err := up.Read(ctx)
					if err != nil {
						return
					}
					var env signal.Envelope
					if json.Unmarshal(data, &env) == nil && env.Type == signal.TypeDirect && inject {
						inject = false
						injected.Add(1)
						if down.Write(ctx, kind, []byte(`{"type":"`+signal.TypePeerLeft+`"}`)) != nil {
							return
						}
						time.Sleep(200 * time.Millisecond) // let it act on that first
					}
					if down.Write(ctx, kind, data) != nil {
						return
					}
				}
			}))
			defer proxy.Close()
			url := "ws" + strings.TrimPrefix(proxy.URL, "http")

			src := filepath.Join(t.TempDir(), "file.txt")
			if err := os.WriteFile(src, []byte("still here"), 0600); err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithTimeout(context.Background(), 40*time.Second)
			defer cancel()
			sender := exec.CommandContext(ctx, bin, "send", "-format", "json", "-server", url, "-transport", "tcp", src)
			out := &compatibilityOutput{code: make(chan string, 1)}
			sender.Stdout, sender.Stderr = out, out
			if err := sender.Start(); err != nil {
				t.Fatal(err)
			}
			done := make(chan error, 1)
			go func() { done <- sender.Wait() }()
			var code string
			select {
			case code = <-out.code:
			case err := <-done:
				t.Fatalf("sender exited: %v\n%s", err, out.String())
			}
			dest := t.TempDir()
			recvOut, recvErr := exec.CommandContext(ctx, bin, "receive", "-format", "json", "-server", url, "-transport", "tcp", "-output", dest, code).CombinedOutput()
			if recvErr != nil {
				cancel()
			}
			if sendErr := <-done; sendErr != nil || recvErr != nil {
				t.Fatalf("sender: %v\n%s\nreceiver: %v\n%s", sendErr, out.String(), recvErr, recvOut)
			}
			if injected.Load() != 1 {
				t.Fatalf("peer-left sent %d times, want 1", injected.Load())
			}
			if got, err := os.ReadFile(filepath.Join(dest, "file.txt")); err != nil || string(got) != "still here" {
				t.Fatalf("got %q, %v", got, err)
			}
		})
	}
}
