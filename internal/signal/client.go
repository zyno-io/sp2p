// SPDX-License-Identifier: MIT

package signal

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"sync"
	"sync/atomic"
	"time"

	"github.com/coder/websocket"
)

// Client is a WebSocket signaling client.
type Client struct {
	conn   *websocket.Conn
	mu     sync.Mutex
	cancel context.CancelFunc

	// Incoming receives all messages from the server.
	// Use Subscribe() for type-filtered delivery when multiple goroutines
	// need to read from the same client concurrently.
	Incoming chan *Envelope
	done     chan struct{}

	subsMu sync.Mutex
	subs   map[string][]chan *Envelope

	// lastPing is the unix-nano time of the last server WebSocket ping (or
	// the connect time, before the first ping arrives).
	lastPing atomic.Int64

	// peerLeft is closed by the read loop the moment a peer-left arrives,
	// whatever else consumes the envelope, so a late watcher still learns of it.
	peerLeft     chan struct{}
	peerLeftOnce sync.Once
}

// PeerLeftCh returns a channel closed once a peer-left message has been read
// from the server. Unlike Incoming it is never consumed, so it can be
// observed after the message was already queued or delivered elsewhere.
func (c *Client) PeerLeftCh() <-chan struct{} { return c.peerLeft }

// LastPing returns when the server last pinged this connection, or when the
// connection was established if no ping has arrived yet.
func (c *Client) LastPing() time.Time {
	return time.Unix(0, c.lastPing.Load())
}

// Connect establishes a WebSocket connection to the signaling server.
// The provided ctx is only used for dialing; the read loop runs independently
// until Close is called.
func Connect(ctx context.Context, serverURL string) (*Client, error) {
	c := &Client{}
	c.lastPing.Store(time.Now().UnixNano())
	conn, _, err := websocket.Dial(ctx, serverURL, &websocket.DialOptions{
		OnPingReceived: func(context.Context, []byte) bool {
			c.lastPing.Store(time.Now().UnixNano())
			return true
		},
	})
	if err != nil {
		return nil, fmt.Errorf("connecting to signaling server: %w", err)
	}
	conn.SetReadLimit(64 * 1024) // 64 KB max message

	// Create a separate context for the read loop so it isn't killed
	// by a dial timeout.
	readCtx, cancel := context.WithCancel(context.Background())

	c.conn = conn
	c.cancel = cancel
	c.Incoming = make(chan *Envelope, 32)
	c.done = make(chan struct{})
	c.peerLeft = make(chan struct{})
	c.subs = make(map[string][]chan *Envelope)
	go c.readLoop(readCtx)
	return c, nil
}

func (c *Client) readLoop(ctx context.Context) {
	defer close(c.done)
	defer close(c.Incoming)
	for {
		_, data, err := c.conn.Read(ctx)
		if err != nil {
			return
		}
		var env Envelope
		if err := json.Unmarshal(data, &env); err != nil {
			continue
		}

		if env.Type == TypePeerLeft {
			c.peerLeftOnce.Do(func() { close(c.peerLeft) })
		}

		// Deliver to type-specific subscribers first.
		delivered := false
		c.subsMu.Lock()
		if chs, ok := c.subs[env.Type]; ok && len(chs) > 0 {
			delivered = true
			for _, ch := range chs {
				select {
				case ch <- &env:
				default:
					log.Printf("signal: dropping %s message (subscriber full)", env.Type)
				}
			}
		}
		c.subsMu.Unlock()

		// If no subscriber handled it, deliver to the general Incoming channel.
		if !delivered {
			select {
			case c.Incoming <- &env:
			case <-ctx.Done():
				return
			}
		}
	}
}

// Subscribe returns a channel that receives messages of the given type.
// Subscribed types are no longer delivered to the Incoming channel.
// Call Unsubscribe when done.
func (c *Client) Subscribe(msgType string) chan *Envelope {
	ch := make(chan *Envelope, 16)
	c.subsMu.Lock()
	c.subs[msgType] = append(c.subs[msgType], ch)
	c.subsMu.Unlock()
	return ch
}

// Unsubscribe removes a subscription channel for a message type.
func (c *Client) Unsubscribe(msgType string, ch chan *Envelope) {
	c.subsMu.Lock()
	defer c.subsMu.Unlock()
	chs := c.subs[msgType]
	for i, existing := range chs {
		if existing == ch {
			c.subs[msgType] = append(chs[:i], chs[i+1:]...)
			break
		}
	}
}

// SubscribeTypes returns a single channel that receives messages of any of
// the given types, in the order the read loop processes them (arrival
// order). Subscribed types are no longer delivered to the Incoming channel.
// Call UnsubscribeTypes when done.
func (c *Client) SubscribeTypes(types ...string) chan *Envelope {
	ch := make(chan *Envelope, 16)
	c.subsMu.Lock()
	for _, t := range types {
		c.subs[t] = append(c.subs[t], ch)
	}
	c.subsMu.Unlock()
	return ch
}

// UnsubscribeTypes removes ch from each of the given types' subscriber lists.
func (c *Client) UnsubscribeTypes(ch chan *Envelope, types ...string) {
	c.subsMu.Lock()
	defer c.subsMu.Unlock()
	for _, t := range types {
		chs := c.subs[t]
		for i, existing := range chs {
			if existing == ch {
				c.subs[t] = append(chs[:i], chs[i+1:]...)
				break
			}
		}
	}
}

// Send sends a typed message to the server.
func (c *Client) Send(ctx context.Context, msgType string, payload any) error {
	env, err := NewEnvelope(msgType, payload)
	if err != nil {
		return err
	}
	data, err := json.Marshal(env)
	if err != nil {
		return err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return err
	}
	// websocket.Conn.Write closes the whole connection if ctx is canceled
	// mid-write. The client is shared, and callers cancel their contexts
	// routinely: a losing P2P method (WebRTC trickling ICE candidates)
	// is canceled the instant another one wins. Closing signaling there
	// makes the server report peer-left to the other side, which then
	// drops the P2P connection both sides just selected. So cancellation
	// only stops a write that has not started; a deadline still bounds it,
	// and a write still running cancelWriteGrace after cancellation is
	// abandoned (which closes the connection: by then it is stalled, and an
	// unbounded write would hold c.mu and block every other Send).
	wctx, wcancel := context.WithCancel(context.WithoutCancel(ctx))
	defer wcancel()
	if deadline, ok := ctx.Deadline(); ok {
		var dcancel context.CancelFunc
		wctx, dcancel = context.WithDeadline(wctx, deadline)
		defer dcancel()
	}
	stop := context.AfterFunc(ctx, func() {
		t := time.AfterFunc(cancelWriteGrace, wcancel)
		context.AfterFunc(wctx, func() { t.Stop() })
	})
	defer stop()
	return c.conn.Write(wctx, websocket.MessageText, data)
}

// cancelWriteGrace bounds a write whose caller's context was canceled while it
// was running (a var for tests).
var cancelWriteGrace = 10 * time.Second

// Close closes the WebSocket connection and stops the read loop.
func (c *Client) Close() error {
	c.cancel()
	return c.conn.Close(websocket.StatusNormalClosure, "")
}

// Done returns a channel that is closed when the connection is lost.
func (c *Client) Done() <-chan struct{} {
	return c.done
}
