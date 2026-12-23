// SPDX-License-Identifier: MIT

package transfer

import (
	"context"
	"errors"
	"io"
	"net"
	"sync"
	"testing"
	"time"
)

// slowConn queues writes, delivers them at a fixed rate and drops the queue on
// Close, like a WebRTC data channel on a slow uplink.
type slowConn struct {
	net.Conn
	mu     sync.Mutex
	queue  [][]byte
	size   uint64
	closed bool
}

func newSlowConn(c net.Conn, bytesPerSecond int) *slowConn {
	s := &slowConn{Conn: c}
	go func() {
		for {
			s.mu.Lock()
			if s.closed {
				s.mu.Unlock()
				return
			}
			var next []byte
			if len(s.queue) > 0 {
				next = s.queue[0]
				s.queue = s.queue[1:]
			}
			s.mu.Unlock()
			if next == nil {
				time.Sleep(time.Millisecond)
				continue
			}
			time.Sleep(time.Duration(len(next)) * time.Second / time.Duration(bytesPerSecond))
			s.Conn.Write(next)
			s.mu.Lock()
			s.size -= uint64(len(next))
			s.mu.Unlock()
		}
	}()
	return s
}

func (s *slowConn) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return 0, io.ErrClosedPipe
	}
	s.queue = append(s.queue, append([]byte(nil), p...))
	s.size += uint64(len(p))
	return len(p), nil
}

func (s *slowConn) BufferedAmount() uint64 { s.mu.Lock(); defer s.mu.Unlock(); return s.size }

func (s *slowConn) Close() error {
	s.mu.Lock()
	s.closed, s.queue = true, nil
	s.mu.Unlock()
	return s.Conn.Close()
}

func TestCancelWaitsForASlowSendBuffer(t *testing.T) {
	a, b := net.Pipe()
	slow := newSlowConn(a, 1<<20)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	s := NewSession(ctx, &PlaintextFrameRW{RW: slow}, slow, true)
	s.abortGrace = 300 * time.Millisecond
	r := NewSession(context.Background(), &PlaintextFrameRW{RW: b}, b, false)
	defer r.Close()
	for range 12 { // about 0.75 s of backlog, well over the grace
		if err := s.WriteFrame(MsgData, make([]byte, 64<<10)); err != nil {
			t.Fatal(err)
		}
	}
	cancel()
	s.Close()
	<-r.Context().Done()
	if err := context.Cause(r.Context()); !errors.Is(err, ErrPeerCancelled) {
		t.Fatalf("receiver saw %v, want a cancel", err)
	}
}

func TestCancelGivesUpOnADeadPeer(t *testing.T) {
	a, b := net.Pipe() // nobody reads b, so the cancel itself blocks
	defer b.Close()
	ctx, cancel := context.WithCancel(context.Background())
	s := NewSession(ctx, &PlaintextFrameRW{RW: a}, a, true)
	s.abortGrace = 200 * time.Millisecond
	cancel()
	start := time.Now()
	s.Close()
	if d := time.Since(start); d > 900*time.Millisecond {
		t.Fatalf("close took %v", d)
	}
}

func TestBothSidesCancelingDoesNotWait(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	a, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	b, err := ln.Accept()
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	s := NewSession(ctx, &PlaintextFrameRW{RW: a}, a, true)
	r := NewSession(ctx, &PlaintextFrameRW{RW: b}, b, false)
	start := time.Now()
	cancel()
	var wg sync.WaitGroup
	wg.Go(func() { s.Close() })
	wg.Go(func() { r.Close() })
	wg.Wait()
	if d := time.Since(start); d > time.Second {
		t.Fatalf("both sides took %v to close", d)
	}
}
