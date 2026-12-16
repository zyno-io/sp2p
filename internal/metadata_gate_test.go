// SPDX-License-Identifier: MIT

package internal

import (
	"bytes"
	"context"
	"errors"
	"io"
	"math/rand/v2"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/zyno-io/sp2p/internal/archive"
	"github.com/zyno-io/sp2p/internal/conn"
	"github.com/zyno-io/sp2p/internal/flow"
	"github.com/zyno-io/sp2p/internal/server"
	"github.com/zyno-io/sp2p/internal/transfer"
)

// gateReceiver is a receive handler that implements flow.MetadataApprover.
type gateReceiver struct {
	*resumeHandler
	approve func(ctx context.Context, meta *transfer.Metadata) error

	mu    sync.Mutex
	calls []transfer.Metadata
}

func (g *gateReceiver) ApproveMetadata(ctx context.Context, meta *transfer.Metadata) error {
	g.mu.Lock()
	g.calls = append(g.calls, *meta)
	g.mu.Unlock()
	return g.approve(ctx, meta)
}

type gateRun struct {
	sendErr error
	recvErr error
	result  *flow.ReceiveResult
	gate    *gateReceiver
}

// runGate pairs a sender and receiver in-process. recvCtx may be canceled by
// the approver to test cancellation.
func runGate(t *testing.T, meta *transfer.Metadata, src io.Reader, outDir string,
	approve func(ctx context.Context, meta *transfer.Metadata) error, cancelRecv context.CancelFunc, recvCtx context.Context) gateRun {
	t.Helper()
	srv, err := server.New(server.Config{Addr: ":0", BaseURL: "http://localhost"})
	if err != nil {
		t.Fatalf("server.New: %v", err)
	}
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()
	wsURL := "ws" + strings.TrimPrefix(ts.URL, "http") + "/ws"

	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	if recvCtx == nil {
		recvCtx = ctx
	}

	sh := newResumeHandler()
	sendErr := make(chan error, 1)
	go func() {
		sendErr <- flow.Send(ctx, flow.SendConfig{
			ServerURL: wsURL, BaseURL: "http://localhost", Meta: meta, Reader: src,
			Transport: conn.TransportTCP, Parallel: 1,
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

	gate := &gateReceiver{resumeHandler: newResumeHandler(), approve: approve}
	type rr struct {
		res *flow.ReceiveResult
		err error
	}
	recvDone := make(chan rr, 1)
	go func() {
		res, err := flow.Receive(recvCtx, flow.ReceiveConfig{
			ServerURL: wsURL, Code: code, OutputDir: outDir, Transport: conn.TransportTCP, Parallel: 1,
		}, gate)
		recvDone <- rr{res, err}
	}()

	var out gateRun
	out.gate = gate
	select {
	case r := <-recvDone:
		out.result, out.recvErr = r.res, r.err
	case <-ctx.Done():
		t.Fatal("receive timed out")
	}
	if cancelRecv != nil {
		cancelRecv()
	}
	select {
	case out.sendErr = <-sendErr:
	case <-ctx.Done():
		t.Fatal("send timed out")
	}
	return out
}

func randomBytes(n int) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = byte(rand.IntN(256))
	}
	return b
}

func assertEmptyDir(t *testing.T, dir string) {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 0 {
		var names []string
		for _, e := range entries {
			names = append(names, e.Name())
		}
		t.Fatalf("output dir not empty: %v", names)
	}
}

func folderSource(t *testing.T) (*transfer.Metadata, io.Reader) {
	t.Helper()
	entries := []archive.Entry{
		{Name: "pics/a.bin", Size: 400 << 10, Open: bytesOpener(randomBytes(400 << 10))},
		{Name: "pics/sub/b.bin", Size: 300 << 10, Open: bytesOpener(randomBytes(300 << 10))},
	}
	r, info, err := archive.NewTarReaderFromEntries(entries)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { r.Close() })
	return &transfer.Metadata{Name: "pics", Size: info.Size, IsFolder: true, FileCount: info.FileCount}, r
}

func bytesOpener(b []byte) func() (io.ReadCloser, error) {
	return func() (io.ReadCloser, error) { return io.NopCloser(bytes.NewReader(b)), nil }
}

func TestMetadataGate_ApproveSingleFile(t *testing.T) {
	payload := randomBytes(600 << 10)
	out := t.TempDir()
	meta := &transfer.Metadata{Name: "ok.bin", Size: uint64(len(payload)), Type: "application/octet-stream"}
	var seenEmpty bool
	run := runGate(t, meta, bytes.NewReader(payload), out, func(ctx context.Context, m *transfer.Metadata) error {
		entries, _ := os.ReadDir(out)
		seenEmpty = len(entries) == 0 // nothing may exist at approval time
		return nil
	}, nil, nil)
	if run.sendErr != nil || run.recvErr != nil {
		t.Fatalf("send=%v recv=%v", run.sendErr, run.recvErr)
	}
	if len(run.gate.calls) != 1 {
		t.Fatalf("approver called %d times, want 1", len(run.gate.calls))
	}
	if c := run.gate.calls[0]; c.Name != "ok.bin" || c.Size != uint64(len(payload)) || c.IsFolder {
		t.Fatalf("approver saw %+v", c)
	}
	if !seenEmpty {
		t.Error("output dir was not empty when the approver ran")
	}
	got, err := os.ReadFile(run.result.SavedPath)
	if err != nil || !bytes.Equal(got, payload) {
		t.Fatalf("saved file mismatch: %v", err)
	}
}

func TestMetadataGate_ApproveFolder(t *testing.T) {
	out := t.TempDir()
	meta, src := folderSource(t)
	run := runGate(t, meta, src, out, func(ctx context.Context, m *transfer.Metadata) error {
		if entries, _ := os.ReadDir(out); len(entries) != 0 {
			t.Errorf("output dir not empty at approval: %v", entries)
		}
		return nil
	}, nil, nil)
	if run.sendErr != nil || run.recvErr != nil {
		t.Fatalf("send=%v recv=%v", run.sendErr, run.recvErr)
	}
	if len(run.gate.calls) != 1 || !run.gate.calls[0].IsFolder || run.gate.calls[0].Name != "pics" {
		t.Fatalf("approver calls = %+v", run.gate.calls)
	}
	if _, err := os.Stat(filepath.Join(out, "pics", "sub", "b.bin")); err != nil {
		t.Fatal(err)
	}
}

func TestMetadataGate_RejectLeavesNothing(t *testing.T) {
	declined := errors.New("user said no")
	for _, folder := range []bool{false, true} {
		name := "single"
		if folder {
			name = "folder"
		}
		t.Run(name, func(t *testing.T) {
			out := t.TempDir()
			var meta *transfer.Metadata
			var src io.Reader
			if folder {
				meta, src = folderSource(t)
			} else {
				payload := randomBytes(2 << 20)
				meta = &transfer.Metadata{Name: "no.bin", Size: uint64(len(payload))}
				src = bytes.NewReader(payload)
			}
			run := runGate(t, meta, src, out, func(context.Context, *transfer.Metadata) error { return declined }, nil, nil)
			if !errors.Is(run.recvErr, flow.ErrMetadataRejected) || !errors.Is(run.recvErr, declined) {
				t.Fatalf("receive err = %v, want ErrMetadataRejected joined with approver error", run.recvErr)
			}
			if run.result != nil {
				t.Error("got a result for a rejected transfer")
			}
			if run.sendErr == nil {
				t.Fatal("sender saw success for a rejected transfer")
			}
			if len(run.gate.calls) != 1 {
				t.Errorf("approver called %d times", len(run.gate.calls))
			}
			assertEmptyDir(t, out)
		})
	}
}

func TestMetadataGate_ContextCancelWhileApproverBlocks(t *testing.T) {
	out := t.TempDir()
	payload := randomBytes(1 << 20)
	meta := &transfer.Metadata{Name: "wait.bin", Size: uint64(len(payload))}
	recvCtx, cancel := context.WithCancel(context.Background())
	defer cancel()
	entered := make(chan struct{})
	go func() {
		<-entered
		time.Sleep(100 * time.Millisecond)
		cancel()
	}()
	run := runGate(t, meta, bytes.NewReader(payload), out, func(ctx context.Context, m *transfer.Metadata) error {
		close(entered)
		<-ctx.Done() // a UI waiting on the user
		return ctx.Err()
	}, cancel, recvCtx)
	if !errors.Is(run.recvErr, flow.ErrMetadataRejected) || !errors.Is(run.recvErr, context.Canceled) {
		t.Fatalf("receive err = %v", run.recvErr)
	}
	if run.sendErr == nil {
		t.Fatal("sender saw success after the receiver was canceled")
	}
	assertEmptyDir(t, out)
}
