// SPDX-License-Identifier: MIT

package selftest

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"

	"github.com/zyno-io/sp2p/apps/desktop/internal/service"
)

// cliEnv gives the CLI an empty config so a user's own settings can't change
// what it does.
func cliEnv(dir string) []string {
	return append(os.Environ(),
		"XDG_CONFIG_HOME="+dir, "APPDATA="+dir, "HOME="+dir, "USERPROFILE="+dir,
		"SP2P_SERVER=", "SP2P_URL=")
}

type lineBuffer struct {
	mu    sync.Mutex
	all   bytes.Buffer
	lines chan string
	rest  []byte
}

func (b *lineBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.all.String()
}

func newLineBuffer() *lineBuffer { return &lineBuffer{lines: make(chan string, 256)} }

func (b *lineBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.all.Write(p)
	b.rest = append(b.rest, p...)
	for {
		i := bytes.IndexByte(b.rest, '\n')
		if i < 0 {
			break
		}
		select {
		case b.lines <- strings.TrimSpace(string(b.rest[:i])):
		default:
		}
		b.rest = b.rest[i+1:]
	}
	return len(p), nil
}

// caseAppCLI: the app sends, `sp2p receive` receives.
func caseAppCLI(ctx context.Context, r *rig, o Options) (CaseResult, error) {
	src := filepath.Join(r.dir, "payload.bin")
	if err := writeRandom(src, o.Size, 5); err != nil {
		return CaseResult{}, err
	}
	sid, sender, err := r.send(ctx, src)
	if err != nil {
		return CaseResult{}, err
	}
	out := filepath.Join(r.dir, "cli-out")
	if err := os.MkdirAll(out, 0o700); err != nil {
		return CaseResult{}, err
	}
	cmd := exec.CommandContext(ctx, o.Peer, "receive", "-format", "json", "-server", o.Server, "-output", out, sender.ShareURL)
	cmd.Env = cliEnv(r.dir)
	buf := newLineBuffer()
	cmd.Stdout, cmd.Stderr = buf, buf
	if err := cmd.Run(); err != nil {
		return CaseResult{}, fmt.Errorf("sp2p receive: %w; output: %s", err, tail(buf.String(), 600))
	}
	st, err := r.waitTransfer(ctx, sid, service.StatusDone)
	if err != nil {
		return CaseResult{}, err
	}
	res := CaseResult{Bytes: st.Done, Method: st.Method}
	return res, checkSame(src, filepath.Join(out, "payload.bin"))
}

// caseCLIApp: `sp2p send` sends, the app receives.
func caseCLIApp(ctx context.Context, r *rig, o Options) (CaseResult, error) {
	src := filepath.Join(r.dir, "payload.bin")
	if err := writeRandom(src, o.Size, 6); err != nil {
		return CaseResult{}, err
	}
	cctx, cancel := context.WithCancel(ctx)
	defer cancel()
	cmd := exec.CommandContext(cctx, o.Peer, "send", "-format", "json", "-server", o.Server, "-url", o.Server, src)
	cmd.Env = cliEnv(r.dir)
	buf := newLineBuffer()
	cmd.Stdout, cmd.Stderr = buf, buf
	if err := cmd.Start(); err != nil {
		return CaseResult{}, fmt.Errorf("start sp2p send: %w", err)
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()

	var code string
	for code == "" {
		select {
		case line := <-buf.lines:
			var ev struct{ Event, Code string }
			if json.Unmarshal([]byte(line), &ev) == nil && ev.Event == "session" {
				code = ev.Code
			}
		case err := <-done:
			return CaseResult{}, fmt.Errorf("sp2p send ended before its link (%v); output: %s", err, tail(buf.String(), 600))
		case <-ctx.Done():
			return CaseResult{}, fmt.Errorf("timed out waiting for the sender's link")
		}
	}
	rt, err := r.receive(ctx, code)
	if err != nil {
		return CaseResult{}, err
	}
	res := CaseResult{Bytes: rt.Done, Method: rt.Method}
	select {
	case err := <-done:
		if err != nil {
			return res, fmt.Errorf("sp2p send: %w; output: %s", err, tail(buf.String(), 600))
		}
	case <-ctx.Done():
		return res, fmt.Errorf("timed out waiting for sp2p send to exit")
	}
	if rt.SavedPath == "" {
		return res, fmt.Errorf("no saved path")
	}
	return res, checkSame(src, rt.SavedPath)
}
