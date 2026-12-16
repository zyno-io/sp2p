// SPDX-License-Identifier: MIT

package service

import (
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

const (
	maxLinksPerBatch = 8
	maxPathsPerBatch = 10000

	openFileQuiet   = 300 * time.Millisecond
	openFileMaxWait = 2 * time.Second
)

// Everything that reaches this file is untrusted OS input: other programs can
// launch the app with any arguments or send it any URL.

func hasPrefixFold(s, prefix string) bool {
	return len(s) >= len(prefix) && strings.EqualFold(s[:len(prefix)], prefix)
}

func (s *Service) attention() {
	if s.cfg.Attention != nil {
		s.cfg.Attention()
	}
}

// HandleArgs processes arguments from the process's own argv (cold start) or
// from a second instance (warm start). args excludes the program name.
//
// The shell parses flags (--selftest, --version) from its own argv only, before
// anything else. Here every argument that starts with "-" is skipped. If the
// first argument is an sp2p: URL, it is the only one used, so a program that
// can inject extra arguments after it gains nothing.
func (s *Service) HandleArgs(args []string, cwd string, src Source) {
	if len(args) > 0 && hasPrefixFold(args[0], "sp2p:") {
		// A link intent: only argv[1], and only ever as a link. It is never
		// tried as a path (sp2p:../../x would otherwise resolve against cwd).
		s.mu.Lock()
		s.reportLocked(ReportEvent{Event: "intent", Source: string(src), Links: 1})
		s.mu.Unlock()
		s.flush()
		s.attention()
		s.OpenLink(args[0], src)
		return
	}
	var links, paths []string
	for _, a := range args {
		if a == "" || strings.HasPrefix(a, "-") {
			continue // dropped; never logged
		}
		if strings.Contains(a, "://") {
			links = append(links, a)
			continue
		}
		if _, err := s.core.Parse(a, s.defaultServer()); err == nil {
			links = append(links, a)
			continue
		}
		p := a
		if !filepath.IsAbs(p) {
			p = filepath.Join(cwd, p)
		}
		if _, err := os.Lstat(p); err == nil {
			paths = append(paths, filepath.Clean(p))
		}
	}
	if len(links) > maxLinksPerBatch {
		links = links[:maxLinksPerBatch]
	}
	if len(paths) > maxPathsPerBatch {
		paths = paths[:maxPathsPerBatch]
	}
	if len(links) > 0 || len(paths) > 0 {
		s.mu.Lock()
		s.reportLocked(ReportEvent{Event: "intent", Source: string(src), Links: len(links), Files: len(paths)})
		s.mu.Unlock()
		s.flush()
	}
	if len(links) > 0 || len(paths) > 0 || src == SrcSecondInstance {
		s.attention()
	}
	for _, l := range links {
		s.OpenLink(l, src)
	}
	if len(paths) > 0 {
		_, _ = s.SendPaths(paths, src)
	}
}

// HandleURL processes a URL delivered by the OS (the macOS kAEGetURL event).
// Only sp2p: links are used.
func (s *Service) HandleURL(raw string) {
	s.attention()
	raw = strings.TrimSpace(raw)
	if !hasPrefixFold(raw, "sp2p:") {
		return
	}
	s.mu.Lock()
	s.reportLocked(ReportEvent{Event: "intent", Source: string(SrcAppleEventURL), Links: 1})
	s.mu.Unlock()
	s.flush()
	s.OpenLink(raw, SrcAppleEventURL)
}

// coalescer batches macOS openFile: calls. AppKit calls the delegate once per
// file, so a multi-file Open With arrives as separate calls; they become one
// send when the calls stop for a moment, or after a maximum wait.
type coalescer struct {
	mu      sync.Mutex
	paths   []string
	first   time.Time
	timer   stopper
	stopped bool
}

func (c *coalescer) stop() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.stopped = true
	if c.timer != nil {
		c.timer.Stop()
	}
	c.paths = nil
}

// HandleOpenedFile processes one file from an Open With or a Dock drop.
func (s *Service) HandleOpenedFile(path string) {
	s.attention()
	c := &s.coal
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.stopped || path == "" || len(c.paths) >= maxPathsPerBatch {
		return
	}
	now := s.clk.Now()
	if len(c.paths) == 0 {
		c.first = now
	}
	c.paths = append(c.paths, path)
	if c.timer != nil {
		c.timer.Stop()
	}
	d := openFileQuiet
	if rem := openFileMaxWait - now.Sub(c.first); rem < d {
		d = rem
	}
	if d < 0 {
		d = 0
	}
	c.timer = s.clk.AfterFunc(d, s.flushOpenedFiles)
}

func (s *Service) flushOpenedFiles() {
	c := &s.coal
	c.mu.Lock()
	paths := c.paths
	c.paths = nil
	c.timer = nil
	c.mu.Unlock()
	if len(paths) == 0 {
		return
	}
	s.mu.Lock()
	s.reportLocked(ReportEvent{Event: "intent", Source: string(SrcAppleEventFile), Files: len(paths)})
	s.mu.Unlock()
	s.flush()
	_, _ = s.SendPaths(paths, SrcAppleEventFile)
}
