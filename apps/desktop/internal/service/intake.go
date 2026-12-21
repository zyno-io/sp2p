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
	// Explorer starts one process per selected item, all at once on a cold
	// start, and the forwarded ones only arrive once the first instance is
	// pumping messages, so the shell menu waits longer for the rest.
	shellMenuQuiet   = 1500 * time.Millisecond
	shellMenuMaxWait = 5 * time.Second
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
//
// The exact argument "--shell-menu" marks a call from the Explorer context-menu
// verb, which runs one process per selected item. Its paths (links are ignored)
// go through the coalescer, so the items become one send. The marker changes
// batching only; it enables nothing else.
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
	shellMenu := false
	for _, a := range args {
		if a == "--shell-menu" {
			shellMenu = true
			break
		}
	}
	var links, paths []string
	for _, a := range args {
		if a == "" || strings.HasPrefix(a, "-") {
			continue // dropped; never logged
		}
		if shellMenu {
			// The verb only ever passes a path: no link parsing.
			if _, err := os.Lstat(shellPath(a, cwd)); err == nil {
				paths = append(paths, filepath.Clean(shellPath(a, cwd)))
			}
			continue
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
	if shellMenu {
		// One event per verb call (a count only), so the launch tests can tell
		// a lost forward from a path that failed the check.
		s.mu.Lock()
		s.reportLocked(ReportEvent{Event: "shell_menu_item", Source: string(src), ArgCount: len(args), Files: len(paths)})
		s.mu.Unlock()
		s.flush()
		s.attention()
		for _, p := range paths {
			s.addCoalesced(p, SrcShellMenu)
		}
		return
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

func shellPath(a, cwd string) string {
	if filepath.IsAbs(a) {
		return a
	}
	return filepath.Join(cwd, a)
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

// coalescer batches per-file calls: macOS openFile: (AppKit calls the delegate
// once per file) and the Windows shell-menu verb (one process per item). They
// become one send when the calls stop for a moment, or after a maximum wait.
// A batch has one source; a path from another source flushes it first.
type coalescer struct {
	mu      sync.Mutex
	paths   []string
	src     Source
	first   time.Time
	timer   stopper
	gen     uint64 // bumped whenever a batch is taken; a timer only flushes its own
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
	s.addCoalesced(path, SrcAppleEventFile)
}

func (s *Service) addCoalesced(path string, src Source) {
	c := &s.coal
	c.mu.Lock()
	if c.stopped || path == "" {
		c.mu.Unlock()
		return
	}
	for len(c.paths) > 0 && c.src != src {
		c.mu.Unlock()
		s.flushOpenedFiles() // a different source starts its own batch
		c.mu.Lock()
		if c.stopped {
			c.mu.Unlock()
			return
		}
	}
	defer c.mu.Unlock()
	if len(c.paths) >= maxPathsPerBatch {
		return
	}
	now := s.clk.Now()
	if len(c.paths) == 0 {
		c.first = now
		c.src = src
	}
	c.paths = append(c.paths, path)
	if c.timer != nil {
		c.timer.Stop()
	}
	quiet, maxWait := openFileQuiet, openFileMaxWait
	if c.src == SrcShellMenu {
		quiet, maxWait = shellMenuQuiet, shellMenuMaxWait
	}
	d := quiet
	if rem := maxWait - now.Sub(c.first); rem < d {
		d = rem
	}
	if d < 0 {
		d = 0
	}
	gen := c.gen
	c.timer = s.clk.AfterFunc(d, func() { s.flushBatch(gen, false) })
}

func (s *Service) flushOpenedFiles() { s.flushBatch(0, true) }

// flushBatch sends the pending batch. A timer passes the generation it was
// armed for (any false), so a timer that fired while a newer batch was being
// started does nothing.
func (s *Service) flushBatch(gen uint64, any bool) {
	c := &s.coal
	c.mu.Lock()
	if !any && gen != c.gen {
		c.mu.Unlock()
		return
	}
	paths, src := c.paths, c.src
	c.paths = nil
	c.gen++
	if c.timer != nil {
		c.timer.Stop()
	}
	c.timer = nil
	c.mu.Unlock()
	if len(paths) == 0 {
		return
	}
	s.mu.Lock()
	s.reportLocked(ReportEvent{Event: "intent", Source: string(src), Files: len(paths)})
	s.mu.Unlock()
	s.flush()
	_, _ = s.SendPaths(paths, src)
}
