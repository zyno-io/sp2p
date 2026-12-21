// SPDX-License-Identifier: MIT

package main

import (
	"log/slog"
	"sync"

	"github.com/zyno-io/sp2p/apps/desktop/internal/platform"
)

// awakeHolder holds at most one keep-awake assertion.
type awakeHolder struct {
	mu      sync.Mutex
	release func()
}

// set takes the assertion when active is true and drops it when false. A
// failure to take it is logged and otherwise ignored.
func (a *awakeHolder) set(active bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if active {
		if a.release != nil {
			return
		}
		rel, err := platform.KeepAwake("SP2P file transfer")
		if err != nil {
			slog.Warn("keep awake unavailable", "err", err)
			return
		}
		a.release = rel
		return
	}
	if a.release != nil {
		a.release()
		a.release = nil
	}
}
