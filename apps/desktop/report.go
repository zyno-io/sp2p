// SPDX-License-Identifier: MIT

package main

import (
	"encoding/json"
	"os"
	"sync"

	"github.com/zyno-io/sp2p/apps/desktop/internal/service"
)

// reportEnv names the test hook: when set, the app appends one JSON line per
// event to that file. CI uses it to assert what the app received (session IDs,
// counts, statuses). It never carries codes, URLs or paths.
const reportEnv = "SP2P_DESKTOP_TEST_REPORT"

type reporter struct {
	mu  sync.Mutex
	f   *os.File
	pid int
}

// newReporter opens the report file named by SP2P_DESKTOP_TEST_REPORT, or
// returns nil when the hook is off.
func newReporter() *reporter {
	path := os.Getenv(reportEnv)
	if path == "" {
		return nil
	}
	f, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return nil
	}
	return &reporter{f: f, pid: os.Getpid()}
}

func (r *reporter) write(ev service.ReportEvent) {
	if r == nil {
		return
	}
	line := struct {
		service.ReportEvent
		PID int `json:"pid"`
	}{ev, r.pid}
	b, err := json.Marshal(line)
	if err != nil {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	_, _ = r.f.Write(append(b, '\n')) // errors are ignored: this is test-only
}
