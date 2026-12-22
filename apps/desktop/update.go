// SPDX-License-Identifier: MIT

package main

import (
	"log/slog"
	"runtime"

	"github.com/zyno-io/sp2p/apps/desktop/internal/service"
	"github.com/zyno-io/sp2p/apps/desktop/internal/updater"
)

// newUpdater builds the in-app updater for this OS. When the install cannot
// be inspected the updater is returned disabled; the banner's browser download
// still works.
func newUpdater(svc *service.Service) *updater.Updater {
	cfg := updater.Config{
		Server:  svc.DefaultServer(),
		Version: version,
		GOOS:    runtime.GOOS,
		OnChange: func(st updater.Status) {
			svc.SetUpdateState(st.Available, st.Ready, st.Error)
		},
	}
	v, a, err := updater.Platform(runtime.GOOS)
	if err != nil {
		slog.Warn("updater: off", "error", err)
		return updater.New(cfg)
	}
	dir, err := updater.StateDir()
	if err != nil {
		slog.Warn("updater: off", "error", err)
		return updater.New(cfg)
	}
	cfg.Verifier, cfg.Applier, cfg.StateDir = v, a, dir
	return updater.New(cfg)
}

// applyUpdateOnQuit installs a ready update as the app exits.
func applyUpdateOnQuit(upd *updater.Updater) {
	upd.Stop()
	if err := upd.ApplyReady(); err != nil {
		slog.Warn("updater: apply failed", "error", err)
	}
}
