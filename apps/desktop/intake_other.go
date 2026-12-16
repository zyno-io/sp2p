// SPDX-License-Identifier: MIT

//go:build !darwin

package main

import (
	"github.com/wailsapp/wails/v3/pkg/application"

	"github.com/zyno-io/sp2p/apps/desktop/internal/service"
)

// subscribeOSIntents does nothing off macOS. On Windows, sp2p:// links and Send
// To files arrive as process arguments (the first process reads its own argv;
// later ones are forwarded by the single-instance lock). Wails also turns a
// lone "scheme://" argument into an ApplicationLaunchedWithUrl event on
// Windows (application_windows.go:164-174); listening to it too would handle
// the same link twice.
func subscribeOSIntents(*application.App, *service.Service) {}
