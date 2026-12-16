// SPDX-License-Identifier: MIT

//go:build darwin

package main

import (
	"github.com/wailsapp/wails/v3/pkg/application"
	"github.com/wailsapp/wails/v3/pkg/events"

	"github.com/zyno-io/sp2p/apps/desktop/internal/service"
)

// subscribeOSIntents wires the macOS Apple Events: sp2p:// URLs (kAEGetURL,
// including the one that launched the app) and Open With / Dock-drop files
// (odoc, delivered once per file, so the service coalesces them).
func subscribeOSIntents(app *application.App, svc *service.Service) {
	app.Event.OnApplicationEvent(events.Common.ApplicationLaunchedWithUrl, func(e *application.ApplicationEvent) {
		svc.HandleURL(e.Context().URL())
	})
	app.Event.OnApplicationEvent(events.Common.ApplicationOpenedWithFile, func(e *application.ApplicationEvent) {
		svc.HandleOpenedFile(e.Context().Filename())
	})
}
