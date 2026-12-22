// SPDX-License-Identifier: MIT

// Command sp2p-desktop is the SP2P desktop app: a Wails shell around the
// in-process appcore. The app logic lives in internal/service; this package
// wires it to the window, the single-instance lock and the OS intents.
package main

import (
	"embed"
	"fmt"
	"io/fs"
	"log/slog"
	"os"
	"strings"
	"sync/atomic"
	"time"

	"github.com/wailsapp/wails/v3/pkg/application"
	"github.com/wailsapp/wails/v3/pkg/events"

	"github.com/zyno-io/sp2p/appcore"
	"github.com/zyno-io/sp2p/apps/desktop/internal/selftest"
	"github.com/zyno-io/sp2p/apps/desktop/internal/service"
)

// version is set with -ldflags "-X main.version=...".
var version = "dev"

//go:embed all:frontend/dist
var frontendFS embed.FS

const shutdownGrace = 3 * time.Second

func main() { os.Exit(run()) }

func run() int {
	// Flags come only from this process's own argv. They are handled before
	// anything else: no window and no single-instance lock.
	if args := os.Args[1:]; len(args) > 0 && strings.HasPrefix(args[0], "--") {
		switch args[0] {
		case "--version":
			fmt.Printf("sp2p-desktop %s (core %s)\n", version, appcore.CoreVersion())
			return 0
		case "--selftest":
			return selftest.Main(args[1:], version, os.Stdout, os.Stderr)
		}
	}

	rep := newReporter()
	rep.write(service.ReportEvent{Event: "start", Version: version, ArgCount: len(os.Args) - 1})

	var (
		app     *application.App
		win     *application.WebviewWindow
		started atomic.Bool
	)
	keepAwake := &awakeHolder{}
	svc := service.New(service.Config{
		ServerURL:  os.Getenv("SP2P_SERVER"),
		AppVersion: version,
		Emit: func(ev service.StateEvent) {
			if app != nil {
				app.Event.Emit("sp2p:state", ev)
			}
		},
		Attention: func() {
			if w := win; w != nil && started.Load() {
				// Fire and forget: these run on the main thread, which may
				// be blocked handing us another second-instance message.
				go func() {
					w.UnMinimise()
					w.Show()
					w.Focus()
				}()
			}
		},
		Report:    rep.write,
		KeepAwake: keepAwake.set,
	})

	sub, err := fs.Sub(frontendFS, "frontend/dist")
	if err != nil {
		fmt.Fprintln(os.Stderr, "sp2p-desktop:", err)
		return 1
	}
	upd := newUpdater(svc)
	native := &Native{svc: svc, upd: upd}
	application.RegisterEvent[service.StateEvent]("sp2p:state")
	app = application.New(application.Options{
		Name:        "SP2P",
		Description: "Secure peer-to-peer file transfer",
		LogLevel:    slog.LevelWarn,
		Services: []application.Service{
			application.NewService(svc.UI()),
			application.NewService(native),
		},
		Assets: application.AssetOptions{Handler: application.AssetFileServerFS(sub), Middleware: runtimeGuard},
		Mac:    application.MacOptions{ApplicationShouldTerminateAfterLastWindowClosed: true},
		SingleInstance: &application.SingleInstanceOptions{
			UniqueID: "io.zyno.sp2p",
			ExitCode: 0,
			OnSecondInstanceLaunch: func(d application.SecondInstanceData) {
				if len(d.Args) > 1 {
					svc.HandleArgs(d.Args[1:], d.WorkingDir, service.SrcSecondInstance)
				} else {
					svc.HandleArgs(nil, d.WorkingDir, service.SrcSecondInstance)
				}
			},
		},
		// Every quit path (window close, Cmd-Q, the Windows close button, "Restart
		// to update") ends here, after transfers have been cancelled.
		OnShutdown: func() {
			svc.Shutdown(shutdownGrace)
			keepAwake.set(false)
			applyUpdateOnQuit(upd)
		},
	})
	native.app = app

	bg := application.NewRGB(0xf6, 0xf7, 0xf9) // --paper
	if app.Env.IsDarkMode() {
		bg = application.NewRGB(0x0c, 0x0d, 0x10)
	}
	win = app.Window.NewWithOptions(application.WebviewWindowOptions{
		Name:                       "main",
		Title:                      "SP2P",
		Width:                      880,
		Height:                     640,
		MinWidth:                   640,
		MinHeight:                  520,
		URL:                        "/",
		BackgroundColour:           bg,
		EnableFileDrop:             true,
		DefaultContextMenuDisabled: true,
	})
	win.OnWindowEvent(events.Common.WindowFilesDropped, func(e *application.WindowEvent) {
		if files := e.Context().DroppedFiles(); len(files) > 0 {
			_, _ = svc.SendPaths(files, service.SrcDrop)
		}
	})
	app.Event.OnApplicationEvent(events.Common.ApplicationStarted, func(*application.ApplicationEvent) { started.Store(true) })
	subscribeOSIntents(app, svc)

	cwd, _ := os.Getwd()
	svc.HandleArgs(os.Args[1:], cwd, service.SrcArgv)
	upd.Start()

	if err := app.Run(); err != nil {
		fmt.Fprintln(os.Stderr, "sp2p-desktop:", err)
		return 1
	}
	return 0
}
