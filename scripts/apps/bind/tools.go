// SPDX-License-Identifier: MIT

// Package bind exists only to pin the gomobile tooling and the module graph
// for scripts/apps/build-*.sh. It is a separate module so the CLI and server
// go.mod never depends on golang.org/x/mobile.
package bind

import (
	_ "github.com/zyno-io/sp2p/appcore"
	_ "golang.org/x/mobile/bind"
)
