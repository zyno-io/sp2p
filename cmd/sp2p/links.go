// SPDX-License-Identifier: MIT

package main

import (
	"flag"
	"fmt"
	"net/url"
	"strings"

	"github.com/zyno-io/sp2p/internal/link"
	"github.com/zyno-io/sp2p/internal/safetext"
)

// serverFromBuildDefault is true when neither the config file nor SP2P_SERVER
// chose the server, so only the build default (or -server) is in play.
var serverFromBuildDefault = true

// resolveLinkArg turns a CODE argument that is a full link into the bare code
// and the server that link names. Bare codes pass through untouched. server
// points at the -server flag value; flagSet is the parsed flag set (to see
// whether -server was given explicitly).
func resolveLinkArg(fs *flag.FlagSet, server *string, arg string) (string, error) {
	if !strings.Contains(arg, "://") {
		return arg, nil
	}
	l, err := link.Parse(arg, "")
	if err != nil {
		return "", fmt.Errorf("invalid transfer link: %w", err)
	}
	explicit := !serverFromBuildDefault
	fs.Visit(func(f *flag.Flag) {
		if f.Name == "server" {
			explicit = true
		}
	})
	if explicit && !l.IsDefaultServer(deriveBaseURL(*server)) {
		return "", fmt.Errorf("transfer link is for server %s but the configured server (-server, SP2P_SERVER, or config file) is %s; omit one of them",
			l.Server(), safetext.Sanitize(originOf(*server)))
	}
	*server = l.Server()
	return l.Code(), nil
}

// originOf returns scheme://host[:port] of a server setting for error
// messages (no userinfo or path), so a scheme mismatch is visible.
func originOf(server string) string {
	base := deriveBaseURL(server)
	if u, err := url.Parse(base); err == nil && u.Host != "" && u.Scheme != "" {
		return u.Scheme + "://" + u.Host
	}
	return "an unparsable server setting"
}
