// SPDX-License-Identifier: MIT

// Package selftest runs real transfers through the desktop service, in the
// shipped binary, against an external sp2p server (and optionally the sp2p CLI
// as the other side). CI runs it on the packaged app, so a green run proves
// the in-process appcore, the service layer and the platform helpers work on
// that OS. It never starts a server of its own.
package selftest

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/zyno-io/sp2p/appcore"
)

// Options configure a run.
type Options struct {
	Server  string
	Peer    string // path to the sp2p CLI; "" skips the CLI cases
	Report  string // JSON report path; "" = none
	Size    int64
	Timeout time.Duration
	Version string // the app version, for the report
}

// CaseResult is one line of the report.
type CaseResult struct {
	Name      string `json:"name"`
	OK        bool   `json:"ok"`
	Ms        int64  `json:"ms"`
	Bytes     int64  `json:"bytes"`
	Method    string `json:"method"`
	Relayed   bool   `json:"relayed"`
	ErrorCode string `json:"errorCode"`
	Error     string `json:"error,omitempty"`
	Skipped   bool   `json:"skipped,omitempty"`
}

// Report is the JSON report. It carries no secrets: no codes, URLs or paths.
type Report struct {
	Version     string       `json:"version"`
	CoreVersion string       `json:"coreVersion"`
	OS          string       `json:"os"`
	Arch        string       `json:"arch"`
	Cases       []CaseResult `json:"cases"`
}

// ParseFlags parses the arguments after --selftest.
func ParseFlags(args []string, errOut io.Writer) (Options, error) {
	fs := flag.NewFlagSet("selftest", flag.ContinueOnError)
	fs.SetOutput(errOut)
	var o Options
	var size string
	fs.StringVar(&o.Server, "server", "", "sp2p server URL (required)")
	fs.StringVar(&o.Peer, "peer", "", "path to the sp2p CLI, enables the app-cli and cli-app cases")
	fs.StringVar(&o.Report, "report", "", "write a JSON report to this file")
	fs.StringVar(&size, "size", "8MiB", "size of the test file")
	fs.DurationVar(&o.Timeout, "timeout", 5*time.Minute, "overall timeout")
	if err := fs.Parse(args); err != nil {
		return o, err
	}
	if fs.NArg() != 0 {
		return o, fmt.Errorf("unexpected argument %q", fs.Arg(0))
	}
	if o.Server == "" {
		return o, fmt.Errorf("--server is required")
	}
	if !strings.HasPrefix(o.Server, "http://") && !strings.HasPrefix(o.Server, "https://") {
		return o, fmt.Errorf("--server must start with http:// or https://")
	}
	n, err := ParseSize(size)
	if err != nil {
		return o, err
	}
	o.Size = n
	if o.Timeout <= 0 {
		return o, fmt.Errorf("--timeout must be positive")
	}
	return o, nil
}

// ParseSize parses "8MiB", "512KiB", "1GiB" or a plain byte count.
func ParseSize(s string) (int64, error) {
	s = strings.TrimSpace(s)
	mult := int64(1)
	for suffix, m := range map[string]int64{"KiB": 1 << 10, "MiB": 1 << 20, "GiB": 1 << 30} {
		if strings.HasSuffix(s, suffix) {
			s, mult = strings.TrimSuffix(s, suffix), m
			break
		}
	}
	n, err := strconv.ParseInt(strings.TrimSpace(s), 10, 64)
	if err != nil || n <= 0 {
		return 0, fmt.Errorf("invalid size")
	}
	return n * mult, nil
}

// Main runs the self-test with the arguments after --selftest and returns the
// process exit code (0 = every case passed).
func Main(args []string, version string, stdout, stderr io.Writer) int {
	o, err := ParseFlags(args, stderr)
	if err != nil {
		fmt.Fprintf(stderr, "selftest: %v\n", err)
		return 2
	}
	o.Version = version
	ctx, cancel := context.WithTimeout(context.Background(), o.Timeout)
	defer cancel()
	rep := Run(ctx, o)
	printTable(stdout, rep)
	if o.Report != "" {
		if err := writeReport(o.Report, rep); err != nil {
			fmt.Fprintf(stderr, "selftest: writing report: %v\n", err)
			return 2
		}
	}
	for _, c := range rep.Cases {
		if !c.OK && !c.Skipped {
			return 1
		}
	}
	return 0
}

func printTable(w io.Writer, rep Report) {
	fmt.Fprintf(w, "sp2p-desktop %s (core %s) on %s/%s\n", rep.Version, rep.CoreVersion, rep.OS, rep.Arch)
	tw := tabwriter.NewWriter(w, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "CASE\tRESULT\tMS\tBYTES\tMETHOD\tRELAYED\tERROR")
	for _, c := range rep.Cases {
		res := "ok"
		switch {
		case c.Skipped:
			res = "skipped"
		case !c.OK:
			res = "FAIL"
		}
		fmt.Fprintf(tw, "%s\t%s\t%d\t%d\t%s\t%v\t%s\n", c.Name, res, c.Ms, c.Bytes, c.Method, c.Relayed, c.Error)
	}
	tw.Flush()
}

func writeReport(path string, rep Report) error {
	data, err := json.MarshalIndent(rep, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, append(data, '\n'), 0o600)
}

// Run executes the cases and returns the report.
func Run(ctx context.Context, o Options) Report {
	rep := Report{Version: o.Version, CoreVersion: appcore.CoreVersion(), OS: runtime.GOOS, Arch: runtime.GOARCH}
	cases := []struct {
		name      string
		peer      bool
		transport string
		fn        func(context.Context, *rig, Options) (CaseResult, error)
	}{
		{"app-app-file", false, "", caseAppAppFile},
		{"app-app-folder", false, "", caseAppAppFolder},
		{"app-app-tcp", false, "tcp", laneCase("tcp")},
		{"app-app-webrtc", false, "webrtc", laneCase("webrtc")},
		{"app-cli", true, "", caseAppCLI},
		{"cli-app", true, "", caseCLIApp},
		{"cancel", false, "", caseCancel},
	}
	for _, c := range cases {
		if c.peer && o.Peer == "" {
			rep.Cases = append(rep.Cases, CaseResult{Name: c.name, OK: true, Skipped: true, Error: "no --peer"})
			continue
		}
		start := time.Now()
		r, err := newRig(o, c.transport)
		var res CaseResult
		if err == nil {
			res, err = c.fn(ctx, r, o)
			r.close()
		}
		res.Name = c.name
		res.Ms = time.Since(start).Milliseconds()
		if err != nil {
			res.OK = false
			res.Error = redact(err.Error())
			if res.ErrorCode == "" {
				res.ErrorCode = errorCodeOf(err)
			}
		} else {
			res.OK = true
		}
		rep.Cases = append(rep.Cases, res)
	}
	return rep
}

var codeInErrRE = regexp.MustCompile(`code="([a-z_]+)"`)

// errorCodeOf pulls the core error code out of a case error message.
func errorCodeOf(err error) string {
	if m := codeInErrRE.FindStringSubmatch(err.Error()); m != nil {
		return m[1]
	}
	return ""
}
