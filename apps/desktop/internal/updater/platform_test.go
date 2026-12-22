// SPDX-License-Identifier: MIT

package updater

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

type call struct {
	env  []string
	name string
	args []string
}

// script returns a Runner that records calls and answers from fn.
func script(calls *[]call, fn func(c call) ([]byte, error)) Runner {
	return func(_ context.Context, env []string, name string, args ...string) ([]byte, error) {
		c := call{env, name, args}
		*calls = append(*calls, c)
		return fn(c)
	}
}

func macEnv(t *testing.T) (MacConfig, *[]call, string) {
	t.Helper()
	root := t.TempDir()
	bundle := filepath.Join(root, "Applications", "SP2P.app")
	if err := os.MkdirAll(filepath.Join(bundle, "Contents"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(bundle, "Contents", "marker"), []byte("old"), 0o644); err != nil {
		t.Fatal(err)
	}
	return MacConfig{Bundle: bundle, BundleID: "io.zyno.sp2p", PID: 4242}, &[]call{}, root
}

func macRunner(t *testing.T, c *MacConfig, calls *[]call, id, ver string, codesignErr error) Runner {
	return script(calls, func(cl call) ([]byte, error) {
		switch {
		case strings.HasSuffix(cl.name, "hdiutil") && cl.args[0] == "attach":
			// -mountrandom <dir> <dmg>: create the volume dir inside <dir>.
			mnt := cl.args[5]
			app := filepath.Join(mnt, "vol", "SP2P.app", "Contents")
			if err := os.MkdirAll(app, 0o755); err != nil {
				t.Fatal(err)
			}
			return nil, nil
		case strings.HasSuffix(cl.name, "plutil"):
			if cl.args[1] == "CFBundleIdentifier" {
				return []byte(id + "\n"), nil
			}
			return []byte(ver + "\n"), nil
		case strings.HasSuffix(cl.name, "codesign"):
			return nil, codesignErr
		case strings.HasSuffix(cl.name, "ditto"):
			return nil, os.MkdirAll(filepath.Join(cl.args[1], "Contents"), 0o755)
		}
		return nil, nil
	})
}

func TestMacVerifierSequence(t *testing.T) {
	c, calls, _ := macEnv(t)
	c.Run = macRunner(t, &c, calls, "io.zyno.sp2p", "0.2.0", nil)
	staged, err := MacVerifier{C: c}.Verify(t.Context(), "/tmp/x.dmg", "0.2.0")
	if err != nil {
		t.Fatal(err)
	}
	if want := filepath.Join(filepath.Dir(c.Bundle), ".SP2P.app.update-4242"); staged != want {
		t.Errorf("staged = %q, want %q", staged, want)
	}
	var order []string
	for _, cl := range *calls {
		order = append(order, filepath.Base(cl.name)+":"+cl.args[0])
	}
	got := strings.Join(order, " ")
	for _, want := range []string{"hdiutil:attach", "codesign:--verify", "plutil:-extract", "ditto:", "hdiutil:detach"} {
		if !strings.Contains(got, want) {
			t.Errorf("missing %q in %s", want, got)
		}
	}
	first := (*calls)[0]
	if strings.Join(first.args[:5], " ") != "attach -nobrowse -readonly -noautoopen -mountrandom" {
		t.Errorf("attach args = %v", first.args)
	}
	// The requirement is passed as a single -R= argument.
	var found bool
	for _, cl := range *calls {
		if filepath.Base(cl.name) == "codesign" {
			for _, a := range cl.args {
				if a == `-R=anchor apple generic and certificate leaf[subject.OU] = "VUDU4KEQ99"` {
					found = true
				}
			}
		}
	}
	if !found {
		t.Error("codesign requirement missing")
	}
	// codesign ran on the DMG's app and again on the staged copy.
	var n int
	for _, cl := range *calls {
		if filepath.Base(cl.name) == "codesign" {
			n++
		}
	}
	if n != 2 {
		t.Errorf("codesign calls = %d, want 2", n)
	}
}

func TestMacVerifierRejects(t *testing.T) {
	cases := map[string]struct {
		id, ver string
		cs      error
	}{
		"bad signature": {"io.zyno.sp2p", "0.2.0", errors.New("not signed")},
		"wrong id":      {"com.evil.app", "0.2.0", nil},
		"wrong version": {"io.zyno.sp2p", "0.1.9", nil},
	}
	for name, tc := range cases {
		c, calls, _ := macEnv(t)
		c.Run = macRunner(t, &c, calls, tc.id, tc.ver, tc.cs)
		if _, err := (MacVerifier{C: c}).Verify(t.Context(), "/tmp/x.dmg", "0.2.0"); err == nil {
			t.Errorf("%s: accepted", name)
		}
		if _, err := os.Stat(c.stagingPath()); err == nil {
			t.Errorf("%s: staged copy left behind", name)
		}
		last := (*calls)[len(*calls)-1]
		if filepath.Base(last.name) != "hdiutil" || last.args[0] != "detach" {
			t.Errorf("%s: volume not detached (last call %v)", name, last)
		}
	}
}

func TestMacSwapAndRollback(t *testing.T) {
	c, _, _ := macEnv(t)
	staged := c.stagingPath()
	if err := os.MkdirAll(filepath.Join(staged, "Contents"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(staged, "Contents", "marker"), []byte("new"), 0o644); err != nil {
		t.Fatal(err)
	}
	var calls []call
	c.Run = script(&calls, func(call) ([]byte, error) { return nil, nil })
	var spawned []string
	c.Spawn = func(name string, args ...string) error { spawned = append(append(spawned, name), args...); return nil }
	if err := (MacApplier{C: c}).Apply(staged, true); err != nil {
		t.Fatal(err)
	}
	data, _ := os.ReadFile(filepath.Join(c.Bundle, "Contents", "marker"))
	if string(data) != "new" {
		t.Errorf("marker = %q", data)
	}
	if _, err := os.Stat(staged); err == nil {
		t.Error("staging dir remains")
	}
	if m, _ := filepath.Glob(filepath.Join(filepath.Dir(c.Bundle), ".SP2P.app.*")); len(m) != 0 {
		t.Errorf("leftovers: %v", m)
	}
	if len(spawned) == 0 || spawned[0] != "/bin/sh" || spawned[len(spawned)-1] != c.Bundle {
		t.Errorf("relaunch helper = %v", spawned)
	}

	// Rollback: the staged bundle is missing, so the second rename fails.
	if err := swapBundle(c.Bundle, filepath.Join(t.TempDir(), "missing"), ".old"); err == nil {
		t.Fatal("want error")
	}
	if data, _ := os.ReadFile(filepath.Join(c.Bundle, "Contents", "marker")); string(data) != "new" {
		t.Errorf("rollback lost the current app: %q", data)
	}
}

func TestMacApplyRefusesBadSignatureAndKeepsApp(t *testing.T) {
	c, _, _ := macEnv(t)
	staged := c.stagingPath()
	_ = os.MkdirAll(staged, 0o755)
	var calls []call
	c.Run = script(&calls, func(call) ([]byte, error) { return nil, errors.New("tampered") })
	if err := (MacApplier{C: c}).Apply(staged, false); err == nil {
		t.Fatal("want error")
	}
	if data, _ := os.ReadFile(filepath.Join(c.Bundle, "Contents", "marker")); string(data) != "old" {
		t.Error("current app changed")
	}
}

func TestMacCanApply(t *testing.T) {
	c, _, _ := macEnv(t)
	if err := (MacApplier{C: c}).CanApply(); err != nil {
		t.Errorf("writable install: %v", err)
	}
	for _, b := range []string{
		"/private/var/folders/x/AppTranslocation/ABC/d/SP2P.app",
		"/Volumes/SP2P/SP2P.app",
		"",
		"/Applications/NotAnApp",
	} {
		if err := (MacApplier{C: MacConfig{Bundle: b}}).CanApply(); err == nil {
			t.Errorf("%q should not self-update", b)
		}
	}
	if err := (MacApplier{C: MacConfig{Bundle: "/nonexistent-dir-xyz/SP2P.app"}}).CanApply(); err == nil {
		t.Error("unwritable dir accepted")
	}
}

func TestBundleFromExecutable(t *testing.T) {
	if got := BundleFromExecutable("/Applications/SP2P.app/Contents/MacOS/sp2p-desktop"); got != "/Applications/SP2P.app" {
		t.Errorf("got %q", got)
	}
	if got := BundleFromExecutable("/usr/local/bin/sp2p-desktop"); got != "" {
		t.Errorf("got %q", got)
	}
}

func winOutput(status, subject, ver string) []byte {
	return []byte("status:" + status + "\r\nsubject:" + subject + "\r\nversion:" + ver + "\r\n")
}

func TestWindowsVerifier(t *testing.T) {
	good := `CN=Signal24 Inc, O=Signal24 Inc, L=X, S=Y, C=US`
	cases := []struct {
		name, status, subject, ver string
		ok                         bool
	}{
		{"valid", "Valid", good, "0.2.0", true},
		{"cn only", "Valid", `CN=Signal24, C=US`, "0.2.0", true},
		{"quoted comma", "Valid", `O="Signal24, LLC", C=US`, "0.2.0", true},
		{"not valid", "NotSigned", good, "0.2.0", false},
		{"hash mismatch", "HashMismatch", good, "0.2.0", false},
		{"other signer", "Valid", `CN=Evil Corp, O=Evil`, "0.2.0", false},
		{"signer in other field", "Valid", `CN=Evil, OU=Signal24`, "0.2.0", false},
		{"wrong version", "Valid", good, "0.1.0", false},
	}
	for _, tc := range cases {
		var calls []call
		c := WindowsConfig{Run: script(&calls, func(call) ([]byte, error) { return winOutput(tc.status, tc.subject, tc.ver), nil })}
		_, err := WindowsVerifier{C: c}.Verify(t.Context(), `C:\x y\a"; calc.exe; "b.exe`, "0.2.0")
		if (err == nil) != tc.ok {
			t.Errorf("%s: err = %v", tc.name, err)
		}
		// The path travels in the environment, never in the script text.
		cl := calls[0]
		if len(cl.env) != 1 || !strings.HasPrefix(cl.env[0], "SP2P_UPDATE_FILE=") || strings.Contains(strings.Join(cl.args, " "), "calc.exe") {
			t.Errorf("%s: unsafe invocation %+v", tc.name, cl)
		}
	}
	c := WindowsConfig{Run: script(new([]call), func(call) ([]byte, error) { return nil, errors.New("powershell failed") })}
	if _, err := (WindowsVerifier{C: c}).Verify(t.Context(), "x.exe", "0.2.0"); err == nil {
		t.Error("runner error accepted")
	}
}

func TestWindowsApplier(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "Programs", "SP2P")
	a := WindowsApplier{C: WindowsConfig{Exe: filepath.Join(dir, "sp2p-desktop.exe"), InstallDir: strings.ToUpper(dir), PID: 77}}
	if err := a.CanApply(); err != nil {
		t.Errorf("per-user install: %v", err)
	}
	if err := (WindowsApplier{C: WindowsConfig{Exe: filepath.Join(t.TempDir(), "sp2p-desktop.exe"), InstallDir: dir}}).CanApply(); err == nil {
		t.Error("portable copy should not self-update")
	}
	var gotEnv, gotArgs []string
	a.C.Spawn = func(env []string, name string, args ...string) error {
		gotEnv, gotArgs = env, append([]string{name}, args...)
		return nil
	}
	if err := a.Apply(`C:\x\update.exe`, true); err != nil {
		t.Fatal(err)
	}
	env := strings.Join(gotEnv, "|")
	for _, w := range []string{"SP2P_UPDATE_PID=77", `SP2P_UPDATE_INSTALLER=C:\x\update.exe`, "SP2P_UPDATE_RELAUNCH=1", "sp2p-desktop.exe"} {
		if !strings.Contains(env, w) {
			t.Errorf("env missing %q: %s", w, env)
		}
	}
	args := strings.Join(gotArgs, " ")
	for _, w := range []string{"powershell", "-WindowStyle Hidden", "Wait-Process", "'/S'", "Remove-Item"} {
		if !strings.Contains(args, w) {
			t.Errorf("args missing %q", w)
		}
	}
	if strings.Contains(args, `C:\x\update.exe`) {
		t.Error("installer path interpolated into the script")
	}
}
