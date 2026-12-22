// SPDX-License-Identifier: MIT

package updater

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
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

func macRunner(t *testing.T, c *MacConfig, calls *[]call, id, ver string, codesignErr error, spctlErrs ...error) Runner {
	var spctlErr error
	if len(spctlErrs) > 0 {
		spctlErr = spctlErrs[0]
	}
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
		case strings.HasSuffix(cl.name, "spctl"):
			return nil, spctlErr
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
	if want := filepath.Join(filepath.Dir(c.Bundle), ".SP2P.app.update-0.2.0"); staged != want {
		t.Errorf("staged = %q, want %q", staged, want)
	}
	var order []string
	for _, cl := range *calls {
		order = append(order, filepath.Base(cl.name)+":"+cl.args[0])
	}
	got := strings.Join(order, " ")
	for _, want := range []string{"hdiutil:attach", "codesign:--verify", "plutil:-extract", "ditto:", "spctl:--assess", "hdiutil:detach"} {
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
				if a == `-R=identifier "io.zyno.sp2p" and anchor apple generic and certificate 1[field.1.2.840.113635.100.6.2.6] exists and certificate leaf[field.1.2.840.113635.100.6.1.13] exists and certificate leaf[subject.OU] = "VUDU4KEQ99"` {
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
		"not notarized": {"io.zyno.sp2p", "0.2.0", nil},
	}
	for name, tc := range cases {
		c, calls, _ := macEnv(t)
		var sp error
		if name == "not notarized" {
			sp = errors.New("rejected")
		}
		c.Run = macRunner(t, &c, calls, tc.id, tc.ver, tc.cs, sp)
		if _, err := (MacVerifier{C: c}).Verify(t.Context(), "/tmp/x.dmg", "0.2.0"); err == nil {
			t.Errorf("%s: accepted", name)
		}
		if _, err := os.Stat(c.stagingPath("0.2.0")); err == nil {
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
	staged := c.stagingPath("0.2.0")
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
	if err := swapBundle(c.Bundle, filepath.Join(t.TempDir(), "missing"), ".old", nil, nil); err == nil {
		t.Fatal("want error")
	}
	if data, _ := os.ReadFile(filepath.Join(c.Bundle, "Contents", "marker")); string(data) != "new" {
		t.Errorf("rollback lost the current app: %q", data)
	}
}

func TestMacApplyRefusesBadSignatureAndKeepsApp(t *testing.T) {
	c, _, _ := macEnv(t)
	staged := c.stagingPath("0.2.0")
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
	if runtime.GOOS == "windows" {
		t.Skip("macOS bundle paths")
	}
	if got := BundleFromExecutable("/Applications/SP2P.app/Contents/MacOS/sp2p-desktop"); got != "/Applications/SP2P.app" {
		t.Errorf("got %q", got)
	}
	if got := BundleFromExecutable("/usr/local/bin/sp2p-desktop"); got != "" {
		t.Errorf("got %q", got)
	}
}

func winReport(mod func(r map[string]any)) []byte {
	r := map[string]any{
		"status": "Valid", "cn": "Signal24 LLC", "o": []string{"Signal24 LLC"},
		"ekus":    []string{"1.3.6.1.4.1.311.97.1.0", "1.3.6.1.5.5.7.3.3", WindowsSignerEKU},
		"root":    "f40042e2e5f7e8ef8189fed15519aece42c3bfa2", // case-insensitive
		"version": "0.2.0",
	}
	if mod != nil {
		mod(r)
	}
	b, _ := json.Marshal(r)
	return append([]byte("\xef\xbb\xbf"), append(b, '\r', '\n')...)
}

func TestWindowsVerifier(t *testing.T) {
	cases := []struct {
		name string
		mod  func(map[string]any)
		ok   bool
	}{
		{"good", nil, true},
		{"single O as scalar", func(r map[string]any) { r["o"] = "Signal24 LLC" }, true},
		{"not valid", func(r map[string]any) { r["status"] = "NotSigned" }, false},
		{"hash mismatch", func(r map[string]any) { r["status"] = "HashMismatch" }, false},
		{"CN lookalike", func(r map[string]any) { r["cn"] = "Signal24 Labs LLC" }, false},
		{"CN other", func(r map[string]any) { r["cn"] = "Not Signal24 Inc" }, false},
		{"CN substring", func(r map[string]any) { r["cn"] = "Signal24 LLC Evil" }, false},
		{"O other", func(r map[string]any) { r["o"] = []string{"Signal24 Labs LLC"} }, false},
		{"O extra", func(r map[string]any) { r["o"] = []string{"Signal24 LLC", "Evil"} }, false},
		{"O missing", func(r map[string]any) { r["o"] = []string{} }, false},
		{"missing EKU", func(r map[string]any) { r["ekus"] = []string{"1.3.6.1.4.1.311.97.1.0"} }, false},
		{"other durable EKU", func(r map[string]any) {
			r["ekus"] = []string{"1.3.6.1.4.1.311.97.1.0", "1.3.6.1.4.1.311.97.999.1"}
		}, false},
		{"wrong root", func(r map[string]any) { r["root"] = "0000000000000000000000000000000000000000" }, false},
		{"no root", func(r map[string]any) { r["root"] = "" }, false},
		{"wrong version", func(r map[string]any) { r["version"] = "0.1.0" }, false},
	}
	for _, tc := range cases {
		var calls []call
		c := WindowsConfig{
			Getenv: func(k string) string { return map[string]string{"SystemRoot": `C:\Windows`}[k] },
			Run:    script(&calls, func(call) ([]byte, error) { return winReport(tc.mod), nil }),
		}
		_, err := WindowsVerifier{C: c}.Verify(t.Context(), `C:\x y\a"; calc.exe; "b.exe`, "0.2.0")
		if (err == nil) != tc.ok {
			t.Errorf("%s: err = %v", tc.name, err)
		}
		// The path travels in the environment, never in the script text.
		cl := calls[0]
		wantEnv0 := `PSModulePath=C:\Windows\System32\WindowsPowerShell\v1.0\Modules`
		if len(cl.env) != 2 || cl.env[0] != wantEnv0 || !strings.HasPrefix(cl.env[1], "SP2P_UPDATE_FILE=") || strings.Contains(strings.Join(cl.args, " "), "calc.exe") {
			t.Errorf("%s: unsafe invocation %+v", tc.name, cl)
		}
		if cl.name != `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe` {
			t.Errorf("%s: powershell = %q", tc.name, cl.name)
		}
	}
	for name, out := range map[string]string{"garbage": "status:Valid", "empty": ""} {
		c := WindowsConfig{Run: script(new([]call), func(call) ([]byte, error) { return []byte(out), nil }), Getenv: func(string) string { return "" }}
		if _, err := (WindowsVerifier{C: c}).Verify(t.Context(), "x.exe", "0.2.0"); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	c := WindowsConfig{Run: script(new([]call), func(call) ([]byte, error) { return nil, errors.New("powershell failed") })}
	if _, err := (WindowsVerifier{C: c}).Verify(t.Context(), "x.exe", "0.2.0"); err == nil {
		t.Error("runner error accepted")
	}
}

func TestPowershellPath(t *testing.T) {
	if got := powershell(func(string) string { return "" }); got != "powershell" {
		t.Errorf("fallback = %q", got)
	}
	if got := powershell(func(string) string { return `C:\Windows\` }); got != `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe` {
		t.Errorf("got %q", got)
	}
}

func TestWindowsRelaunchCurrent(t *testing.T) {
	var gotEnv, gotArgs []string
	a := WindowsApplier{C: WindowsConfig{Exe: `C:\app\sp2p-desktop.exe`, PID: 9,
		Getenv: func(string) string { return `C:\Windows` },
		Spawn: func(env []string, name string, args ...string) error {
			gotEnv, gotArgs = env, append([]string{name}, args...)
			return nil
		}}}
	if err := a.RelaunchCurrent(); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(strings.Join(gotEnv, "|"), "SP2P_UPDATE_EXE=") || !strings.Contains(strings.Join(gotArgs, " "), "Start-Process") {
		t.Errorf("env %v args %v", gotEnv, gotArgs)
	}
}

func TestWindowsApplyHelperDoesNotInstallWhileAppRuns(t *testing.T) {
	// The wait must abort the helper (exit) before the installer starts.
	i := strings.Index(psApplyScript, "exit 1")
	j := strings.Index(psApplyScript, "Start-Process -FilePath $env:SP2P_UPDATE_INSTALLER")
	if i < 0 || j < 0 || i > j {
		t.Error("helper does not bail out before running the installer")
	}
	if strings.Contains(psApplyScript, "Wait-Process") {
		t.Error("Wait-Process errors are swallowed; use WaitForExit")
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
	for _, w := range []string{"powershell", "-WindowStyle Hidden", "WaitForExit", "'/S'", "Remove-Item"} {
		if !strings.Contains(args, w) {
			t.Errorf("args missing %q", w)
		}
	}
	if strings.Contains(args, `C:\x\update.exe`) {
		t.Error("installer path interpolated into the script")
	}
}

func TestMacSwapAtomicPath(t *testing.T) {
	if runtime.GOOS != "darwin" {
		t.Skip("renamex_np RENAME_SWAP is macOS-only")
	}
	c, _, _ := macEnv(t)
	staged := c.stagingPath("0.2.0")
	_ = os.MkdirAll(filepath.Join(staged, "Contents"), 0o755)
	_ = os.WriteFile(filepath.Join(staged, "Contents", "marker"), []byte("new"), 0o644)
	var renames int
	c.Rename = func(a, b string) error { renames++; return os.Rename(a, b) }
	if err := swapBundle(c.Bundle, staged, ".old", nil, c.Rename); err != nil {
		t.Fatal(err)
	}
	if renames != 0 {
		t.Errorf("fallback used (%d renames) although swap is available", renames)
	}
	if data, _ := os.ReadFile(filepath.Join(c.Bundle, "Contents", "marker")); string(data) != "new" {
		t.Errorf("marker = %q", data)
	}
	if _, err := os.Stat(staged); err == nil {
		t.Error("old copy left at the staged path")
	}
}

func TestMacSwapFallbackAndRollback(t *testing.T) {
	setup := func() (MacConfig, string) {
		c, _, _ := macEnv(t)
		staged := c.stagingPath("0.2.0")
		_ = os.MkdirAll(filepath.Join(staged, "Contents"), 0o755)
		_ = os.WriteFile(filepath.Join(staged, "Contents", "marker"), []byte("new"), 0o644)
		return c, staged
	}
	for _, errno := range []error{syscall.ENOTSUP, syscall.EINVAL} {
		c, staged := setup()
		swap := func(a, b string) error { return fmt.Errorf("renamex_np: %w", errno) }
		if err := swapBundle(c.Bundle, staged, ".old", swap, nil); err != nil {
			t.Fatalf("%v: %v", errno, err)
		}
		if data, _ := os.ReadFile(filepath.Join(c.Bundle, "Contents", "marker")); string(data) != "new" {
			t.Errorf("%v: marker = %q", errno, data)
		}
	}
	// Other swap errors do not fall back and leave the app alone.
	c, staged := setup()
	var renames int
	err := swapBundle(c.Bundle, staged, ".old", func(a, b string) error { return syscall.EACCES },
		func(a, b string) error { renames++; return os.Rename(a, b) })
	if err == nil || renames != 0 {
		t.Errorf("err %v renames %d", err, renames)
	}
	if data, _ := os.ReadFile(filepath.Join(c.Bundle, "Contents", "marker")); string(data) != "old" {
		t.Error("current app changed")
	}
	// Fallback rollback: the second rename fails, the first is undone.
	c, staged = setup()
	n := 0
	err = swapBundle(c.Bundle, staged, ".old", func(a, b string) error { return syscall.ENOTSUP },
		func(a, b string) error {
			n++
			if n == 2 {
				return errors.New("boom")
			}
			return os.Rename(a, b)
		})
	if err == nil {
		t.Fatal("want error")
	}
	if data, _ := os.ReadFile(filepath.Join(c.Bundle, "Contents", "marker")); string(data) != "old" {
		t.Errorf("rollback lost the current app: %q", data)
	}
}

func TestMacCleanupAndPerVersionStaging(t *testing.T) {
	c, calls, _ := macEnv(t)
	dir := filepath.Dir(c.Bundle)
	for _, n := range []string{".SP2P.app.update-0.1.5", ".SP2P.app.old-9"} {
		_ = os.MkdirAll(filepath.Join(dir, n), 0o755)
	}
	// Verify never glob-deletes other versions' staged copies or backups.
	c.Run = macRunner(t, &c, calls, "io.zyno.sp2p", "0.2.0", nil)
	if _, err := (MacVerifier{C: c}).Verify(t.Context(), "/tmp/x.dmg", "0.2.0"); err != nil {
		t.Fatal(err)
	}
	for _, n := range []string{".SP2P.app.update-0.1.5", ".SP2P.app.old-9", ".SP2P.app.update-0.2.0"} {
		if _, err := os.Stat(filepath.Join(dir, n)); err != nil {
			t.Errorf("%s removed by Verify", n)
		}
	}
	if _, err := (MacVerifier{C: c}).Verify(t.Context(), "/tmp/x.dmg", "../evil"); err == nil {
		t.Error("unsafe version accepted")
	}
	MacApplier{C: c}.Cleanup()
	if m, _ := filepath.Glob(filepath.Join(dir, ".SP2P.app.*")); len(m) != 0 {
		t.Errorf("startup cleanup left %v", m)
	}
	if _, err := os.Stat(c.Bundle); err != nil {
		t.Error("cleanup removed the app")
	}
}

func TestMacVerifyDetachesWhenAttachInterrupted(t *testing.T) {
	c, calls, _ := macEnv(t)
	inner := macRunner(t, &c, calls, "io.zyno.sp2p", "0.2.0", nil)
	ctx, cancel := context.WithCancel(t.Context())
	c.Run = func(rctx context.Context, env []string, name string, args ...string) ([]byte, error) {
		out, err := inner(rctx, env, name, args...)
		if filepath.Base(name) == "hdiutil" && args[0] == "attach" {
			cancel() // shutdown mid-attach: volume mounted, but the call errors
			return out, context.Canceled
		}
		if filepath.Base(name) == "hdiutil" && args[0] == "detach" && rctx.Err() != nil {
			t.Error("detach used the cancelled context")
		}
		return out, err
	}
	if _, err := (MacVerifier{C: c}).Verify(ctx, "/tmp/x.dmg", "0.2.0"); err == nil {
		t.Fatal("want error")
	}
	last := (*calls)[len(*calls)-1]
	if filepath.Base(last.name) != "hdiutil" || last.args[0] != "detach" {
		t.Errorf("not detached: %v", last)
	}
}
