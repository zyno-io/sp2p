// SPDX-License-Identifier: MIT

package updater

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"
)

// MacTeamID is the Apple Developer team that signs release builds.
const MacTeamID = "VUDU4KEQ99"

// MacBundleID is the bundle identifier the update must carry.
const MacBundleID = "io.zyno.sp2p"

const macAppName = "SP2P.app"

// MacConfig configures the macOS verifier and applier.
type MacConfig struct {
	// Bundle is the installed app bundle, e.g. /Applications/SP2P.app.
	Bundle   string
	BundleID string // the running app's CFBundleIdentifier
	TeamID   string // "" = MacTeamID
	Run      Runner // nil = ExecRunner
	PID      int
	// Spawn starts a detached helper (nil = real).
	Spawn func(name string, args ...string) error
	// Swap atomically exchanges two paths (nil = renamex_np RENAME_SWAP);
	// Rename is the plain rename used by the fallback (nil = os.Rename).
	Swap   func(a, b string) error
	Rename func(from, to string) error
}

func (c *MacConfig) run() Runner {
	if c.Run != nil {
		return c.Run
	}
	return ExecRunner
}

func (c *MacConfig) team() string {
	if c.TeamID != "" {
		return c.TeamID
	}
	return MacTeamID
}

// requirement accepts only a Developer ID Application signature from our team
// (not Apple Development, Mac App Store or ad-hoc certificates).
func (c *MacConfig) requirement() string {
	return fmt.Sprintf(`identifier "%s" and anchor apple generic and certificate 1[field.1.2.840.113635.100.6.2.6] exists and certificate leaf[field.1.2.840.113635.100.6.1.13] exists and certificate leaf[subject.OU] = "%s"`, MacBundleID, c.team())
}

func (c *MacConfig) stagingPath(version string) string {
	return filepath.Join(filepath.Dir(c.Bundle), ".SP2P.app.update-"+version)
}

// safeVersion keeps a version usable as part of a file name.
func safeVersion(v string) bool {
	if v == "" || len(v) > 64 {
		return false
	}
	for _, r := range v {
		if !(r >= '0' && r <= '9' || r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r == '.' || r == '-' || r == '+') {
			return false
		}
	}
	return true
}

// codesign checks the bundle's signature against the requirement.
func (c *MacConfig) codesign(ctx context.Context, app string) error {
	_, err := c.run()(ctx, nil, "/usr/bin/codesign", "--verify", "--deep", "--strict", "-R="+c.requirement(), app)
	if err != nil {
		return fmt.Errorf("code signature check: %w", err)
	}
	return nil
}

// assess requires Gatekeeper to accept the app, which means it is notarized.
func (c *MacConfig) assess(ctx context.Context, app string) error {
	if _, err := c.run()(ctx, nil, "/usr/sbin/spctl", "--assess", "--type", "execute", "-vv", app); err != nil {
		return fmt.Errorf("gatekeeper assessment: %w", err)
	}
	return nil
}

func (c *MacConfig) plistValue(ctx context.Context, plist, key string) (string, error) {
	out, err := c.run()(ctx, nil, "/usr/bin/plutil", "-extract", key, "raw", "-o", "-", plist)
	if err != nil {
		return "", fmt.Errorf("read %s: %w", key, err)
	}
	return strings.TrimSpace(string(out)), nil
}

// MacVerifier mounts the DMG, verifies SP2P.app and copies it next to the
// installed bundle.
type MacVerifier struct{ C MacConfig }

// Verify implements Verifier. The staged path is the verified copy.
func (v MacVerifier) Verify(ctx context.Context, dmg, version string) (string, error) {
	c := &v.C
	if !safeVersion(version) {
		return "", fmt.Errorf("unusable version %q", version)
	}
	mnt, err := os.MkdirTemp("", "sp2p-update-mnt-")
	if err != nil {
		return "", fmt.Errorf("create mount dir: %w", err)
	}
	defer os.Remove(mnt)

	_, attachErr := c.run()(ctx, nil, "/usr/bin/hdiutil", "attach", "-nobrowse", "-readonly", "-noautoopen", "-mountrandom", mnt, dmg)
	// -mountrandom creates the volume's mount point inside mnt.
	entries, _ := os.ReadDir(mnt)
	var mountPoint string
	for _, e := range entries {
		mountPoint = filepath.Join(mnt, e.Name())
		break
	}
	if mountPoint != "" {
		// Detach even when the attach was interrupted (shutdown cancels ctx)
		// or a later step fails, using a fresh short context.
		defer func() {
			dctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			if _, err := c.run()(dctx, nil, "/usr/bin/hdiutil", "detach", mountPoint); err != nil {
				fctx, fcancel := context.WithTimeout(context.Background(), 5*time.Second)
				defer fcancel()
				_, _ = c.run()(fctx, nil, "/usr/bin/hdiutil", "detach", "-force", mountPoint)
			}
		}()
	}
	if attachErr != nil {
		return "", fmt.Errorf("mount update: %w", attachErr)
	}
	if mountPoint == "" {
		return "", errors.New("mount update: no mount point")
	}

	app := filepath.Join(mountPoint, macAppName)
	if fi, err := os.Lstat(app); err != nil || !fi.IsDir() {
		return "", fmt.Errorf("%s not found in the update", macAppName)
	}
	if err := c.codesign(ctx, app); err != nil {
		return "", err
	}
	plist := filepath.Join(app, "Contents", "Info.plist")
	id, err := c.plistValue(ctx, plist, "CFBundleIdentifier")
	if err != nil {
		return "", err
	}
	if id != c.BundleID {
		return "", fmt.Errorf("bundle ID %q is not %q", id, c.BundleID)
	}
	ver, err := c.plistValue(ctx, plist, "CFBundleShortVersionString")
	if err != nil {
		return "", err
	}
	if ver != version {
		return "", fmt.Errorf("bundle version %q is not %q", ver, version)
	}

	staged := c.stagingPath(version)
	_ = os.RemoveAll(staged) // only this version's own leftover
	if _, err := c.run()(ctx, nil, "/usr/bin/ditto", app, staged); err != nil {
		_ = os.RemoveAll(staged)
		return "", fmt.Errorf("stage update: %w", err)
	}
	if err := c.codesign(ctx, staged); err != nil {
		_ = os.RemoveAll(staged)
		return "", fmt.Errorf("staged copy: %w", err)
	}
	if err := c.assess(ctx, staged); err != nil {
		_ = os.RemoveAll(staged)
		return "", err
	}
	return staged, nil
}

// MacApplier swaps the staged bundle into place.
type MacApplier struct{ C MacConfig }

// CanApply implements Applier.
func (a MacApplier) CanApply() error {
	b := a.C.Bundle
	if b == "" || !strings.HasSuffix(b, ".app") {
		return errors.New("not running from an app bundle")
	}
	if strings.Contains(b, "/AppTranslocation/") || strings.HasPrefix(b, "/Volumes/") {
		return errors.New("running from a translocated or mounted location")
	}
	dir := filepath.Dir(b)
	f, err := os.CreateTemp(dir, ".sp2p-write-test-")
	if err != nil {
		return fmt.Errorf("install location is not writable: %w", err)
	}
	name := f.Name()
	_ = f.Close()
	_ = os.Remove(name)
	return nil
}

// Cleanup implements Applier: remove staging and backup bundles left by an
// earlier run. Only called before the update loop starts.
func (a MacApplier) Cleanup() {
	if a.C.Bundle == "" {
		return
	}
	dir := filepath.Dir(a.C.Bundle)
	for _, pat := range []string{".SP2P.app.update-*", ".SP2P.app.old-*"} {
		matches, _ := filepath.Glob(filepath.Join(dir, pat))
		for _, m := range matches {
			_ = os.RemoveAll(m)
		}
	}
}

// Apply implements Applier: re-verify the staged copy, atomically swap it
// with the current bundle (falling back to two renames with rollback), and
// delete the old one. With relaunch, a detached helper starts the new app once
// this process has exited (the single-instance lock would otherwise swallow it).
func (a MacApplier) Apply(staged string, relaunch bool) error {
	c := &a.C
	if err := c.codesign(context.Background(), staged); err != nil {
		return err
	}
	if err := swapBundle(c.Bundle, staged, fmt.Sprintf(".SP2P.app.old-%d", c.PID), c.Swap, c.Rename); err != nil {
		return err
	}
	if relaunch {
		return c.relaunchHelper()
	}
	return nil
}

// RelaunchCurrent implements Applier.
func (a MacApplier) RelaunchCurrent() error { return a.C.relaunchHelper() }

func (c *MacConfig) relaunchHelper() error {
	spawn := c.Spawn
	if spawn == nil {
		spawn = spawnDetached
	}
	const script = `i=0; while kill -0 "$1" 2>/dev/null && [ "$i" -lt 100 ]; do sleep 0.1; i=$((i+1)); done; exec /usr/bin/open -n "$2"`
	if err := spawn("/bin/sh", "-c", script, "sh", fmt.Sprint(c.PID), c.Bundle); err != nil {
		return fmt.Errorf("relaunch: %w", err)
	}
	return nil
}

// Discard implements Applier.
func (a MacApplier) Discard(staged string) { _ = os.RemoveAll(staged) }

// swapBundle replaces current with staged. It first tries an atomic exchange;
// after it the old bundle sits at the staged path and is removed. Only when
// the filesystem does not support the exchange (ENOTSUP/EINVAL) does it fall
// back to parking the old bundle as oldName beside current and renaming the
// staged one into place, rolling back on error.
func swapBundle(current, staged, oldName string, swap, rename func(a, b string) error) error {
	if swap == nil {
		swap = renameSwap
	}
	if rename == nil {
		rename = os.Rename
	}
	err := swap(staged, current)
	if err == nil {
		_ = os.RemoveAll(staged)
		return nil
	}
	if !errors.Is(err, syscall.ENOTSUP) && !errors.Is(err, syscall.EINVAL) {
		return fmt.Errorf("swap in new app: %w", err)
	}
	old := filepath.Join(filepath.Dir(current), oldName)
	_ = os.RemoveAll(old)
	if err := rename(current, old); err != nil {
		return fmt.Errorf("move current app aside: %w", err)
	}
	if err := rename(staged, current); err != nil {
		if rerr := rename(old, current); rerr != nil {
			return fmt.Errorf("install new app: %w (rollback failed: %v)", err, rerr)
		}
		return fmt.Errorf("install new app: %w", err)
	}
	_ = os.RemoveAll(old)
	return nil
}

// BundleFromExecutable maps .../SP2P.app/Contents/MacOS/<exe> to the bundle.
func BundleFromExecutable(exe string) string {
	dir := filepath.Dir(exe) // .../Contents/MacOS
	if filepath.Base(dir) != "MacOS" {
		return ""
	}
	contents := filepath.Dir(dir)
	if filepath.Base(contents) != "Contents" {
		return ""
	}
	return filepath.Dir(contents)
}
