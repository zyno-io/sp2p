// SPDX-License-Identifier: MIT

package updater

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// MacTeamID is the Apple Developer team that signs release builds.
const MacTeamID = "VUDU4KEQ99"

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

func (c *MacConfig) requirement() string {
	return fmt.Sprintf(`anchor apple generic and certificate leaf[subject.OU] = "%s"`, c.team())
}

func (c *MacConfig) stagingPath() string {
	return filepath.Join(filepath.Dir(c.Bundle), fmt.Sprintf(".SP2P.app.update-%d", c.PID))
}

// codesign checks the bundle's signature and that it was signed by our team.
func (c *MacConfig) codesign(ctx context.Context, app string) error {
	_, err := c.run()(ctx, nil, "/usr/bin/codesign", "--verify", "--deep", "--strict", "-R="+c.requirement(), app)
	if err != nil {
		return fmt.Errorf("code signature check: %w", err)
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
	mnt, err := os.MkdirTemp("", "sp2p-update-mnt-")
	if err != nil {
		return "", fmt.Errorf("create mount dir: %w", err)
	}
	defer os.Remove(mnt)

	if _, err := c.run()(ctx, nil, "/usr/bin/hdiutil", "attach", "-nobrowse", "-readonly", "-noautoopen", "-mountrandom", mnt, dmg); err != nil {
		return "", fmt.Errorf("mount update: %w", err)
	}
	// -mountrandom creates the volume's mount point inside mnt.
	entries, _ := os.ReadDir(mnt)
	var mountPoint string
	for _, e := range entries {
		mountPoint = filepath.Join(mnt, e.Name())
		break
	}
	if mountPoint == "" {
		return "", errors.New("mount update: no mount point")
	}
	defer func() {
		// A fresh context: the caller's may already be cancelled.
		if _, err := c.run()(context.Background(), nil, "/usr/bin/hdiutil", "detach", mountPoint); err != nil {
			_, _ = c.run()(context.Background(), nil, "/usr/bin/hdiutil", "detach", "-force", mountPoint)
		}
	}()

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

	c.cleanStaging()
	staged := c.stagingPath()
	if _, err := c.run()(ctx, nil, "/usr/bin/ditto", app, staged); err != nil {
		_ = os.RemoveAll(staged)
		return "", fmt.Errorf("stage update: %w", err)
	}
	if err := c.codesign(ctx, staged); err != nil {
		_ = os.RemoveAll(staged)
		return "", fmt.Errorf("staged copy: %w", err)
	}
	return staged, nil
}

// cleanStaging removes staging and backup bundles left by earlier runs.
func (c *MacConfig) cleanStaging() {
	dir := filepath.Dir(c.Bundle)
	for _, pat := range []string{".SP2P.app.update-*", ".SP2P.app.old-*"} {
		matches, _ := filepath.Glob(filepath.Join(dir, pat))
		for _, m := range matches {
			_ = os.RemoveAll(m)
		}
	}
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

// Apply implements Applier: re-verify the staged copy, rename the current
// bundle aside, rename the staged one into place (rolling back on error), and
// delete the old one. With relaunch, a detached helper starts the new app once
// this process has exited (the single-instance lock would otherwise swallow it).
func (a MacApplier) Apply(staged string, relaunch bool) error {
	c := &a.C
	if err := c.codesign(context.Background(), staged); err != nil {
		return err
	}
	if err := swapBundle(c.Bundle, staged, fmt.Sprintf(".SP2P.app.old-%d", c.PID)); err != nil {
		return err
	}
	if relaunch {
		spawn := c.Spawn
		if spawn == nil {
			spawn = spawnDetached
		}
		const script = `i=0; while kill -0 "$1" 2>/dev/null && [ "$i" -lt 100 ]; do sleep 0.1; i=$((i+1)); done; exec /usr/bin/open -n "$2"`
		if err := spawn("/bin/sh", "-c", script, "sh", fmt.Sprint(c.PID), c.Bundle); err != nil {
			return fmt.Errorf("relaunch: %w", err)
		}
	}
	return nil
}

// Discard implements Applier.
func (a MacApplier) Discard(staged string) { _ = os.RemoveAll(staged) }

// swapBundle replaces current with staged. oldName is the temp name (beside
// current) the old bundle is parked under.
func swapBundle(current, staged, oldName string) error {
	old := filepath.Join(filepath.Dir(current), oldName)
	_ = os.RemoveAll(old)
	if err := os.Rename(current, old); err != nil {
		return fmt.Errorf("move current app aside: %w", err)
	}
	if err := os.Rename(staged, current); err != nil {
		if rerr := os.Rename(old, current); rerr != nil {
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
