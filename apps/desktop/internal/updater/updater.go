// SPDX-License-Identifier: MIT

// Package updater checks the default server for a newer desktop release,
// downloads and verifies it in the background, and applies it when the app
// quits or the user clicks "Restart to update".
//
// Trust model: the server's answer (version, URL, SHA-256) only decides what
// to download. Nothing is applied until the platform Verifier has checked the
// download's code signature (Developer ID on macOS, Authenticode on Windows)
// and that it is the expected version. A compromised server can at worst make
// the app download something it then refuses to install.
package updater

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/zyno-io/sp2p/appcore"
)

// Defaults.
const (
	CheckInterval = 6 * time.Hour
	InitialDelay  = 5 * time.Second
	MaxDownload   = 300 << 20
	checkTimeout  = 15 * time.Second
	downloadLimit = 30 * time.Minute
	maxInfoSize   = 16 << 10
	minBackoff    = 5 * time.Minute

	// EnvDisable turns the updater off when set to "1".
	EnvDisable = "SP2P_DESKTOP_NO_UPDATE"
)

// Info is the server's answer for one OS.
type Info struct {
	Version string `json:"version"`
	URL     string `json:"url"`
	SHA256  string `json:"sha256"`
}

// Verifier checks a downloaded installer before anything is applied and
// returns the staged payload for the Applier (a path). On error it must clean
// up anything it created.
type Verifier interface {
	Verify(ctx context.Context, file, version string) (staged string, err error)
}

// Applier installs a staged update. Apply may start a helper that finishes
// after this process exits; the caller quits right after.
type Applier interface {
	// CanApply reports why this install cannot update itself ("" = it can).
	// When it cannot, the updater never downloads and the UI falls back to
	// opening the download in the browser.
	CanApply() error
	Apply(staged string, relaunch bool) error
	// RelaunchCurrent starts the currently installed app again once this
	// process has exited. It is the fallback when Apply fails during a
	// requested restart.
	RelaunchCurrent() error
	// Discard removes a staged payload that will not be applied.
	Discard(staged string)
	// Cleanup removes leftovers of earlier runs. It runs once at startup,
	// before the check loop, and never while an update is being staged.
	Cleanup()
}

// Status is what the UI shows.
type Status struct {
	Available string // newest known version newer than the running one, or ""
	Ready     string // version downloaded, verified and ready to apply, or ""
	Error     string // a short message when the newest version failed to verify, or ""
}

// Config configures an Updater.
type Config struct {
	Server   string // default server base URL
	Version  string // running app version
	GOOS     string
	StateDir string // holds update.json and updates/
	Verifier Verifier
	Applier  Applier
	// OnChange is called (outside the updater's lock) when Status changes.
	OnChange func(Status)

	// Overrides, mainly for tests; zero values use the defaults above.
	Client       *http.Client
	Now          func() time.Time
	Interval     time.Duration
	InitialDelay time.Duration
	MaxSize      int64
	StopWait     time.Duration // bound for Stop/ApplyReady waits (default 10s)
	AllowHTTP    bool          // accept http:// download URLs (tests)
	Env          func(string) string
}

type cacheFile struct {
	Server string `json:"server"`
	// AppVersion is the version that made the check. A different running
	// version (an update or a reinstall) ignores the cache and checks again.
	AppVersion string    `json:"appVersion"`
	CheckedAt  time.Time `json:"checkedAt"`
	Result     *Info     `json:"result"` // nil: the server had no release for this OS
}

// Updater is the background update checker. Safe for concurrent use.
type Updater struct {
	cfg      Config
	disabled bool

	mu       sync.Mutex
	status   Status
	staged   string // staged payload for status.Ready
	failed   string // version that failed verification in this process
	failures int
	relaunch bool
	applied  bool

	// op serializes the fetch/verify/stage sequence and ApplyReady: a
	// one-slot semaphore so ApplyReady can give up after a bounded wait.
	op       chan struct{}
	ctx      context.Context // cancelled by Stop
	cancel   context.CancelFunc
	lifeMu   sync.Mutex // guards Start vs Stop around wg
	wg       sync.WaitGroup
	stopOnce sync.Once
}

// New returns an Updater. It is disabled (never touches the network) for dev
// builds, when SP2P_DESKTOP_NO_UPDATE=1, and when the OS is unsupported.
func New(cfg Config) *Updater {
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	if cfg.Interval <= 0 {
		cfg.Interval = CheckInterval
	}
	if cfg.InitialDelay <= 0 {
		cfg.InitialDelay = InitialDelay
	}
	if cfg.MaxSize <= 0 {
		cfg.MaxSize = MaxDownload
	}
	if cfg.Client == nil {
		cfg.Client = &http.Client{}
	}
	if cfg.Env == nil {
		cfg.Env = os.Getenv
	}
	if cfg.StopWait <= 0 {
		cfg.StopWait = 10 * time.Second
	}
	u := &Updater{cfg: cfg, op: make(chan struct{}, 1)}
	u.ctx, u.cancel = context.WithCancel(context.Background())
	switch {
	case cfg.Env(EnvDisable) == "1":
		u.disabled = true
	case !appcore.IsNewerVersion("0.0.0", cfg.Version): // "dev", "" or unparsable
		u.disabled = true
	case cfg.Server == "" || cfg.StateDir == "" || cfg.Verifier == nil || cfg.Applier == nil:
		u.disabled = true
	case cfg.GOOS != "darwin" && cfg.GOOS != "windows":
		u.disabled = true
	}
	return u
}

// Disabled reports whether the updater never checks or applies.
func (u *Updater) Disabled() bool { return u.disabled }

// Status returns the current status.
func (u *Updater) Status() Status {
	u.mu.Lock()
	defer u.mu.Unlock()
	return u.status
}

// Ready reports whether a verified update is staged.
func (u *Updater) Ready() bool {
	u.mu.Lock()
	defer u.mu.Unlock()
	return u.status.Ready != ""
}

// Start removes leftovers of earlier runs, then runs the check loop in the
// background until Stop.
func (u *Updater) Start() {
	if u.disabled {
		return
	}
	u.lifeMu.Lock()
	defer u.lifeMu.Unlock()
	if u.ctx.Err() != nil {
		return
	}
	u.cfg.Applier.Cleanup() // before the loop: nothing is being staged yet
	u.wg.Add(1)
	go func() {
		defer u.wg.Done()
		u.loop()
	}()
}

// Stop cancels any in-flight check and waits (bounded) for the loop to exit.
// Safe to call more than once.
func (u *Updater) Stop() {
	u.lifeMu.Lock()
	u.stopOnce.Do(u.cancel)
	u.lifeMu.Unlock()
	done := make(chan struct{})
	go func() {
		u.wg.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(u.cfg.StopWait):
		slog.Warn("updater: loop did not stop in time")
	}
}

func (u *Updater) loop() {
	delay := u.cfg.InitialDelay
	for {
		t := time.NewTimer(delay)
		select {
		case <-u.ctx.Done():
			t.Stop()
			return
		case <-t.C:
		}
		err := u.Tick(u.ctx)
		delay = u.nextDelay(err)
	}
}

func (u *Updater) nextDelay(err error) time.Duration {
	u.mu.Lock()
	defer u.mu.Unlock()
	if err == nil {
		u.failures = 0
		return u.cfg.Interval
	}
	d := minBackoff << min(u.failures, 6)
	u.failures++
	return min(d, u.cfg.Interval)
}

// Tick runs one check: consult the cache or the server, then download and
// verify a newer release if there is one. A returned error means "retry with
// backoff"; verification failures are reported through Status instead.
func (u *Updater) Tick(ctx context.Context) error {
	if u.disabled {
		return nil
	}
	select {
	case u.op <- struct{}{}:
		defer func() { <-u.op }()
	case <-ctx.Done():
		return ctx.Err()
	case <-u.ctx.Done():
		return nil
	}
	u.mu.Lock()
	done := u.applied
	u.mu.Unlock()
	if done || u.ctx.Err() != nil {
		return nil // stopping or already applying: never stage again
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	defer context.AfterFunc(u.ctx, cancel)() // Stop cancels the in-flight check

	if err := u.cfg.Applier.CanApply(); err != nil {
		// Not self-updatable (translocated, read-only, ...): still tell the
		// UI a version exists so the banner can offer the browser download.
		slog.Debug("updater: cannot self-apply", "reason", err)
		info, ierr := u.latest(ctx)
		if ierr != nil {
			return ierr
		}
		u.setAvailable(info)
		return nil
	}
	info, err := u.latest(ctx)
	if err != nil {
		return err
	}
	if !u.setAvailable(info) {
		u.mu.Lock()
		ready := u.status.Ready
		u.mu.Unlock()
		if ready == "" {
			u.cleanDir(u.updatesDir()) // installers left from older versions
		}
		return nil
	}

	u.mu.Lock()
	skip := u.status.Ready == info.Version || u.failed == info.Version
	u.mu.Unlock()
	if skip {
		return nil
	}
	return u.fetchAndVerify(ctx, info)
}

// setAvailable records info as the newest known version if it is a strict
// upgrade over both the running version and any version already pending. It
// reports whether info is worth installing.
func (u *Updater) setAvailable(info *Info) bool {
	if info == nil || !appcore.IsNewerVersion(u.cfg.Version, info.Version) {
		return false
	}
	u.mu.Lock()
	if u.status.Ready != "" && u.status.Ready != info.Version && !appcore.IsNewerVersion(u.status.Ready, info.Version) {
		u.mu.Unlock()
		return false // never replace a pending update with an older one
	}
	changed := u.status.Available != info.Version
	u.status.Available = info.Version
	st := u.status
	u.mu.Unlock()
	if changed {
		u.notify(st)
	}
	return true
}

func (u *Updater) notify(st Status) {
	if u.cfg.OnChange != nil {
		u.cfg.OnChange(st)
	}
}

// latest returns the server's newest release for this OS, using the cache
// file when it is younger than the check interval (so restarts do not
// re-check). nil, nil means the server has none.
func (u *Updater) latest(ctx context.Context) (*Info, error) {
	c := u.loadCache()
	if c != nil && c.Server == u.cfg.Server && c.AppVersion == u.cfg.Version {
		age := u.cfg.Now().Sub(c.CheckedAt)
		if age >= 0 && age < u.cfg.Interval {
			return c.Result, nil
		}
	}
	info, err := u.fetchInfo(ctx)
	if err != nil {
		return nil, err
	}
	u.saveCache(&cacheFile{Server: u.cfg.Server, AppVersion: u.cfg.Version, CheckedAt: u.cfg.Now(), Result: info})
	return info, nil
}

func (u *Updater) fetchInfo(ctx context.Context) (*Info, error) {
	ctx, cancel := context.WithTimeout(ctx, checkTimeout)
	defer cancel()
	endpoint := strings.TrimRight(u.cfg.Server, "/") + "/api/desktop/update?os=" + url.QueryEscape(u.cfg.GOOS)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, fmt.Errorf("create update check: %w", err)
	}
	req.Header.Set("User-Agent", "sp2p-desktop/"+u.cfg.Version)
	req.Header.Set("Accept", "application/json")
	resp, err := u.cfg.Client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("update check: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound {
		return nil, nil
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("update check: server returned %d", resp.StatusCode)
	}
	var info Info
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxInfoSize)).Decode(&info); err != nil {
		return nil, fmt.Errorf("decode update check: %w", err)
	}
	// The server only offers published, non-prerelease releases: plain X.Y.Z.
	// Anything else (a "-suffix", path separators) is refused before the
	// version is used in a file name.
	if !releaseVersion.MatchString(info.Version) || !appcore.IsNewerVersion("0.0.0", info.Version) || info.URL == "" || !validSHA256(info.SHA256) {
		return nil, errors.New("update check: malformed response")
	}
	info.SHA256 = strings.ToLower(info.SHA256)
	return &info, nil
}

// releaseVersion is the only version shape an update may carry.
var releaseVersion = regexp.MustCompile(`^[0-9]{1,9}\.[0-9]{1,9}\.[0-9]{1,9}$`)

func validSHA256(s string) bool {
	b, err := hex.DecodeString(s)
	return err == nil && len(b) == sha256.Size
}

// ── cache file ───────────────────────────────────────────────────────────

func (u *Updater) cachePath() string  { return filepath.Join(u.cfg.StateDir, "update.json") }
func (u *Updater) updatesDir() string { return filepath.Join(u.cfg.StateDir, "updates") }

func (u *Updater) loadCache() *cacheFile {
	data, err := os.ReadFile(u.cachePath())
	if err != nil {
		return nil
	}
	var c cacheFile
	if json.Unmarshal(data, &c) != nil {
		return nil
	}
	return &c
}

func (u *Updater) saveCache(c *cacheFile) {
	data, err := json.Marshal(c)
	if err != nil {
		return
	}
	if err := os.MkdirAll(u.cfg.StateDir, 0o700); err != nil {
		slog.Debug("updater: cache dir", "error", err)
		return
	}
	tmp := u.cachePath() + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		slog.Debug("updater: write cache", "error", err)
		return
	}
	if err := os.Rename(tmp, u.cachePath()); err != nil {
		_ = os.Remove(tmp)
	}
}

// ── download, verify ─────────────────────────────────────────────────────

var errTooLarge = errors.New("download exceeds the size limit")

// fetchAndVerify makes info the single pending update.
func (u *Updater) fetchAndVerify(ctx context.Context, info *Info) error {
	dir := u.updatesDir()
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("create updates dir: %w", err)
	}
	ext := ".bin"
	switch u.cfg.GOOS {
	case "darwin":
		ext = ".dmg"
	case "windows":
		ext = ".exe"
	}
	final := filepath.Join(dir, "update-"+info.Version+"-"+info.SHA256[:12]+ext)
	if filepath.Dir(final) != filepath.Clean(dir) {
		return fmt.Errorf("update: unsafe download name %q", filepath.Base(final))
	}
	u.mu.Lock()
	ready := u.staged // the Ready payload stays until a newer one is verified
	u.mu.Unlock()
	u.cleanDir(dir, final, ready)

	// A previous run may have left a good download behind.
	reuse := false
	if sum, err := fileSHA256(final); err == nil && sum == info.SHA256 {
		reuse = true
	}
	if !reuse {
		if err := u.download(ctx, info, dir, final); err != nil {
			_ = os.Remove(final)
			if errors.Is(err, errBadChecksum) || errors.Is(err, errTooLarge) {
				u.fail(info.Version, "The update could not be verified.")
				return nil // deterministic: do not hammer the server
			}
			return err
		}
	}

	staged, err := u.cfg.Verifier.Verify(ctx, final, info.Version)
	if err != nil {
		slog.Warn("updater: verification failed", "version", info.Version, "error", err)
		if final != ready {
			_ = os.Remove(final)
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
		u.fail(info.Version, "The update could not be verified.")
		return nil
	}

	u.mu.Lock()
	old := u.staged
	u.staged = staged
	u.status = Status{Available: info.Version, Ready: info.Version}
	st := u.status
	u.mu.Unlock()
	if old != "" && old != staged {
		u.cfg.Applier.Discard(old) // only now that the newer one is Ready
	}
	u.cleanDir(dir, final, staged)
	u.notify(st)
	return nil
}

func (u *Updater) fail(version, msg string) {
	u.mu.Lock()
	u.failed = version
	u.status.Error = msg
	u.status.Available = version
	st := u.status
	u.mu.Unlock()
	u.notify(st)
}

var errBadChecksum = errors.New("checksum mismatch")

func (u *Updater) download(ctx context.Context, info *Info, dir, final string) error {
	pu, err := url.Parse(info.URL)
	if err != nil || (pu.Scheme != "https" && !(u.cfg.AllowHTTP && pu.Scheme == "http")) || pu.Host == "" {
		return fmt.Errorf("%w: refusing download URL", errBadChecksum)
	}
	ctx, cancel := context.WithTimeout(ctx, downloadLimit)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, info.URL, nil)
	if err != nil {
		return fmt.Errorf("create download: %w", err)
	}
	req.Header.Set("User-Agent", "sp2p-desktop/"+u.cfg.Version)
	resp, err := u.cfg.Client.Do(req)
	if err != nil {
		return fmt.Errorf("download update: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("download update: status %d", resp.StatusCode)
	}
	if resp.ContentLength > u.cfg.MaxSize {
		return errTooLarge
	}

	f, err := os.CreateTemp(dir, "download-*.part")
	if err != nil {
		return fmt.Errorf("create download file: %w", err)
	}
	tmp := f.Name()
	defer os.Remove(tmp) // no-op after the rename
	h := sha256.New()
	n, err := io.Copy(io.MultiWriter(f, h), io.LimitReader(resp.Body, u.cfg.MaxSize+1))
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return fmt.Errorf("download update: %w", err)
	}
	if n > u.cfg.MaxSize {
		return errTooLarge
	}
	if hex.EncodeToString(h.Sum(nil)) != info.SHA256 {
		return errBadChecksum
	}
	if err := os.Rename(tmp, final); err != nil {
		return fmt.Errorf("finish download: %w", err)
	}
	return nil
}

func fileSHA256(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// cleanDir removes everything in dir except the keep paths.
func (u *Updater) cleanDir(dir string, keep ...string) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return
	}
	for _, e := range entries {
		if p := filepath.Join(dir, e.Name()); !slices.Contains(keep, p) {
			_ = os.RemoveAll(p)
		}
	}
}

// ── apply ────────────────────────────────────────────────────────────────

// RequestRelaunch makes the next ApplyReady relaunch the app.
func (u *Updater) RequestRelaunch() {
	u.mu.Lock()
	u.relaunch = true
	u.mu.Unlock()
}

// ApplyReady applies the staged update, if any, and relaunches when
// RequestRelaunch was called. The caller must be quitting: on Windows the
// installer starts only after this process exits. It waits (bounded) for an
// in-flight check to finish, so staging and applying never overlap. It is a
// no-op without a ready update and applies at most once. On failure the staged
// payload is discarded; if a relaunch was requested the current app is
// relaunched instead, so the app never just vanishes.
func (u *Updater) ApplyReady() error {
	u.mu.Lock()
	relaunch := u.relaunch
	u.mu.Unlock()

	select {
	case u.op <- struct{}{}:
		defer func() { <-u.op }()
	case <-time.After(u.cfg.StopWait):
		return u.applyFailed("", relaunch, errors.New("an update check is still running"))
	}

	u.mu.Lock()
	if u.applied || u.status.Ready == "" || u.staged == "" {
		u.mu.Unlock()
		return nil
	}
	staged := u.staged
	u.applied = true
	u.mu.Unlock()

	if err := u.cfg.Applier.Apply(staged, relaunch); err != nil {
		return u.applyFailed(staged, relaunch, err)
	}
	return nil
}

func (u *Updater) applyFailed(staged string, relaunch bool, err error) error {
	err = fmt.Errorf("apply update: %w", err)
	slog.Error("updater: apply failed", "error", err)
	if staged != "" {
		u.cfg.Applier.Discard(staged)
	}
	if relaunch {
		if rerr := u.cfg.Applier.RelaunchCurrent(); rerr != nil {
			slog.Error("updater: relaunch after failed apply", "error", rerr)
			err = fmt.Errorf("%w (relaunch: %v)", err, rerr)
		}
	}
	return err
}
