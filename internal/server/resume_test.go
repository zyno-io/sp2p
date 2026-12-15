// SPDX-License-Identifier: MIT

package server

import (
	"encoding/base64"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func testKeys(b byte) *resumeKeys {
	k := make([]byte, resumeKeyLen)
	for i := range k {
		k[i] = b
	}
	return &resumeKeys{cur: k}
}

func TestResumeToken_RoundTrip(t *testing.T) {
	k := testKeys(1)
	now := time.Unix(1_700_000_000, 0)
	nonce := [8]byte{1, 2, 3, 4, 5, 6, 7, 8}
	exp := now.Add(time.Hour)
	tok := k.mint("abcd2345", nonce, exp)
	id, n, e, err := k.verify(tok, now)
	if err != nil {
		t.Fatal(err)
	}
	if id != "abcd2345" || n != nonce || !e.Equal(exp) {
		t.Fatalf("round trip mismatch: %s %v %v", id, n, e)
	}
}

func TestResumeToken_Tampered(t *testing.T) {
	k := testKeys(1)
	now := time.Unix(1_700_000_000, 0)
	tok := k.mint("abcd2345", [8]byte{1}, now.Add(time.Hour))
	raw, _ := base64.RawURLEncoding.DecodeString(tok)
	for i := range raw {
		c := append([]byte(nil), raw...)
		c[i] ^= 0x01
		if _, _, _, err := k.verify(base64.RawURLEncoding.EncodeToString(c), now); err == nil {
			t.Fatalf("tampered byte %d accepted", i)
		}
	}
	if _, _, _, err := k.verify(tok+"A", now); err == nil {
		t.Fatal("extended token accepted")
	}
	if _, _, _, err := k.verify("", now); err == nil {
		t.Fatal("empty token accepted")
	}
}

func TestResumeToken_WrongAndPrevKey(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	tok := testKeys(1).mint("abcd2345", [8]byte{}, now.Add(time.Hour))
	if _, _, _, err := testKeys(2).verify(tok, now); err == nil {
		t.Fatal("wrong key accepted")
	}
	rotated := &resumeKeys{cur: testKeys(2).cur, prev: testKeys(1).cur}
	if _, _, _, err := rotated.verify(tok, now); err != nil {
		t.Fatalf("prev key rejected: %v", err)
	}
}

func TestResumeToken_Expiry(t *testing.T) {
	k := testKeys(1)
	now := time.Unix(1_700_000_000, 0)
	tok := k.mint("abcd2345", [8]byte{}, now)
	if _, _, _, err := k.verify(tok, now); !errors.Is(err, errLinkExpired) {
		t.Fatalf("now==exp: got %v, want errLinkExpired", err)
	}
	if _, _, _, err := k.verify(tok, now.Add(-time.Second)); err != nil {
		t.Fatalf("before exp: %v", err)
	}
}

func TestResumeToken_BadID(t *testing.T) {
	k := testKeys(1)
	now := time.Unix(1_700_000_000, 0)
	for _, id := range []string{"abc", "abcd23456", "abcd234O", "ABCD2345", "abcd2341"} {
		// Mint directly so the MAC is valid for the bad ID.
		tok := k.mint(id, [8]byte{}, now.Add(time.Hour))
		if _, _, _, err := k.verify(tok, now); err == nil {
			t.Fatalf("id %q accepted", id)
		}
	}
}

func TestLoadResumeKeys_FileCreatedAndReused(t *testing.T) {
	t.Setenv(resumeKeyEnv, "")
	dir := filepath.Join(t.TempDir(), "sub", "cfg")
	k1, err := loadResumeKeys(dir)
	if err != nil {
		t.Fatal(err)
	}
	fi, err := os.Stat(filepath.Join(dir, resumeKeyFile))
	if err != nil {
		t.Fatal(err)
	}
	// Windows has no Unix permission bits; Go reports 0666 there.
	if runtime.GOOS != "windows" && fi.Mode().Perm() != 0o600 {
		t.Fatalf("key file mode %v, want 0600", fi.Mode().Perm())
	}
	k2, err := loadResumeKeys(dir)
	if err != nil {
		t.Fatal(err)
	}
	if string(k1.cur) != string(k2.cur) {
		t.Fatal("key changed between loads")
	}
	entries, _ := os.ReadDir(dir)
	if len(entries) != 1 {
		t.Fatalf("leftover files in config dir: %v", entries)
	}
}

func TestLoadResumeKeys_BadFileLength(t *testing.T) {
	t.Setenv(resumeKeyEnv, "")
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, resumeKeyFile), []byte("short"), 0o600)
	k, err := loadResumeKeys(dir)
	if err != nil {
		t.Fatalf("corrupt key file must fall back, not fail startup: %v", err)
	}
	if len(k.cur) != resumeKeyLen {
		t.Fatal("fallback key has the wrong length")
	}
}

func TestLoadResumeKeys_BadPrevKeepsCurrent(t *testing.T) {
	t.Setenv(resumeKeyEnv, "")
	for name, setup := range map[string]func(string){
		"unreadable": func(p string) { os.Mkdir(p, 0o700) },
		"short":      func(p string) { os.WriteFile(p, []byte("short"), 0o600) },
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			cur := testKeys(7).cur
			os.WriteFile(filepath.Join(dir, resumeKeyFile), cur, 0o600)
			setup(filepath.Join(dir, resumeKeyPrev))
			k, err := loadResumeKeys(dir)
			if err != nil {
				t.Fatal(err)
			}
			if string(k.cur) != string(cur) {
				t.Fatal("a bad previous key discarded the current key")
			}
			if k.prev != nil {
				t.Fatal("bad previous key was loaded")
			}
		})
	}
}

func TestLoadResumeKeys_PrevFile(t *testing.T) {
	t.Setenv(resumeKeyEnv, "")
	dir := t.TempDir()
	prev := testKeys(9).cur
	os.WriteFile(filepath.Join(dir, resumeKeyPrev), prev, 0o600)
	k, err := loadResumeKeys(dir)
	if err != nil {
		t.Fatal(err)
	}
	if string(k.prev) != string(prev) {
		t.Fatal("prev key file not loaded")
	}
}

func TestLoadResumeKeys_Env(t *testing.T) {
	key := testKeys(7).cur
	for name, enc := range map[string]string{
		"std":        base64.StdEncoding.EncodeToString(key),
		"url":        base64.URLEncoding.EncodeToString(key),
		"raw-std":    base64.RawStdEncoding.EncodeToString(key),
		"raw-url":    base64.RawURLEncoding.EncodeToString(key),
		"whitespace": " " + base64.StdEncoding.EncodeToString(key) + "\n",
	} {
		t.Run(name, func(t *testing.T) {
			t.Setenv(resumeKeyEnv, enc)
			t.Setenv(resumeKeyPrevEnv, base64.StdEncoding.EncodeToString(testKeys(8).cur))
			dir := t.TempDir()
			k, err := loadResumeKeys(dir)
			if err != nil {
				t.Fatal(err)
			}
			if string(k.cur) != string(key) || string(k.prev) != string(testKeys(8).cur) {
				t.Fatal("env keys not used")
			}
			if _, err := os.Stat(filepath.Join(dir, resumeKeyFile)); err == nil {
				t.Fatal("env override must not create a key file")
			}
		})
	}
}

func TestLoadResumeKeys_BadEnv(t *testing.T) {
	t.Setenv(resumeKeyEnv, base64.StdEncoding.EncodeToString([]byte("too short")))
	if _, err := loadResumeKeys(t.TempDir()); err == nil {
		t.Fatal("expected error for wrong-length env key")
	}
	t.Setenv(resumeKeyEnv, "!!!not base64!!!")
	if _, err := loadResumeKeys(""); err == nil {
		t.Fatal("expected error for invalid base64")
	}
	t.Setenv(resumeKeyEnv, base64.StdEncoding.EncodeToString(testKeys(1).cur))
	t.Setenv(resumeKeyPrevEnv, "AAAA")
	if _, err := loadResumeKeys(""); err == nil || !strings.Contains(err.Error(), resumeKeyPrevEnv) {
		t.Fatalf("expected prev env error, got %v", err)
	}
}

func TestLoadResumeKeys_Ephemeral(t *testing.T) {
	t.Setenv(resumeKeyEnv, "")
	a, err := loadResumeKeys("")
	if err != nil {
		t.Fatal(err)
	}
	b, _ := loadResumeKeys("")
	if len(a.cur) != resumeKeyLen || string(a.cur) == string(b.cur) {
		t.Fatal("expected distinct ephemeral keys")
	}
}

func TestLoadResumeKeys_UnusableConfigDirFallsBack(t *testing.T) {
	t.Setenv(resumeKeyEnv, "")
	// A config "dir" that is a regular file: reads and MkdirAll fail.
	f := filepath.Join(t.TempDir(), "file")
	os.WriteFile(f, []byte("x"), 0o600)
	k, err := loadResumeKeys(f)
	if err != nil || len(k.cur) != resumeKeyLen {
		t.Fatalf("expected ephemeral fallback, got %v", err)
	}
}
