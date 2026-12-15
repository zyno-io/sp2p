// SPDX-License-Identifier: MIT

package server

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const (
	resumeKeyLen     = 32
	resumeTokenV1    = 0x01
	resumeKeyFile    = "resume.key"
	resumeKeyPrev    = "resume.key.prev"
	resumeKeyEnv     = "SP2P_RESUME_KEY"
	resumeKeyPrevEnv = "SP2P_RESUME_KEY_PREV"
	resumeMACLabel   = "sp2p-resume-v1"
	// version + id + nonce + expiry + MAC
	resumeTokenLen = 1 + sessionIDLength + 8 + 8 + sha256.Size
)

var (
	errResumeToken = errors.New("invalid resume token")
	errLinkExpired = errors.New("resume token expired")
)

// resumeKeys holds the HMAC keys that authenticate resume tokens. prev is an
// optional previous key accepted during rotation.
type resumeKeys struct {
	cur, prev []byte
}

// loadResumeKeys resolves the token keys: environment first, then
// <configDir>/resume.key (created on first use), else an ephemeral key.
func loadResumeKeys(configDir string) (*resumeKeys, error) {
	if os.Getenv(resumeKeyEnv) == "" && os.Getenv(resumeKeyPrevEnv) != "" {
		slog.Warn(resumeKeyPrevEnv + " is ignored without " + resumeKeyEnv)
	}
	if v := os.Getenv(resumeKeyEnv); v != "" {
		cur, err := decodeResumeKey(v)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", resumeKeyEnv, err)
		}
		k := &resumeKeys{cur: cur}
		if pv := os.Getenv(resumeKeyPrevEnv); pv != "" {
			if k.prev, err = decodeResumeKey(pv); err != nil {
				return nil, fmt.Errorf("%s: %w", resumeKeyPrevEnv, err)
			}
		}
		return k, nil
	}
	if configDir == "" {
		slog.Info("resume tokens will not survive restart: no config dir")
		return ephemeralResumeKeys()
	}
	// A missing, unreadable or corrupt key file must not stop a public
	// server: fall back to an in-memory key and say so loudly.
	k, err := loadResumeKeyFiles(configDir)
	if err != nil {
		var bad *resumeKeyFormatError
		if errors.As(err, &bad) {
			slog.Error("resume key file is corrupt; using an in-memory key until it is fixed or removed", "err", err)
		} else {
			slog.Warn("resume key unavailable; resume tokens will not survive restart", "err", err)
		}
		return ephemeralResumeKeys()
	}
	return k, nil
}

// resumeKeyFormatError reports a key file with the wrong size.
type resumeKeyFormatError struct {
	path string
	got  int
}

func (e *resumeKeyFormatError) Error() string {
	return fmt.Sprintf("resume key %s: want %d bytes, got %d", e.path, resumeKeyLen, e.got)
}

func ephemeralResumeKeys() (*resumeKeys, error) {
	cur := make([]byte, resumeKeyLen)
	if _, err := rand.Read(cur); err != nil {
		return nil, fmt.Errorf("crypto/rand: %w", err)
	}
	return &resumeKeys{cur: cur}, nil
}

// loadResumeKeyFiles reads (creating on first use) the key files in configDir.
func loadResumeKeyFiles(configDir string) (*resumeKeys, error) {

	path := filepath.Join(configDir, resumeKeyFile)
	cur, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		cur, err = createResumeKeyFile(configDir, path)
	}
	if err != nil {
		return nil, fmt.Errorf("resume key: %w", err)
	}
	if len(cur) != resumeKeyLen {
		return nil, &resumeKeyFormatError{path, len(cur)}
	}
	k := &resumeKeys{cur: cur}
	prevPath := filepath.Join(configDir, resumeKeyPrev)
	prev, err := os.ReadFile(prevPath)
	// The previous key only extends old tokens through a rotation, so a
	// problem with it must not discard the current key.
	switch {
	case err == nil && len(prev) == resumeKeyLen:
		k.prev = prev
	case err == nil:
		slog.Warn("ignoring previous resume key", "err", &resumeKeyFormatError{prevPath, len(prev)})
	case !errors.Is(err, os.ErrNotExist):
		slog.Warn("ignoring previous resume key", "err", err)
	}
	return k, nil
}

// createResumeKeyFile writes a fresh key atomically (temp file + rename). If
// another process wins the race, its key is used instead.
func createResumeKeyFile(dir, path string) ([]byte, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	key := make([]byte, resumeKeyLen)
	if _, err := rand.Read(key); err != nil {
		return nil, fmt.Errorf("crypto/rand: %w", err)
	}
	tmp, err := os.CreateTemp(dir, resumeKeyFile+".tmp-*")
	if err != nil {
		return nil, err
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)
	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		return nil, err
	}
	if _, err := tmp.Write(key); err != nil {
		tmp.Close()
		return nil, err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return nil, err
	}
	if err := tmp.Close(); err != nil {
		return nil, err
	}
	// Link (not rename) so a concurrently created key is never overwritten.
	if err := os.Link(tmpName, path); err != nil {
		if existing, rerr := os.ReadFile(path); rerr == nil {
			return existing, nil
		}
		// Filesystems without hard links: fall back to rename.
		if err := os.Rename(tmpName, path); err != nil {
			return nil, err
		}
	}
	return key, nil
}

func decodeResumeKey(v string) ([]byte, error) {
	v = strings.TrimSpace(v)
	v = strings.TrimRight(v, "=")
	v = strings.NewReplacer("+", "-", "/", "_").Replace(v)
	key, err := base64.RawURLEncoding.DecodeString(v)
	if err != nil {
		return nil, fmt.Errorf("invalid base64: %w", err)
	}
	if len(key) != resumeKeyLen {
		return nil, fmt.Errorf("want %d bytes, got %d", resumeKeyLen, len(key))
	}
	return key, nil
}

func resumeMAC(key []byte, body []byte) []byte {
	m := hmac.New(sha256.New, key)
	m.Write([]byte(resumeMACLabel))
	m.Write(body)
	return m.Sum(nil)
}

// mint returns a token binding (id, nonce, exp). Tokens are never logged.
func (k *resumeKeys) mint(id string, nonce [8]byte, exp time.Time) string {
	buf := make([]byte, 0, resumeTokenLen)
	buf = append(buf, resumeTokenV1)
	buf = append(buf, id...)
	buf = append(buf, nonce[:]...)
	buf = binary.BigEndian.AppendUint64(buf, uint64(exp.Unix()))
	buf = append(buf, resumeMAC(k.cur, buf)...)
	return base64.RawURLEncoding.EncodeToString(buf)
}

// verify authenticates a token and returns its contents. It returns
// errLinkExpired once now >= exp.
func (k *resumeKeys) verify(token string, now time.Time) (id string, nonce [8]byte, exp time.Time, err error) {
	raw, derr := base64.RawURLEncoding.DecodeString(token)
	if derr != nil || len(raw) != resumeTokenLen || raw[0] != resumeTokenV1 {
		return "", nonce, time.Time{}, errResumeToken
	}
	body, tag := raw[:resumeTokenLen-sha256.Size], raw[resumeTokenLen-sha256.Size:]
	ok := hmac.Equal(tag, resumeMAC(k.cur, body))
	if !ok && k.prev != nil {
		ok = hmac.Equal(tag, resumeMAC(k.prev, body))
	}
	if !ok {
		return "", nonce, time.Time{}, errResumeToken
	}
	id = string(body[1 : 1+sessionIDLength])
	if !validSessionID(id) {
		return "", nonce, time.Time{}, errResumeToken
	}
	copy(nonce[:], body[1+sessionIDLength:])
	exp = time.Unix(int64(binary.BigEndian.Uint64(body[1+sessionIDLength+8:])), 0)
	if !now.Before(exp) {
		return "", nonce, time.Time{}, errLinkExpired
	}
	return id, nonce, exp, nil
}

func validSessionID(id string) bool {
	if len(id) != sessionIDLength {
		return false
	}
	for i := 0; i < len(id); i++ {
		if strings.IndexByte(alphabet, id[i]) < 0 {
			return false
		}
	}
	return true
}
