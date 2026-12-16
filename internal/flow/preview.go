// SPDX-License-Identifier: MIT

package flow

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/zyno-io/sp2p/internal/crypto"
	"github.com/zyno-io/sp2p/internal/link"
	"github.com/zyno-io/sp2p/internal/safetext"
)

const (
	previewTimeout  = 15 * time.Second
	maxPreviewBody  = 64 << 10
	maxPreviewName  = 4096
	maxPreviewFiles = 1 << 32

	// previewUnavailableBody is what the server returns with a 404 when the
	// session exists but has no preview (internal/server.PreviewUnavailableBody).
	previewUnavailableBody = "preview unavailable"
)

var (
	// ErrSenderOffline means the server has no such session (404): the link
	// was closed, expired, or never existed.
	ErrSenderOffline = errors.New("sender is offline or the link is no longer valid")
	// ErrPreviewUnavailable means the session exists but has no preview yet.
	ErrPreviewUnavailable = errors.New("no preview available for this transfer")
	// ErrPreviewInvalid means the preview failed to decrypt; the seed is
	// probably wrong or the link was altered.
	ErrPreviewInvalid = errors.New("preview could not be decrypted (wrong or altered link?)")
	// ErrPreviewMalformed means the decrypted preview was not acceptable.
	ErrPreviewMalformed = errors.New("malformed preview")
)

// Preview is the sender's file summary, shown before the receiver connects.
type Preview struct {
	Name      string // sanitized for display; never contains path separators
	Size      int64
	IsFolder  bool
	FileCount int64
}

type previewWire struct {
	Name      string `json:"name"`
	Size      int64  `json:"size"`
	IsFolder  bool   `json:"isFolder"`
	FileCount int64  `json:"fileCount"`
}

// FetchPreview downloads and decrypts the sender's preview for l. A nil
// httpClient uses http.DefaultClient; the request is bounded by a timeout
// either way. Neither the seed nor decrypted contents appear in errors.
func FetchPreview(ctx context.Context, l *link.Link, httpClient *http.Client) (*Preview, error) {
	if l == nil {
		return nil, errors.New("fetch preview: nil link")
	}
	if httpClient == nil {
		httpClient = http.DefaultClient
	}
	ctx, cancel := context.WithTimeout(ctx, previewTimeout)
	defer cancel()

	endpoint := l.Server() + "/api/file-info/" + url.PathEscape(l.SessionID())
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, fmt.Errorf("fetch preview: %w", err)
	}
	req.Header.Set("Accept", "application/json")
	resp, err := httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("fetch preview: %w", err)
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxPreviewBody+1))
	if err != nil {
		return nil, fmt.Errorf("fetch preview: reading response: %w", err)
	}
	if len(body) > maxPreviewBody {
		return nil, errors.New("fetch preview: response too large")
	}
	switch {
	case resp.StatusCode == http.StatusNotFound:
		if strings.HasPrefix(strings.TrimSpace(string(body)), previewUnavailableBody) {
			return nil, ErrPreviewUnavailable
		}
		return nil, ErrSenderOffline
	case resp.StatusCode != http.StatusOK:
		return nil, fmt.Errorf("fetch preview: server returned %s", resp.Status)
	}

	var envelope struct {
		Data string `json:"data"`
	}
	if err := json.Unmarshal(body, &envelope); err != nil || envelope.Data == "" {
		return nil, fmt.Errorf("fetch preview: %w: bad response", ErrPreviewMalformed)
	}
	blob, err := base64.StdEncoding.DecodeString(envelope.Data)
	if err != nil {
		return nil, fmt.Errorf("fetch preview: %w: bad encoding", ErrPreviewMalformed)
	}
	return decodePreview(l.Seed(), blob)
}

func decodePreview(seed, blob []byte) (*Preview, error) {
	plain, err := crypto.DecryptFileInfo(seed, blob)
	if err != nil {
		return nil, ErrPreviewInvalid
	}
	dec := json.NewDecoder(bytes.NewReader(plain))
	var w previewWire
	if err := dec.Decode(&w); err != nil {
		return nil, fmt.Errorf("%w: invalid JSON", ErrPreviewMalformed)
	}
	if dec.More() {
		return nil, fmt.Errorf("%w: trailing data", ErrPreviewMalformed)
	}
	if w.Size < 0 {
		return nil, fmt.Errorf("%w: negative size", ErrPreviewMalformed)
	}
	if w.FileCount < 0 || w.FileCount > maxPreviewFiles {
		return nil, fmt.Errorf("%w: bad file count", ErrPreviewMalformed)
	}
	name := w.Name
	if name == "" || len(name) > maxPreviewName || name == "." || name == ".." ||
		strings.ContainsAny(name, "/\\\x00") {
		return nil, fmt.Errorf("%w: bad name", ErrPreviewMalformed)
	}
	return &Preview{
		Name:      safetext.Sanitize(name),
		Size:      w.Size,
		IsFolder:  w.IsFolder,
		FileCount: w.FileCount,
	}, nil
}
