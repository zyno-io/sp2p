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
	previewTimeout    = 15 * time.Second
	previewRetryDelay = 500 * time.Millisecond
	maxPreviewBody    = 64 << 10
	maxPreviewName    = 4096
	maxPreviewFiles   = 1 << 32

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
	Name      string // last path segment, sanitized for display; "" if the sender gave none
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

// noRedirectClient is the default client: the preview endpoint never
// redirects, so a redirect is treated as a failure instead of followed.
var noRedirectClient = &http.Client{
	CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
}

// FetchPreview downloads and decrypts the sender's preview for l. A nil
// httpClient uses a client that refuses redirects; the request is bounded by
// a timeout either way. Neither the seed nor decrypted contents appear in
// errors.
//
// A plain 404 (old server, closed link, or a preview not uploaded yet) is
// retried once after 500 ms, like the web client, then reported as
// ErrSenderOffline. Apps should treat ErrSenderOffline as soft and let the
// actual join decide whether the sender is really gone.
func FetchPreview(ctx context.Context, l *link.Link, httpClient *http.Client) (*Preview, error) {
	if l == nil {
		return nil, errors.New("fetch preview: nil link")
	}
	if httpClient == nil {
		httpClient = noRedirectClient
	}
	ctx, cancel := context.WithTimeout(ctx, previewTimeout)
	defer cancel()

	var status int
	var statusText string
	var body []byte
	for attempt := 0; ; attempt++ {
		var err error
		status, statusText, body, err = fetchPreviewOnce(ctx, l, httpClient)
		if err != nil {
			return nil, err
		}
		if status != http.StatusNotFound {
			break
		}
		if strings.HasPrefix(strings.TrimSpace(string(body)), previewUnavailableBody) {
			return nil, ErrPreviewUnavailable
		}
		if attempt >= 1 {
			return nil, ErrSenderOffline
		}
		select {
		case <-ctx.Done():
			return nil, fmt.Errorf("fetch preview: %w", ctx.Err())
		case <-time.After(previewRetryDelay):
		}
	}
	if status != http.StatusOK {
		return nil, fmt.Errorf("fetch preview: server returned %s", statusText)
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

func fetchPreviewOnce(ctx context.Context, l *link.Link, c *http.Client) (int, string, []byte, error) {
	endpoint := l.Server() + "/api/file-info/" + url.PathEscape(l.SessionID())
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return 0, "", nil, fmt.Errorf("fetch preview: %w", err)
	}
	req.Header.Set("Accept", "application/json")
	resp, err := c.Do(req)
	if err != nil {
		return 0, "", nil, fmt.Errorf("fetch preview: %w", err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxPreviewBody+1))
	if err != nil {
		return 0, "", nil, fmt.Errorf("fetch preview: reading response: %w", err)
	}
	if len(body) > maxPreviewBody {
		return 0, "", nil, errors.New("fetch preview: response too large")
	}
	return resp.StatusCode, resp.Status, body, nil
}

// PreviewName applies the preview's name cleaning to a sender-supplied name:
// keep only the last path segment, treat empty, "." and ".." as no name, and
// sanitize for display. Senders may legitimately produce names containing
// separators (stdin -name dir/file.txt, a drive root, backslashes on POSIX).
func PreviewName(raw string) string {
	name := strings.ReplaceAll(raw, "\x00", "")
	if i := strings.LastIndexAny(name, "/\\"); i >= 0 {
		name = name[i+1:]
	}
	if name == "." || name == ".." {
		name = ""
	}
	return safetext.Sanitize(name)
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
	if len(strings.ReplaceAll(w.Name, "\x00", "")) > maxPreviewName {
		return nil, fmt.Errorf("%w: name too long", ErrPreviewMalformed)
	}
	return &Preview{
		Name:      PreviewName(w.Name),
		Size:      w.Size,
		IsFolder:  w.IsFolder,
		FileCount: w.FileCount,
	}, nil
}
