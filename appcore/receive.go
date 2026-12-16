// SPDX-License-Identifier: MIT

package appcore

import (
	"context"
	"errors"
	"io"
	"os"

	"github.com/zyno-io/sp2p/internal/flow"
	"github.com/zyno-io/sp2p/internal/signal"
	"github.com/zyno-io/sp2p/internal/transfer"
)

// ReceiveRequest configures a receive. Set OutputDir to save into a folder, or
// call SetOutputFD to stream a single file into an app-provided descriptor.
type ReceiveRequest struct {
	OutputDir string
	MaxBytes  int64 // 0 = the flow default (1 TiB)

	outputFD int64
	hasFD    bool
}

// NewReceiveRequest returns an empty request.
func NewReceiveRequest() *ReceiveRequest { return &ReceiveRequest{outputFD: -1} }

// SetOutputFD receives a single file into fd. The core owns and closes fd once
// StartReceive is called. A folder transfer then fails with invalid_request
// before anything is written.
func (r *ReceiveRequest) SetOutputFD(fd int64) { r.outputFD, r.hasFD = fd, true }

// StartReceive joins the link's session and receives the transfer.
//
// The sender's metadata is checked against the preview first: a match is
// approved automatically, a mismatch fails with transfer_details_changed, and
// with no preview to compare (old server, no upload, stream mode) the
// Listener gets OnApprovalNeeded and the app must call Transfer.Approve.
//
// The receiver does not rejoin automatically when the sender's connection
// drops after pairing starts; the browser receiver does, and apps may add it.
func StartReceive(o *Options, l *Link, r *ReceiveRequest, ls Listener) (*Transfer, error) {
	if r == nil || r.hasFD && r.OutputDir != "" {
		closeFD(r)
		return nil, newError(CodeInvalidRequest, "set either an output folder or an output descriptor")
	}
	if l == nil || l.l == nil {
		closeFD(r)
		return nil, newError(CodeInvalidRequest, "missing link")
	}
	if !r.hasFD && r.OutputDir == "" {
		return nil, newError(CodeInvalidRequest, "no output folder")
	}
	if r.MaxBytes < 0 {
		closeFD(r)
		return nil, newError(CodeInvalidRequest, "negative size limit")
	}
	var out io.WriteCloser
	if r.hasFD {
		f := fileFromFD(r.outputFD)
		if f == nil {
			return nil, newError(CodeInvalidRequest, "invalid output descriptor")
		}
		out = f
	}

	t, ctx := newTransfer(ls)
	h := &handler{t: t}
	cfg := flow.ReceiveConfig{
		ServerURL:       signal.WebSocketURL(l.l.Server()),
		Code:            l.l.Code(),
		OutputDir:       r.OutputDir,
		RelayOK:         o.relayOK(),
		ClientVersion:   o.clientVersion(),
		ClientApp:       o.clientApp(),
		Transport:       o.transportMode(),
		Parallel:        o.parallel(),
		MaxReceiveBytes: uint64(r.MaxBytes),
	}
	if out != nil {
		cfg.Writer = out
	}
	maxBytes := r.MaxBytes
	go func() {
		if out != nil {
			defer out.Close()
		}
		var preview *Preview
		p, err := fetchPreview(ctx, l.l)
		switch {
		case err == nil:
			preview = p
		case errors.Is(err, flow.ErrPreviewInvalid):
			t.finish(err, "")
			return
		case ctx.Err() != nil:
			t.finish(ctx.Err(), "")
			return
		}
		// A known size bounds the receive before it starts; stream mode
		// previews have size 0 and keep the request limit.
		if preview != nil && preview.Size > 0 && (maxBytes == 0 || preview.Size < maxBytes) {
			cfg.MaxReceiveBytes = uint64(preview.Size)
		}
		h.approver = func(ctx context.Context, meta *transfer.Metadata) error {
			if out != nil && meta.IsFolder {
				return newError(CodeInvalidRequest, "this transfer is a folder; it cannot be received into a single file")
			}
			if preview != nil && !meta.StreamMode {
				if matchesPreview(preview, meta) {
					return nil
				}
				return newError(CodeTransferDetailsChange, "the transfer is not what the sender previewed")
			}
			return h.askUser(ctx, meta)
		}
		res, err := flow.Receive(ctx, cfg, h)
		saved := ""
		if err == nil && res != nil {
			saved = res.SavedPath
		}
		t.finish(err, saved)
	}()
	return t, nil
}

func fileFromFD(fd int64) *os.File {
	if fd < 0 {
		return nil
	}
	return os.NewFile(uintptr(fd), "output")
}

func closeFD(r *ReceiveRequest) {
	if r != nil && r.hasFD {
		if f := fileFromFD(r.outputFD); f != nil {
			f.Close()
		}
	}
}
