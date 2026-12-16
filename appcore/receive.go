// SPDX-License-Identifier: MIT

package appcore

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"time"

	"github.com/zyno-io/sp2p/internal/flow"
	"github.com/zyno-io/sp2p/internal/signal"
	"github.com/zyno-io/sp2p/internal/transfer"
)

// ReceiveRequest configures a receive. Set OutputDir to save into a folder, or
// call SetOutputFD to stream a single file into an app-provided descriptor.
type ReceiveRequest struct {
	OutputDir string
	// MaxBytes caps the receive; 0 means the flow default (1 TiB). It must be
	// positive for a streaming sender, whose size is unknown and otherwise
	// unbounded: such a transfer is rejected before anything is written.
	MaxBytes int64

	outputFD int64
	hasFD    bool
	approved *Preview
}

// NewReceiveRequest returns an empty request.
func NewReceiveRequest() *ReceiveRequest { return &ReceiveRequest{outputFD: -1} }

// SetOutputFD receives a single file into fd. The core owns and closes fd once
// StartReceive is called (the request no longer holds it afterwards). A folder
// transfer then fails with invalid_request before anything is written.
func (r *ReceiveRequest) SetOutputFD(fd int64) { r.outputFD, r.hasFD = fd, true }

// SetApprovedPreview records the preview the user actually saw and accepted
// (from FetchPreview). The transfer starts without asking only when the
// sender's metadata matches it exactly, and the receive is then capped at its
// size. Without an approved preview, or for any mismatch, the user is asked
// (OnApprovalNeeded) or the transfer is rejected (transfer_details_changed).
func (r *ReceiveRequest) SetApprovedPreview(p *Preview) {
	if p == nil {
		r.approved = nil
		return
	}
	c := *p
	r.approved = &c
}

// takeFD hands the descriptor to the caller and clears it from the request.
func (r *ReceiveRequest) takeFD() (fd int64, ok bool) {
	fd, ok = r.outputFD, r.hasFD
	r.outputFD, r.hasFD = -1, false
	return fd, ok
}

// receiveLimit is the byte limit passed to the flow: the request's limit,
// lowered to the approved preview's size when that is known and smaller.
func receiveLimit(maxBytes int64, approved *Preview) uint64 {
	limit := maxBytes
	if approved != nil && approved.Size > 0 && (limit == 0 || approved.Size < limit) {
		limit = approved.Size
	}
	return uint64(limit)
}

// StartReceive joins the link's session and receives the transfer.
//
// The sender's metadata is checked against the request's approved preview: an
// exact match starts without asking, a mismatch fails with
// transfer_details_changed, and with no approved preview, or in stream mode,
// the Listener gets OnApprovalNeeded and the app must call Transfer.Approve.
// Senders on the legacy v2 protocol are refused before any of that
// (code protocol), because their sizes are not enforced.
//
// The receiver does not rejoin automatically when the sender's connection
// drops after pairing starts; the browser receiver does, and apps may add it.
func StartReceive(o *Options, l *Link, r *ReceiveRequest, ls Listener) (*Transfer, error) {
	if r == nil {
		return nil, newError(CodeInvalidRequest, "missing request")
	}
	fd, hasFD := r.takeFD() // the core owns the descriptor from here on, success or not
	var out *os.File
	if hasFD {
		out = fileFromFD(fd)
	}
	fail := func(msg string) (*Transfer, error) {
		if out != nil {
			out.Close()
		}
		return nil, newError(CodeInvalidRequest, msg)
	}
	switch {
	case hasFD && out == nil:
		return nil, newError(CodeInvalidRequest, "invalid output descriptor")
	case hasFD && r.OutputDir != "":
		return fail("set either an output folder or an output descriptor")
	case l == nil || l.l == nil:
		return fail("missing link")
	case !hasFD && r.OutputDir == "":
		return fail("no output folder")
	case r.MaxBytes < 0:
		return fail("negative size limit")
	}

	t, ctx := newTransfer(ls)
	h := &handler{t: t}
	approved := r.approved
	if approved != nil && (approved.sessionID == "" || approved.sessionID != l.l.SessionID()) {
		approved = nil // hand-built, or fetched for a different link
	}
	maxBytes := r.MaxBytes
	cfg := flow.ReceiveConfig{
		ServerURL:       signal.WebSocketURL(l.l.Server()),
		Code:            l.l.Code(),
		OutputDir:       r.OutputDir,
		RelayOK:         o.relayOK(),
		ClientVersion:   o.clientVersion(),
		ClientApp:       o.clientApp(),
		Transport:       o.transportMode(),
		Parallel:        o.parallel(),
		MaxReceiveBytes: receiveLimit(maxBytes, approved),
	}
	if out != nil {
		cfg.Writer = out
	}
	h.approver = newGate(h, out != nil, maxBytes, approved)
	go func() {
		if approved == nil {
			// Fail fast on a wrong code. Whatever else this finds is ignored
			// and never used for approval.
			pctx, cancel := context.WithTimeout(ctx, 5*time.Second)
			_, perr := fetchPreview(pctx, l.l)
			cancel()
			if errors.Is(perr, flow.ErrPreviewInvalid) {
				if out != nil {
					out.Close()
				}
				t.finish(perr, "")
				return
			}
		}
		res, err := flow.Receive(ctx, cfg, h)
		saved := ""
		if err == nil && res != nil {
			saved = res.SavedPath
		}
		if out != nil {
			// Close before reporting, so the app sees a finished file and a
			// close failure is an error rather than a success.
			err = closeOutput(out, err)
		}
		t.finish(err, saved)
	}()
	return t, nil
}

// newGate builds the metadata approver for a receive: toFile is true when the
// output is a single descriptor, maxBytes the request's limit, approved the
// preview the app supplied (or nil).
func newGate(h *handler, toFile bool, maxBytes int64, approved *Preview) func(context.Context, *transfer.Metadata) error {
	return func(ctx context.Context, meta *transfer.Metadata) error {
		// Legacy v2 peers skip size enforcement, so never trust a preview
		// match (or wait for approval) with them.
		// Fails closed: an unreported version is refused too.
		if h.version.Load() != 3 {
			return newError(CodeProtocol, "the sender uses an older sp2p version that cannot be trusted with this transfer; ask them to update")
		}
		if toFile && meta.IsFolder {
			return newError(CodeInvalidRequest, "this transfer is a folder; it cannot be received into a single file")
		}
		if meta.StreamMode {
			// The size is unknown and never enforced by the sender, so the
			// caller must bound it, and the user must always be asked.
			if maxBytes <= 0 {
				return newError(CodeInvalidRequest, "the sender is streaming an unknown amount of data; set a size limit (MaxBytes) to receive it")
			}
			return h.askUser(ctx, meta)
		}
		if approved != nil {
			if matchesPreview(approved, meta) {
				return nil
			}
			if sameUpToNameCleaning(approved, meta) {
				return h.askUser(ctx, meta)
			}
			return newError(CodeTransferDetailsChange, "the transfer is not what the sender previewed")
		}
		return h.askUser(ctx, meta)
	}
}

// closeOutput closes the output and folds a close failure into err.
func closeOutput(out io.Closer, err error) error {
	if cerr := out.Close(); cerr != nil && err == nil {
		return fmt.Errorf("closing output: %w", cerr)
	}
	return err
}

func fileFromFD(fd int64) *os.File {
	if fd < 0 {
		return nil
	}
	return os.NewFile(uintptr(fd), "output")
}
