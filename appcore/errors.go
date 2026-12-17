// SPDX-License-Identifier: MIT

package appcore

import (
	"context"
	"errors"
	"net"
	"strings"

	"github.com/zyno-io/sp2p/internal/conn"
	"github.com/zyno-io/sp2p/internal/crypto"
	"github.com/zyno-io/sp2p/internal/flow"
	"github.com/zyno-io/sp2p/internal/signal"
)

// Stable error codes, returned by ErrorCode and passed to Listener.OnError.
const (
	CodeInvalidLink           = "invalid_link"
	CodeInvalidRequest        = "invalid_request"
	CodeSenderOffline         = "sender_offline"
	CodePreviewUnavailable    = "preview_unavailable"
	CodePreviewInvalid        = "preview_invalid" // likely a wrong code
	CodeLinkExpired           = "link_expired"
	CodeLinkClosed            = "link_closed"
	CodeDeclined              = "declined" // the local user declined (approval or relay)
	CodePeerDeclined          = "peer_declined"
	CodePeerLeft              = "peer_left"
	CodeWrongCode             = "wrong_code" // key confirmation or candidate authentication failed
	CodeTransferDetailsChange = "transfer_details_changed"
	CodeRelayDenied           = "relay_denied"
	CodeTooLarge              = "too_large"
	CodeCancelled             = "cancelled"
	CodeNetwork               = "network"
	CodeProtocol              = "protocol"
	CodeInternal              = "internal"
)

// coreError is the error type returned by this package. Its message never
// contains the transfer seed.
type coreError struct {
	code string
	msg  string
	err  error
}

func (e *coreError) Error() string { return e.msg }
func (e *coreError) Unwrap() error { return e.err }

func newError(code, msg string) *coreError { return &coreError{code: code, msg: msg} }

// ErrorCode returns the stable code for an error returned by this package, or
// "" if the error did not come from it.
func ErrorCode(err error) string {
	var ce *coreError
	if errors.As(err, &ce) {
		return ce.code
	}
	return ""
}

// mapError converts an internal error to a *coreError. cancelled is true when
// the local user canceled the transfer, in which case any failure is
// reported as cancelled.
func mapError(err error, cancelled bool) *coreError {
	if err == nil {
		return nil
	}
	if cancelled {
		return &coreError{code: CodeCancelled, msg: "transfer cancelled", err: err}
	}
	var ce *coreError
	if errors.As(err, &ce) {
		return ce
	}
	code := classify(err)
	return &coreError{code: code, msg: err.Error(), err: err}
}

func classify(err error) string {
	var se *signal.ServerError
	var ne net.Error
	msg := err.Error()
	switch {
	case errors.Is(err, flow.ErrSenderOffline):
		return CodeSenderOffline
	case errors.Is(err, flow.ErrPreviewUnavailable):
		return CodePreviewUnavailable
	case errors.Is(err, flow.ErrPreviewInvalid):
		return CodePreviewInvalid
	case errors.Is(err, flow.ErrPreviewMalformed):
		return CodeProtocol
	case errors.Is(err, signal.ErrLinkExpired):
		return CodeLinkExpired
	case errors.As(err, &se):
		switch se.Code {
		case signal.ErrCodeSessionNotFound:
			return CodeSenderOffline
		case signal.ErrCodeLinkExpired:
			return CodeLinkExpired
		case signal.ErrCodeLinkClosed, signal.ErrCodeResumeRejected, signal.ErrCodeSessionIDTaken,
			signal.ErrCodeSessionFull, signal.ErrCodeSessionBusy:
			return CodeLinkClosed
		case signal.ErrCodeVersionMismatch, signal.ErrCodeInvalidMessage:
			return CodeProtocol
		default:
			return CodeNetwork
		}
	case errors.Is(err, conn.ErrPeerDeclinedRelay):
		return CodePeerDeclined
	case errors.Is(err, conn.ErrRelayNotAllowed), errors.Is(err, conn.ErrPeerRelayUnusable):
		return CodeRelayDenied
	case errors.Is(err, flow.ErrMetadataRejected):
		return CodeDeclined
	case errors.Is(err, conn.ErrPeerLeft):
		return CodePeerLeft
	case errors.Is(err, crypto.ErrKeyConfirmation), errors.Is(err, crypto.ErrCandidateAuth):
		return CodeWrongCode
	case errors.Is(err, conn.ErrSignalingLost),
		errors.Is(err, conn.ErrPeerRelayTimeout), errors.Is(err, conn.ErrTURNCredentialsTimeout),
		errors.Is(err, context.DeadlineExceeded), errors.Is(err, context.Canceled), errors.As(err, &ne):
		// A bare context.Canceled here means the flow's own context ended
		// (peer or connection loss), not a local Cancel, which mapError
		// handles first.
		return CodeNetwork
	case strings.Contains(msg, "receiver declined the transfer"), strings.Contains(msg, "peer cancelled transfer"):
		return CodePeerDeclined
	case strings.Contains(msg, "exceeds receive limit"):
		return CodeTooLarge
	case strings.Contains(msg, "exceeds declared size"), strings.Contains(msg, "verification mismatch"),
		strings.Contains(msg, "integrity check failed"):
		return CodeProtocol
	case strings.HasPrefix(msg, "fetch preview:"):
		// Preview HTTP failures (429, 5xx, transport errors).
		return CodeNetwork
	case strings.Contains(msg, "signaling server"), strings.Contains(msg, "signaling connection lost"):
		return CodeNetwork
	default:
		// Includes extraction and local I/O errors.
		return CodeInternal
	}
}
