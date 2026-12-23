// SPDX-License-Identifier: MIT

package appcore

import (
	"context"
	"errors"
	"io/fs"
	"net"
	"os"
	"strings"

	"github.com/zyno-io/sp2p/internal/conn"
	"github.com/zyno-io/sp2p/internal/crypto"
	"github.com/zyno-io/sp2p/internal/flow"
	"github.com/zyno-io/sp2p/internal/signal"
	"github.com/zyno-io/sp2p/internal/transfer"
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
	CodePeerCancelled         = "peer_cancelled"
	CodePeerFailed            = "peer_failed" // the other side stopped after an error of its own
	CodeWrongCode             = "wrong_code"  // key confirmation or candidate authentication failed
	CodeTransferDetailsChange = "transfer_details_changed"
	CodeRelayDenied           = "relay_denied"
	CodeTooLarge              = "too_large"
	CodeCancelled             = "cancelled"
	CodeNetwork               = "network"
	CodeStorage               = "storage" // a local file couldn't be read or written (disk full, permissions, name taken)
	CodeProtocol              = "protocol"
	CodeInternal              = "internal"
)

// messages is the user-facing sentence for each code: what Error() and
// Listener.OnError's message say. Apps may show them as they are, or key
// their own copy off the code.
var messages = map[string]string{
	CodeInvalidLink:           "That isn't a valid sp2p link or code.",
	CodeInvalidRequest:        "Something went wrong.",
	CodeSenderOffline:         "The sender isn't connected. Ask them to open sp2p.",
	CodePreviewUnavailable:    "No preview is available. You can still accept.",
	CodePreviewInvalid:        "The code doesn't match. Check the link.",
	CodeLinkExpired:           "This link has expired or was closed.",
	CodeLinkClosed:            "This link has expired or was closed.",
	CodeDeclined:              "You declined the transfer.",
	CodePeerDeclined:          "The other side declined.",
	CodePeerLeft:              "The other side disconnected.",
	CodePeerCancelled:         "The other side cancelled the transfer.",
	CodePeerFailed:            "The other side had a problem and stopped the transfer.",
	CodeWrongCode:             "The code doesn't match. Check the link.",
	CodeTransferDetailsChange: "The incoming transfer doesn't match the preview, so it was stopped.",
	CodeRelayDenied:           "No direct connection was possible and the relay wasn't allowed.",
	CodeTooLarge:              "Not enough free space, or the transfer is over the size limit.",
	CodeCancelled:             "Cancelled.",
	CodeNetwork:               "Network problem. Check your connection.",
	CodeStorage:               "A file couldn't be read or saved. Check free space and permissions.",
	CodeProtocol:              "The transfer failed a safety check and was stopped.",
	CodeInternal:              "Something went wrong.",
}

// Messages for specific causes that say more than the code's sentence.
const (
	msgVersionMismatch = "The other side uses an incompatible version of sp2p. One of you needs to update."
	msgOldSender       = "The sender uses an older version of sp2p that can't be trusted with this transfer. Ask them to update."
	msgFolderToFile    = "This transfer is a folder, so it can't be saved as a single file."
)

// coreError is the error type returned by this package. Its message is the
// user-facing sentence; detail is the technical cause for logs and
// diagnostics. Neither contains the transfer seed.
type coreError struct {
	code   string
	msg    string
	detail string
	err    error
}

func (e *coreError) Error() string { return e.msg }
func (e *coreError) Unwrap() error { return e.err }

// newError makes an error with the code's user-facing sentence and a
// technical detail.
func newError(code, detail string) *coreError {
	return &coreError{code: code, msg: message(code), detail: detail}
}

// newUserError makes an error whose message is a specific user-facing
// sentence. detail is kept for diagnostics.
func newUserError(code, msg, detail string) *coreError {
	return &coreError{code: code, msg: msg, detail: detail}
}

// Message returns the user-facing sentence for an error code: the same text
// an error with that code carries. An unknown code gets the generic sentence.
func Message(code string) string { return message(code) }

// message returns the user-facing sentence for a code.
func message(code string) string {
	if m, ok := messages[code]; ok {
		return m
	}
	return messages[CodeInternal]
}

// ErrorDetail returns the technical cause of an error returned by this
// package, for logs and diagnostics: never as the main message, though an app
// may offer it behind a "Details" disclosure. It is "" when there is none or
// when the error did not come from this package. It never contains
// the transfer seed, but may contain file paths and server addresses.
func ErrorDetail(err error) string {
	var ce *coreError
	if errors.As(err, &ce) {
		return ce.detail
	}
	return ""
}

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
		return &coreError{code: CodeCancelled, msg: message(CodeCancelled), err: err}
	}
	var ce *coreError
	if errors.As(err, &ce) {
		return ce
	}
	code := classify(err)
	msg := message(code)
	var se *signal.ServerError
	if errors.As(err, &se) && se.Code == signal.ErrCodeVersionMismatch {
		msg = msgVersionMismatch
	}
	return &coreError{code: code, msg: msg, detail: err.Error(), err: err}
}

// isLocalFileError reports a failed local file operation. It must come before
// the net.Error case: syscall.Errno has Timeout and Temporary, so a wrapped
// EEXIST, ENOSPC or EACCES would otherwise be reported as a network problem.
// A socket error (*net.OpError) is never a local file error.
func isLocalFileError(err error) bool {
	var op *net.OpError
	if errors.As(err, &op) {
		return false
	}
	var pe *fs.PathError
	var le *os.LinkError
	return errors.As(err, &pe) || errors.As(err, &le)
}

func classify(err error) string {
	var se *signal.ServerError
	var ne net.Error
	msg := err.Error()
	switch {
	case errors.Is(err, transfer.ErrPeerCancelled):
		return CodePeerCancelled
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
	case errors.Is(err, conn.ErrPeerLeft), errors.Is(err, transfer.ErrPeerLost):
		return CodePeerLeft
	case errors.Is(err, crypto.ErrKeyConfirmation), errors.Is(err, crypto.ErrCandidateAuth):
		return CodeWrongCode
	case isLocalFileError(err):
		return CodeStorage
	case errors.Is(err, conn.ErrSignalingLost),
		errors.Is(err, conn.ErrPeerRelayTimeout), errors.Is(err, conn.ErrTURNCredentialsTimeout),
		errors.Is(err, context.DeadlineExceeded), errors.Is(err, context.Canceled), errors.As(err, &ne):
		// A bare context.Canceled here means the flow's own context ended
		// (peer or connection loss), not a local Cancel, which mapError
		// handles first.
		return CodeNetwork
	case strings.Contains(msg, "receiver declined the transfer"):
		return CodePeerDeclined
	case strings.Contains(msg, "exceeds receive limit"):
		return CodeTooLarge
	case strings.Contains(msg, "exceeds declared size"), strings.Contains(msg, "verification mismatch"),
		strings.Contains(msg, "integrity check failed"):
		return CodeProtocol
	case errors.Is(err, transfer.ErrPeerFailed):
		// After the checks above: a decline and a failed verification also
		// arrive as errors from the peer, and have codes of their own.
		return CodePeerFailed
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
