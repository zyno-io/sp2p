// SPDX-License-Identifier: MIT

package flow

import (
	"errors"
	"fmt"
	"strings"

	"github.com/zyno-io/sp2p/internal/crypto"
	"github.com/zyno-io/sp2p/internal/signal"
)

const LegacyProtocolWarning = "Peer uses legacy transfer v2; compatibility was selected automatically. No v3 receiver credits or authenticated transport selection; parallel TCP disabled. Upgrade the older peer for v3 protections."

const linkNotRecognizedMessage = "The server no longer recognizes this link (it may have restarted without its saved key). Start a new transfer."

func signalingError(e signal.Error) error {
	if e.Code == signal.ErrCodeVersionMismatch {
		return fmt.Errorf("unsupported signaling protocol; upgrade the peer/server")
	}
	// A *signal.ServerError reads "server error: <message>" and lets callers
	// recover the code with errors.As.
	return &signal.ServerError{Code: e.Code, Message: e.Message, RetryAfterMs: e.RetryAfterMs}
}

// senderLinkError maps an error from the sender's signaling link to the
// user-facing message and returned error the flow used before resumable links.
func senderLinkError(err error, h Handler) error {
	var se *signal.ServerError
	if errors.As(err, &se) {
		switch se.Code {
		case signal.ErrCodeResumeRejected, signal.ErrCodeSessionIDTaken:
			h.OnError(linkNotRecognizedMessage)
		case signal.ErrCodeLinkExpired:
			h.OnError("The share link expired")
		case signal.ErrCodeLinkClosed:
			h.OnError("The share link was closed")
		}
		return signalingError(signal.Error{Code: se.Code, Message: se.Message})
	}
	if errors.Is(err, signal.ErrLinkExpired) {
		h.OnError("The share link expired")
	} else if strings.HasPrefix(err.Error(), "connecting to signaling server") {
		h.OnError("Cannot reach signaling server — check your connection")
	}
	return err
}

// Report only after the public-key transcript has been authenticated.
func reportProtocol(version int, h Handler) {
	if handler, ok := h.(interface{ OnProtocolVersion(int) }); ok {
		handler.OnProtocolVersion(version)
	}
	if version == 2 {
		if warnings, ok := h.(interface{ OnWarning(string) }); ok {
			warnings.OnWarning(LegacyProtocolWarning)
		} else {
			h.OnVerbose(LegacyProtocolWarning)
		}
	}
}

func reportHybridSuite(seed []byte, h Handler) {
	if crypto.UsesHybrid(seed) {
		h.OnVerbose("authenticated hybrid key exchange: X25519 + ML-KEM-768")
	} else {
		h.OnVerbose("authenticated legacy key exchange: X25519")
	}
}
