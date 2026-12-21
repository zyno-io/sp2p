// SPDX-License-Identifier: MIT

package flow

import (
	"context"
	"errors"
	"time"

	"github.com/zyno-io/sp2p/internal/conn"
	"github.com/zyno-io/sp2p/internal/transfer"
)

// Handler receives events during a send or receive flow.
// Implement this interface to adapt the flow to different UIs.
type Handler interface {
	// OnPhaseChanged reports a lifecycle transition.
	OnPhaseChanged(phase Phase)

	// OnTransferCode provides the transfer code and base URL (send only).
	OnTransferCode(code string, baseURL string)

	// OnConnectionStatus reports P2P connection method status.
	OnConnectionStatus(status conn.MethodStatus)

	// OnConnectionMethodsReset signals that connection methods should be
	// cleared (e.g., before a retry attempt).
	OnConnectionMethodsReset()

	// OnMetadata provides file metadata before transfer begins (receive only).
	OnMetadata(meta *transfer.Metadata)

	// OnProgress reports transfer progress.
	OnProgress(bytesTransferred uint64)

	// OnVerifyCode provides the verification code for optional manual verification.
	OnVerifyCode(code string)

	// OnComplete reports successful completion.
	OnComplete(totalBytes uint64, duration time.Duration)

	// OnUpdateAvailable notifies that a newer server version exists.
	OnUpdateAvailable(currentVersion, serverVersion string)

	// OnError reports a user-facing error message.
	OnError(message string)

	// OnParallelStreams reports the number of parallel TCP or WebRTC streams in use.
	// Called after parallel negotiation succeeds (count > 1).
	OnParallelStreams(count int)

	// OnVerbose reports a diagnostic message (only called if verbose mode is on).
	OnVerbose(msg string)

	// PromptRelay asks whether to allow TURN relay.
	// Blocks until the user responds. Return true to allow.
	PromptRelay() bool
}

// RelayPromptHandler is implemented by handlers that can cancel a pending
// relay prompt and report a richer answer than allow/deny. PromptRelayAnswer
// must return when ctx is canceled. It lets a machine client stop waiting
// when the peer denies the relay or the transfer context ends, and lets any
// handler distinguish "asked and declined" from "could not be asked" so the
// peer sees an accurate relay-denied reason.
type RelayPromptHandler interface {
	PromptRelayAnswer(ctx context.Context) conn.RelayAnswer
}

// MetadataApprover is implemented by handlers that gate a receive on the
// sender's metadata (for example, after showing the user a preview). It is
// called once, after the metadata arrives and before any output file,
// directory, temp file, or writer byte is created or consumed. Returning an
// error aborts the receive: the sender is told the receiver declined, nothing is left
// on disk, and Receive returns an error matching ErrMetadataRejected and the
// approver's error. It must return when ctx is canceled. Handlers that do not
// implement it accept every transfer.
//
// If ctx ends while the approver waits (the user canceled, or the peer
// canceled or was lost), Receive returns that cause, not ErrMetadataRejected.
//
// With protocol-2 peers the wait is limited (about 15 s, the sender heartbeat
// timeout) and ctx is not canceled when the sender dies; protocol-3 peers keep
// the link alive and cancel ctx on peer loss.
type MetadataApprover interface {
	ApproveMetadata(ctx context.Context, meta *transfer.Metadata) error
}

// ErrMetadataRejected is returned by Receive when a MetadataApprover rejects
// the sender's metadata.
var ErrMetadataRejected = errors.New("transfer metadata rejected")

// SignalingStateHandler is implemented by handlers that report changes in the
// signaling connection while waiting for a peer. States are "reconnecting" and
// "reconnected" (sender; the share link keeps working), and
// "sender-reconnecting" (receiver; the sender dropped and may come back) and
// "waiting-for-sender" (receiver; the server does not know the link yet).
type SignalingStateHandler interface {
	OnSignalingState(state string)
}

// Signaling states passed to SignalingStateHandler.OnSignalingState.
const (
	SignalingReconnecting       = "reconnecting"
	SignalingReconnected        = "reconnected"
	SignalingSenderReconnecting = "sender-reconnecting"
	SignalingWaitingForSender   = "waiting-for-sender"
)

// RearmHandler is implemented by handlers that want to know when a sender
// re-arms its share link after a failed pairing (SendConfig.MaxRearms > 0).
// The link, share code and seed stay the same; the sender waits for a new
// receiver. attempt counts re-arms so far (1-based) out of max.
type RearmHandler interface {
	OnRearm(reason string, attempt, max int)
}

// ConnectionSelectedHandler is implemented by handlers that want the final,
// authoritative P2P route once the winner is chosen. method is "tcp" or
// "webrtc"; relayed is true when WebRTC runs through a TURN relay. The
// per-method status events (OnConnectionStatus) are progress only: a losing
// method can still report "connected" after the winner is known.
type ConnectionSelectedHandler interface {
	OnConnectionSelected(method string, relayed bool)
}

// LinkExpiryHandler is optionally implemented by a sender's Handler to learn
// when the share link expires. OnLinkExpiry is called once, right after
// OnTransferCode, and only for links that carry an expiry (resumable links).
// The deadline does not change for the life of the link, re-arms included.
type LinkExpiryHandler interface {
	OnLinkExpiry(expiresAt time.Time)
}

// reportLinkExpiry tells an interested handler when the link expires.
func reportLinkExpiry(h any, expiresAt time.Time) {
	if eh, ok := h.(LinkExpiryHandler); ok && !expiresAt.IsZero() {
		eh.OnLinkExpiry(expiresAt)
	}
}

// reportSelected tells an interested handler which route won.
func reportSelected(h any, res *conn.EstablishResult) {
	sh, ok := h.(ConnectionSelectedHandler)
	if !ok || res == nil {
		return
	}
	method := "tcp"
	if res.Method == "WebRTC" {
		method = "webrtc"
	}
	sh.OnConnectionSelected(method, res.Relayed)
}

// PeerHandler is implemented by handlers that want the connected peer's client
// type ("cli", "web", ...) as soon as it is known. It is an unauthenticated
// hint, like the transport selection that already uses it.
type PeerHandler interface {
	OnPeerClientType(clientType string)
}

// Re-arm reasons passed to RearmHandler.OnRearm.
const (
	RearmPeerLeft          = "peer_left"           // the receiver left during pairing
	RearmPeerDeclinedRelay = "peer_declined_relay" // the receiver declined the relay
	RearmRelayUnavailable  = "relay_unavailable"   // relay consent or credentials never arrived
	RearmPairingFailed     = "pairing_failed"      // any other failure before key confirmation
)

// ParallelLaneReporter is implemented by handlers that want per-lane WebRTC
// setup diagnostics. It is called after a parallel WebRTC negotiation
// completes (including when every extra lane failed) whenever at least one
// accepted extra lane was not selected. The report is address-free — no
// IPs, ports, ICE ufrags/pwds, or SDP — so it is safe to log or emit as
// JSON.
type ParallelLaneReporter interface {
	OnParallelLaneReport(report *ParallelLaneReport)
}

// Phase represents a lifecycle phase of the transfer flow.
type Phase string

const (
	PhaseConnecting       Phase = "connecting"        // connecting to signaling
	PhaseRegistered       Phase = "registered"        // session registered, waiting for peer (send)
	PhasePeerJoined       Phase = "peer_joined"       // peer connected (send)
	PhaseKeyExchange      Phase = "key_exchange"      // exchanging encryption keys
	PhaseP2PConnecting    Phase = "p2p_connecting"    // establishing P2P connection
	PhaseP2PConnected     Phase = "p2p_connected"     // P2P connection established
	PhaseTransferring     Phase = "transferring"      // transfer in progress
	PhaseAwaitingApproval Phase = "awaiting_approval" // waiting for a MetadataApprover (receive, only with an approver)
	PhaseDone             Phase = "done"              // transfer complete
	PhaseError            Phase = "error"             // error occurred
)
