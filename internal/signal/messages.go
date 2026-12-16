// SPDX-License-Identifier: MIT

package signal

import "encoding/json"

// This is the stable SIGNALING envelope version, not the P2P transfer version.
// Peers negotiate transfer v2/v3 through their transcript-bound public keys.
// Both the classical and hybrid key exchanges use the same relay envelope.
const ProtocolVersion = 2
const MinProtocolVersion = 2

// Message types exchanged over the signaling WebSocket.
const (
	TypeHello            = "hello"
	TypeWelcome          = "welcome"
	TypeJoin             = "join"
	TypePeerJoined       = "peer-joined"
	TypeOffer            = "offer"
	TypeAnswer           = "answer"
	TypeCandidate        = "candidate"
	TypeCrypto           = "crypto"
	TypeDirect           = "direct" // Direct connection endpoint exchange
	TypeConnected        = "connected"
	TypeRetry            = "retry"             // Signals willingness to retry P2P with swapped roles
	TypeRelayRetry       = "relay-retry"       // Signals willingness to retry with TURN relay (payload: RelayRetry)
	TypeRelayDenied      = "relay-denied"      // Signals that a side denied (or could not be asked to allow) TURN relay (payload: RelayDenied)
	TypeTURNCredentials  = "turn-credentials"  // Server delivers TURN credentials on relay-retry
	TypeFileInfo         = "file-info"         // Encrypted file metadata for receiver preview
	TypeTransferComplete = "transfer-complete" // Client reports transfer stats to server
	TypePeerLeft         = "peer-left"         // Server notifies that the other peer disconnected
	TypeError            = "error"

	// Additive types. Old peers never send these and the server never relays them.
	TypeResume = "resume" // Sender re-attaches to an existing session (payload: Resume)
	TypePing   = "ping"   // Application-level liveness probe; the server replies with pong
	TypePong   = "pong"   // Reply to ping (empty payload)
	TypeClose  = "close"  // Sender permanently closes its link (payload: Close)
)

// Envelope wraps every signaling message with a type discriminator.
type Envelope struct {
	Type    string          `json:"type"`
	Payload json.RawMessage `json:"payload,omitempty"`
}

// Client type constants.
const (
	ClientTypeCLI     = "cli"
	ClientTypeBrowser = "browser"
)

// Native host app identifiers for Hello/Join/Resume.ClientApp.
const (
	ClientAppDesktop = "desktop"
	ClientAppIOS     = "ios"
	ClientAppAndroid = "android"
)

// NormalizeClientApp returns app if it is a known native app identifier and
// "" otherwise.
func NormalizeClientApp(app string) string {
	switch app {
	case ClientAppDesktop, ClientAppIOS, ClientAppAndroid:
		return app
	}
	return ""
}

// Hello is sent by the sender to register a new session.
type Hello struct {
	Version    int    `json:"version"`
	ClientType string `json:"clientType,omitempty"`
	ClientOS   string `json:"clientOS,omitempty"`
	ClientArch string `json:"clientArch,omitempty"`
	// Resume asks the server to issue a resume token for this session.
	// Additive: old servers ignore it and old clients never send it.
	Resume bool `json:"resume,omitempty"`
	// ClientApp identifies a native host app (desktop, ios, or android);
	// empty for the CLI and browser. Informational only and never trusted:
	// servers accept only the known values. Additive.
	ClientApp string `json:"clientApp,omitempty"`
}

// Welcome is the server's response to Hello, containing the session ID.
// For receivers, PeerClientType is set to the sender's client type.
type Welcome struct {
	SessionID      string      `json:"sessionId"`
	ICEServers     []ICEServer `json:"iceServers,omitempty"`
	TURNAvailable  bool        `json:"turnAvailable,omitempty"`
	PeerClientType string      `json:"peerClientType,omitempty"`
	ServerVersion  string      `json:"serverVersion,omitempty"`
	BaseURL        string      `json:"baseUrl,omitempty"`
	// Features lists optional server capabilities (FeatureResume,
	// FeaturePing). Additive: old clients ignore it.
	Features []string `json:"features,omitempty"`
	// ResumeToken lets the sender re-attach to this session after its socket
	// drops. Sent only to senders that set Hello.Resume. Additive.
	ResumeToken string `json:"resumeToken,omitempty"`
	// LinkExpiresAt is when the resumable link expires (unix seconds). Additive.
	LinkExpiresAt int64 `json:"linkExpiresAt,omitempty"`
	// ServerTime is the server's clock (unix seconds) when it sent this
	// Welcome, alongside LinkExpiresAt. Clients measure link expiry against
	// it rather than their own clock, which may be skewed. Additive.
	ServerTime int64 `json:"serverTime,omitempty"`
	// Resumed is true when this welcome answers a Resume. Additive.
	Resumed bool `json:"resumed,omitempty"`
	// PeerResumable is set in the receiver's welcome when the sender can
	// resume, so a dropped sender may come back. Additive.
	PeerResumable bool `json:"peerResumable,omitempty"`
}

// Optional server features advertised in Welcome.Features.
const (
	FeatureResume = "resume"
	FeaturePing   = "ping"
)

// Resume is sent by a sender to re-attach to an existing session using the
// token from a previous Welcome. Additive: old servers reject unknown types.
type Resume struct {
	Version    int    `json:"version"`
	SessionID  string `json:"sessionId"`
	Token      string `json:"token"`
	ClientType string `json:"clientType,omitempty"`
	ClientOS   string `json:"clientOS,omitempty"`
	ClientArch string `json:"clientArch,omitempty"`
	ClientApp  string `json:"clientApp,omitempty"`
}

// Close is sent by a sender to permanently close its link. Additive.
type Close struct {
	Reason string `json:"reason"`
}

// Close reasons carried by Close.Reason.
const (
	CloseReasonCancel = "cancel"
	CloseReasonDone   = "done"
)

// TURNCredentials delivers TURN relay credentials to a client.
// Sent by the server in response to a relay-retry signal.
type TURNCredentials struct {
	ICEServers []ICEServer `json:"iceServers"`
}

// ICEServer describes a STUN or TURN server for WebRTC.
type ICEServer struct {
	URLs       []string `json:"urls"`
	Username   string   `json:"username,omitempty"`
	Credential string   `json:"credential,omitempty"`
}

// Join is sent by the receiver to join an existing session.
type Join struct {
	Version    int    `json:"version"`
	SessionID  string `json:"sessionId"`
	ClientType string `json:"clientType,omitempty"`
	ClientOS   string `json:"clientOS,omitempty"`
	ClientArch string `json:"clientArch,omitempty"`
	// ClientApp identifies a native host app; see Hello.ClientApp. Additive.
	ClientApp string `json:"clientApp,omitempty"`
}

// PeerJoined notifies the sender that a receiver has joined.
type PeerJoined struct {
	ClientType string `json:"clientType,omitempty"`
}

// SDP carries an SDP offer or answer.
type SDP struct {
	SDP  string `json:"sdp"`
	Type string `json:"type"` // "offer" or "answer"
}

// Candidate carries an ICE candidate.
type Candidate struct {
	Candidate     string `json:"candidate"`
	SDPMid        string `json:"sdpMid"`
	SDPMLineIndex uint16 `json:"sdpMLineIndex"`
}

// CryptoExchange carries the public parameters for the key exchange.
type CryptoExchange struct {
	// MLKEM768 is the receiver's encapsulation key or the sender's ciphertext
	// for a hybrid link. The signaling server forwards it as opaque data.
	MLKEM768      []byte `json:"mlkem768,omitempty"`
	PublicKey     []byte `json:"publicKey"`               // 32-byte X25519 public key
	ParallelTCPV3 bool   `json:"parallelTCPv3,omitempty"` // v3-only capability; old peers must not start parallel negotiation
	// An optimization hint only. Activation requires encrypted negotiation and
	// fresh per-lane authentication after primary v3 authentication.
	ParallelWebRTC bool `json:"parallelWebRTC,omitempty"`
	PreferTCP      bool `json:"preferTCP,omitempty"` // hint: prefer TCP for large transfers
}

// DirectEndpoint carries direct connection addresses for TCP.
type DirectEndpoint struct {
	TCP string `json:"tcp,omitempty"` // host:port for direct TCP
}

// Connected signals that the peer has established a P2P connection.
type Connected struct{}

// TransferComplete reports transfer stats to the server.
type TransferComplete struct {
	BytesTransferred uint64 `json:"bytesTransferred"`
}

// FileInfo carries encrypted file metadata for receiver preview.
type FileInfo struct {
	Data string `json:"data"` // base64(nonce || ciphertext || tag)
}

// PeerLeft notifies a client that the other peer has disconnected.
type PeerLeft struct{}

// RelayRetry signals willingness to retry P2P using a TURN relay. Consent is
// an additive field: every server since v0.1.0 forwards this message
// verbatim, so a client on v0.6.2 or earlier sends an empty payload ({}).
// Consent == "" (missing) means "old client" and is always treated as
// RelayConsentGranted, matching that client's original go-immediately
// behavior.
type RelayRetry struct {
	Consent string `json:"consent,omitempty"`
}

// RelayDenied signals that a side denied (or could not be asked to allow)
// TURN relay. Reason is an additive field: a client on v0.6.2 or earlier
// sends an empty payload, which is always treated as RelayDeniedDeclined.
type RelayDenied struct {
	Reason string `json:"reason,omitempty"`
}

// Relay consent stages carried by RelayRetry.Consent.
const (
	// RelayConsentPending means the sender gave up on a direct connection
	// and its local relay prompt is open; a decision (granted or a
	// relay-denied message) will follow.
	RelayConsentPending = "pending"
	// RelayConsentGranted means the sender consented to the relay (or ran
	// with -allow-relay) and is ready for the relay connection attempt.
	RelayConsentGranted = "granted"
)

// Relay decline reasons carried by RelayDenied.Reason.
const (
	// RelayDeniedDeclined means a person was asked and said no.
	RelayDeniedDeclined = "declined"
	// RelayDeniedUnavailable means the sender could not ask: no TTY/CONIN,
	// a machine-mode response-file error, or a nil prompt callback.
	RelayDeniedUnavailable = "unavailable"
)

// Error carries an error message.
type Error struct {
	Code    string `json:"code"`
	Message string `json:"message"`
	// RetryAfterMs hints when a retryable error may be retried. Additive:
	// old clients ignore it.
	RetryAfterMs int `json:"retryAfterMs,omitempty"`
}

// Error codes used in signaling.
const (
	ErrCodeInvalidMessage  = "invalid_message"
	ErrCodeSessionNotFound = "session_not_found"
	ErrCodeSessionFull     = "session_full"
	ErrCodeVersionMismatch = "version_mismatch"
	ErrCodeInternal        = "internal"

	// Additive codes; old clients treat unknown codes as generic errors.
	ErrCodeSenderReconnecting = "sender_reconnecting" // retryable: the sender is reconnecting
	ErrCodeResumeRejected     = "resume_rejected"
	ErrCodeLinkExpired        = "link_expired"
	ErrCodeLinkClosed         = "link_closed"
	ErrCodeSessionBusy        = "session_busy"
	ErrCodeSessionIDTaken     = "session_id_taken"
	ErrCodeRateLimited        = "rate_limited"
)

// NewEnvelope creates an Envelope from a typed payload.
func NewEnvelope(msgType string, payload any) (*Envelope, error) {
	data, err := json.Marshal(payload)
	if err != nil {
		return nil, err
	}
	return &Envelope{Type: msgType, Payload: data}, nil
}

// ParsePayload unmarshals the envelope payload into the given target.
func (e *Envelope) ParsePayload(target any) error {
	return json.Unmarshal(e.Payload, target)
}
