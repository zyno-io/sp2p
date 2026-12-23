// SPDX-License-Identifier: MIT

package service

import "time"

// Source says where an OS intent or user action came from. The values are the
// strings used by the test report.
type Source string

const (
	SrcArgv           Source = "argv"
	SrcSecondInstance Source = "second_instance"
	SrcAppleEventURL  Source = "apple_event_url"
	SrcAppleEventFile Source = "apple_event_file"
	SrcShellMenu      Source = "shell_menu"
	SrcDrop           Source = "drop"
	SrcPicker         Source = "picker"
	SrcPaste          Source = "paste"
	SrcInput          Source = "input" // typed into the receive field
)

// Link statuses.
const (
	LinkLoading     = "loading"
	LinkReady       = "ready"
	LinkUnavailable = "unavailable"
	LinkInvalid     = "invalid"
	LinkAccepted    = "accepted"
)

// Transfer kinds and statuses.
const (
	KindSend    = "send"
	KindReceive = "receive"

	StatusPreparing    = "preparing"
	StatusWaiting      = "waiting"
	StatusConnecting   = "connecting"
	StatusApproval     = "approval"
	StatusRelay        = "relay"
	StatusTransferring = "transferring"
	StatusDone         = "done"
	StatusFailed       = "failed"
	StatusCancelled    = "cancelled"
)

// Service error codes (in addition to the appcore codes).
const (
	CodeStalePreview       = "stale_preview"
	CodeInvalidState       = "invalid_state"
	CodeInvalidDestination = "invalid_destination"
	CodeNotFound           = "not_found"
	CodeTooMany            = "too_many"
)

// AppInfo is shown in the footer and used for platform-specific labels.
type AppInfo struct {
	Version      string `json:"version"`
	CoreVersion  string `json:"coreVersion"`
	Server       string `json:"server"`
	Platform     string `json:"platform"` // "darwin" or "windows"
	DownloadsDir string `json:"downloadsDir"`
}

// Approval is an incoming transfer waiting for the user's decision.
type Approval struct {
	Name      string `json:"name"`
	Size      int64  `json:"size"` // -1 when unknown
	IsFolder  bool   `json:"isFolder"`
	FileCount int64  `json:"fileCount"`
}

// Rearm describes a failed pairing that left the link usable.
type Rearm struct {
	Reason  string `json:"reason"`
	Attempt int64  `json:"attempt"`
	Max     int64  `json:"max"`
}

// LinkState is a link the user opened (receive side), before and while it is
// accepted. It never carries the code or the seed.
type LinkState struct {
	ID            string `json:"id"`
	Rev           int64  `json:"rev"`
	Seq           int64  `json:"seq"`
	Source        string `json:"source"`
	SessionID     string `json:"sessionId"`
	Host          string `json:"host"`
	DefaultServer bool   `json:"defaultServer"`
	PostQuantum   bool   `json:"postQuantum"`
	Status        string `json:"status"`
	PreviewRev    int64  `json:"previewRev"`
	Name          string `json:"name"`
	Size          int64  `json:"size"`
	IsFolder      bool   `json:"isFolder"`
	FileCount     int64  `json:"fileCount"`
	DestDir       string `json:"destDir"`
	ErrorCode     string `json:"errorCode"`
	ErrorMessage  string `json:"errorMessage"`
	ErrorDetail   string `json:"errorDetail"`
	TransferID    string `json:"transferId"`
}

// TransferState is a running or finished send or receive.
type TransferState struct {
	ID           string    `json:"id"`
	Rev          int64     `json:"rev"`
	Seq          int64     `json:"seq"`
	Kind         string    `json:"kind"`
	Status       string    `json:"status"`
	Phase        string    `json:"phase"`
	Step         string    `json:"step"`        // stage in progress: "server", "peer", "keys", "route" or "data"; earlier ones are done
	TCPState     string    `json:"tcpState"`    // "", "trying", "connected", "failed" or "skipped"
	WebRTCState  string    `json:"webrtcState"` // same values
	SpeedBps     int64     `json:"speedBps"`    // bytes per second over the last few seconds; 0 if unknown
	Signaling    string    `json:"signaling"`
	ShareURL     string    `json:"shareUrl"`  // sends only
	ExpiresMs    int64     `json:"expiresMs"` // sends only: when the link expires (Unix ms, local clock); 0 if unknown
	VerifyCode   string    `json:"verifyCode"`
	Method       string    `json:"method"`  // "tcp", "webrtc" or ""
	Relayed      bool      `json:"relayed"` // the connected route goes through a TURN relay
	PeerType     string    `json:"peerType"`
	Name         string    `json:"name"`
	Size         int64     `json:"size"`
	IsFolder     bool      `json:"isFolder"`
	FileCount    int64     `json:"fileCount"`
	Done         int64     `json:"done"`
	Total        int64     `json:"total"`
	Approval     *Approval `json:"approval"`
	Relay        bool      `json:"relay"`
	Rearm        *Rearm    `json:"rearm"`
	SavedPath    string    `json:"savedPath"`
	ErrorCode    string    `json:"errorCode"`
	ErrorMessage string    `json:"errorMessage"`
	ErrorDetail  string    `json:"errorDetail"`
	StartedMs    int64     `json:"startedMs"`
	FinishedMs   int64     `json:"finishedMs"`
	DurationMs   int64     `json:"durationMs"`
}

// StateEvent is one change. Exactly one of Link, Transfer, Removed or
// UpdateAvailable is set.
type StateEvent struct {
	Rev int64 `json:"rev"`
	// UpdateAvailable is the new highest known app version (see Snapshot).
	UpdateAvailable string `json:"updateAvailable"`
	// UpdateStatus is true on events that carry the whole update status
	// (UpdateAvailable, UpdateReady and UpdateError together); false events
	// leave the previous values alone.
	UpdateStatus bool `json:"updateStatus"`
	// UpdateReady is a version downloaded and verified, waiting for a restart.
	UpdateReady string `json:"updateReady"`
	// UpdateError is set when the newest version could not be installed
	// automatically; the banner then offers the browser download.
	UpdateError string         `json:"updateError"`
	Link        *LinkState     `json:"link"`
	Transfer    *TransferState `json:"transfer"`
	Removed     string         `json:"removed"`
}

// Snapshot is the whole state at Rev.
type Snapshot struct {
	Rev             int64           `json:"rev"`
	UpdateAvailable string          `json:"updateAvailable"` // highest version the updater or a default-server transfer reported, or ""
	UpdateReady     string          `json:"updateReady"`     // version ready to install on restart, or ""
	UpdateError     string          `json:"updateError"`     // why the update needs a manual download, or ""
	Links           []LinkState     `json:"links"`
	Transfers       []TransferState `json:"transfers"`
}

// OpenResult is the outcome of opening a link.
type OpenResult struct {
	LinkID       string `json:"linkId"`
	ErrorCode    string `json:"errorCode"`
	ErrorMessage string `json:"errorMessage"`
}

// AcceptResult is the outcome of accepting a previewed link.
type AcceptResult struct {
	TransferID string `json:"transferId"`
	ErrorCode  string `json:"errorCode"`
}

// ReportEvent is one test-report record. It carries session IDs, counts and
// statuses only: never codes, URLs or paths.
type ReportEvent struct {
	Event     string `json:"event"`
	Version   string `json:"version,omitempty"`
	ArgCount  int    `json:"argCount,omitempty"`
	Source    string `json:"source,omitempty"`
	Links     int    `json:"links,omitempty"`
	Files     int    `json:"files,omitempty"`
	SessionID string `json:"sessionId,omitempty"`
	Host      string `json:"host,omitempty"`
	ID        string `json:"id,omitempty"`
	Kind      string `json:"kind,omitempty"`
	Status    string `json:"status,omitempty"`
	Items     int    `json:"items,omitempty"`
	ErrorCode string `json:"errorCode,omitempty"`
}

// Config configures a Service.
type Config struct {
	ServerURL    string           // send server + bare-code default; "" = appcore.DefaultServerURL
	AppVersion   string           // reported to the server
	DownloadsDir string           // "" = platform.DownloadsDir()
	Emit         func(StateEvent) // required; in order, outside the state lock; must not call back into the Service
	Attention    func()           // an OS intent arrived: show and focus the window
	Report       func(ReportEvent)
	// KeepAwake is called with true when the first transfer becomes active
	// (connecting, approval, relay, transferring) and false when the last one
	// ends. Same delivery rules as Emit. nil = no-op.
	KeepAwake func(active bool)
	// Transport forces a connection lane: "" or "auto", "tcp" or "webrtc".
	// Only the self-test sets it; an invalid value falls back to auto.
	Transport string

	// Test seams.
	core      core
	clock     clock
	freeSpace func(dir string) (uint64, error)
}

type clock interface {
	Now() time.Time
	AfterFunc(d time.Duration, f func()) stopper
}

type stopper interface{ Stop() bool }

type realClock struct{}

func (realClock) Now() time.Time { return time.Now() }
func (realClock) AfterFunc(d time.Duration, f func()) stopper {
	return time.AfterFunc(d, f)
}
