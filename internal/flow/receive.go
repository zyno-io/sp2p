// SPDX-License-Identifier: MIT

package flow

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/zyno-io/sp2p/internal/archive"
	"github.com/zyno-io/sp2p/internal/conn"
	"github.com/zyno-io/sp2p/internal/crypto"
	"github.com/zyno-io/sp2p/internal/semver"
	"github.com/zyno-io/sp2p/internal/signal"
	"github.com/zyno-io/sp2p/internal/transfer"
)

// ReceiveConfig holds configuration for the receive flow.
type ReceiveConfig struct {
	ServerURL       string    // WebSocket URL for signaling server
	Code            string    // Transfer code "SESSION_ID-SEED"
	OutputDir       string    // Directory to save received files
	Writer          io.Writer // Alternative: write to this instead of OutputDir (e.g., stdout)
	RelayOK         bool      // Allow TURN relay without prompting
	ClientVersion   string    // Client version for update check
	ClientApp       string    // native host app id ("desktop", "ios", "android"); empty for the CLI
	Transport       string    // conn.TransportAuto, conn.TransportTCP, or conn.TransportWebRTC
	Parallel        int       // connections: 0=auto, 1=single, 2-6=request count (WebRTC auto uses up to 8)
	MaxReceiveBytes uint64    // zero = 1 TiB
	MaxExtractBytes uint64    // zero = 1 TiB
}

// ReceiveResult holds the outcome of a receive flow.
type ReceiveResult struct {
	Metadata   *transfer.Metadata
	TotalBytes uint64
	Duration   time.Duration
	SavedPath  string // Path to saved file (empty if Writer was used)
}

// Receive runs the complete receive orchestration.
func Receive(ctx context.Context, cfg ReceiveConfig, h Handler) (*ReceiveResult, error) {
	// Parse transfer code.
	// The transfer code is a secret capability. Never include it in verbose
	// output, which JSON-mode automation may persist or forward elsewhere.
	h.OnVerbose("parsing transfer code")
	sessionID, seedEncoded, err := crypto.ParseCode(cfg.Code)
	if err != nil {
		h.OnError("Invalid transfer code — check that you copied it correctly")
		return nil, err
	}
	seedRaw, err := crypto.DecodeTransferSeed(seedEncoded)
	if err != nil {
		h.OnError("Invalid transfer code — check that you copied it correctly")
		return nil, err
	}

	// Connect to signaling server.
	h.OnVerbose(fmt.Sprintf("connecting to signaling server: %s", cfg.ServerURL))
	h.OnPhaseChanged(PhaseConnecting)
	dial := func() (*signal.Client, error) {
		c, err := signal.Connect(ctx, cfg.ServerURL)
		if err != nil {
			return nil, err
		}
		if err := c.Send(ctx, signal.TypeJoin, signal.Join{
			Version:    signal.ProtocolVersion,
			SessionID:  sessionID,
			ClientType: signal.ClientTypeCLI,
			ClientOS:   runtime.GOOS,
			ClientArch: runtime.GOARCH,
			ClientApp:  cfg.ClientApp,
		}); err != nil {
			c.Close()
			return nil, fmt.Errorf("sending join: %w", err)
		}
		return c, nil
	}
	sigClient, err := dial()
	if err != nil {
		if strings.HasPrefix(err.Error(), "connecting to signaling server") {
			h.OnError("Cannot reach signaling server — check your connection")
		}
		return nil, err
	}
	// sigClient is replaced when the sender is reconnecting, so close
	// whichever is current.
	defer func() { sigClient.Close() }()

	h.OnVerbose(fmt.Sprintf("joined session %s", sessionID))

	// Generate key pair and send immediately. The keypair is reused if the
	// join is retried: a join rejected with sender_reconnecting never reached
	// the sender, so no public key was exposed to it.
	h.OnVerbose("generating X25519 key pair")
	kp, err := crypto.GenerateTransferReceiver(seedRaw)
	if err != nil {
		return nil, err
	}
	h.OnPhaseChanged(PhaseKeyExchange)
	// Advertise v3-only parallel TCP. The old capability would make legacy
	// peers start incompatible secondary negotiation before we can skip it.
	// The sender will only echo it back for CLI-to-CLI transfers (after
	// seeing PeerJoined with clientType), so browser receivers will never
	// enter parallel TCP negotiation. WebRTC has a separate optional hint.
	// A failed write is not fatal yet: the server may have rejected the join
	// and closed the socket, and its error envelope is still readable.
	var cryptoSendErr error
	sendCrypto := func(c *signal.Client) {
		cryptoSendErr = c.Send(ctx, signal.TypeCrypto, signal.CryptoExchange{
			PublicKey:      kp.Public,
			MLKEM768:       kp.KEMPublic,
			ParallelTCPV3:  cfg.Parallel != 1,
			ParallelWebRTC: cfg.Parallel != 1,
		})
	}
	sendCrypto(sigClient)
	var reconnectDeadline, notFoundDeadline time.Time // set on the first matching error

	// Wait for sender's public key and Welcome.
	var senderExchange signal.CryptoExchange
	var senderPub []byte
	var senderPreferTCP bool
	var senderParallelTCP bool
	var senderParallelWebRTC bool
	var iceServers []signal.ICEServer
	var turnAvailable bool
	var peerClientType string
	for senderPub == nil {
		select {
		case env := <-sigClient.Incoming:
			if env == nil {
				if cryptoSendErr != nil {
					return nil, fmt.Errorf("sending public key: %w", cryptoSendErr)
				}
				return nil, fmt.Errorf("signaling connection lost")
			}
			switch env.Type {
			case signal.TypeWelcome:
				var w signal.Welcome
				if err := env.ParsePayload(&w); err == nil {
					iceServers = w.ICEServers
					turnAvailable = w.TURNAvailable
					peerClientType = w.PeerClientType
					if peers, ok := h.(PeerHandler); ok {
						peers.OnPeerClientType(peerClientType)
					}
					if semver.IsNewer(cfg.ClientVersion, w.ServerVersion) {
						h.OnUpdateAvailable(cfg.ClientVersion, w.ServerVersion)
					}
					h.OnVerbose(fmt.Sprintf("received welcome: %d ICE servers, TURN available: %v, peer: %s", len(iceServers), turnAvailable, peerClientType))
				}
			case signal.TypeCrypto:
				if err := env.ParsePayload(&senderExchange); err != nil {
					return nil, fmt.Errorf("parsing crypto: %w", err)
				}
				if len(senderExchange.PublicKey) != crypto.KeySize {
					return nil, fmt.Errorf("invalid sender public key")
				}
				senderPub = senderExchange.PublicKey
				senderPreferTCP = senderExchange.PreferTCP
				senderParallelTCP = senderExchange.ParallelTCPV3
				senderParallelWebRTC = senderExchange.ParallelWebRTC
			case signal.TypePeerLeft:
				h.OnError("Sender disconnected")
				return nil, conn.ErrPeerLeft
			case signal.TypeError:
				var e signal.Error
				if err := env.ParsePayload(&e); err != nil {
					h.OnError("Server returned an invalid error")
					return nil, fmt.Errorf("server error (malformed payload)")
				}
				// sender_reconnecting: the sender's link is alive but its socket
				// dropped. session_not_found with a retry hint: the server just
				// restarted and the sender may still resume (or the code is
				// simply stale). Retry the join either way, with separate caps.
				retry := false
				var deadline *time.Time
				switch {
				case e.Code == signal.ErrCodeSenderReconnecting:
					deadline = &reconnectDeadline
					if deadline.IsZero() {
						*deadline = time.Now().Add(senderReconnectWait)
						h.OnVerbose("sender is reconnecting; retrying join")
						signalingState(h, SignalingSenderReconnecting)
					}
					retry = time.Now().Before(*deadline)
					if !retry {
						h.OnError("The sender did not reconnect in time.")
						return nil, signalingError(e)
					}
				case e.Code == signal.ErrCodeSessionNotFound && e.RetryAfterMs > 0:
					deadline = &notFoundDeadline
					if deadline.IsZero() {
						*deadline = time.Now().Add(notFoundRetryWait)
						h.OnVerbose("session not found yet; retrying join")
						signalingState(h, SignalingWaitingForSender)
					}
					retry = time.Now().Before(*deadline)
				}
				if retry {
					next, err := redialSender(ctx, dial, sendCrypto, e, *deadline)
					if err != nil {
						if ctx.Err() == nil {
							h.OnError("Cannot reach signaling server — check your connection")
						}
						return nil, err
					}
					sigClient.Close()
					sigClient = next
					continue
				}
				switch e.Code {
				case signal.ErrCodeSessionNotFound:
					h.OnError("Transfer session not found — the link may have expired or is invalid")
				case signal.ErrCodeSessionFull:
					h.OnError("Someone has already connected to this transfer session")
				default:
					h.OnError(e.Message)
				}
				return nil, signalingError(e)
			}
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}

	// Derive keys.
	protocol, err := crypto.TransferProtocol(senderPub, kp.Public)
	if err != nil {
		return nil, err
	}
	h.OnVerbose("public keys exchanged, deriving session keys")
	keys, err := kp.DeriveKeys(senderPub, senderExchange.MLKEM768, seedRaw, sessionID)
	if err != nil {
		return nil, fmt.Errorf("encryption handshake failed: %w", err)
	}
	h.OnVerifyCode(keys.VerifyCode)

	// Establish P2P connection.
	h.OnPhaseChanged(PhaseP2PConnecting)
	stunServers, _ := iceServersToConn(iceServers)
	h.OnVerbose(fmt.Sprintf("starting P2P connection with %d STUN servers", len(stunServers)))
	onStatus := func(s conn.MethodStatus) { h.OnConnectionStatus(s) }
	onLog := func(msg string) { h.OnVerbose(msg) }

	// Watch relay-retry, relay-denied, and peer-left before conn.Establish
	// so these signals aren't consumed by processSignaling, and so attempt 1
	// is cancelled the instant the peer reaches its own relay step — both
	// sides then reach the relay retry/prompt step around the same time.
	relayWatch := conn.WatchRelay(sigClient)
	defer relayWatch.Close()

	connCfg := conn.ConnectConfig{
		SignalClient:   sigClient,
		IsSender:       false,
		STUNServers:    stunServers,
		PeerClientType: peerClientType,
		Transport:      cfg.Transport,
		OnStatus:       onStatus,
		OnLog:          onLog,
		DevMode:        cfg.ClientVersion == "dev",
	}
	// In v3 the sender selects an authenticated candidate before the receiver's
	// candidate authentication returns. Holding that selected WebRTC candidate
	// here would delay key confirmation beyond the sender's key-confirmation deadline.
	// Legacy peers do not have sender-led authenticated selection, so retain the
	// symmetric TCP preference for their advertised large transfers.
	if senderPreferTCP && cfg.Transport == conn.TransportAuto && protocol != 3 {
		connCfg.TCPPreferWait = tcpPreferWait
		h.OnVerbose(fmt.Sprintf("sender indicated large transfer — TCP preferred, will wait %v for TCP if WebRTC connects first", tcpPreferWait))
	}
	// Client type is only an unauthenticated transport hint, never an auth gate.
	if protocol == 3 {
		connCfg.Authenticate = func(ctx context.Context, c conn.P2PConn) (func(context.Context) error, error) {
			h.OnVerbose("authenticating v3 connection candidate")
			return crypto.AuthenticateCandidate(ctx, c, keys, senderPub, kp.Public, false)
		}
	}
	attemptCtx := relayWatch.AttemptContext(ctx)
	estResult, err := conn.Establish(attemptCtx, connCfg)
	// With a connection in hand, a closed signaling connection on the
	// other side does not matter: see conn.RelayWatch.AttemptContext.
	if err != nil && relayWatch.PeerLeft() {
		closeEstablishResult(estResult)
		h.OnError("Sender disconnected")
		return nil, conn.ErrPeerLeft
	}
	if err != nil && ctx.Err() == nil {
		if wErr := relayWatch.Err(); wErr != nil {
			// See flow/send.go's identical check for why.
			closeEstablishResult(estResult)
			return nil, reportRelayWatchErr(h, wErr, "sender")
		}
	}
	if err != nil && turnAvailable && cfg.Transport != conn.TransportTCP {
		// TURN relay requires WebRTC; do not re-enable TCP or keep its preference delay.
		connCfg.Transport = conn.TransportWebRTC
		connCfg.TCPPreferWait = 0
		estResult, err = retryWithRelay(ctx, sigClient, relayWatch, cfg.RelayOK, h, connCfg, "sender")
	} else if err != nil && ctx.Err() == nil && relayWatch.PeerRequestedRelay() {
		// The sender gave up on its own direct attempt and asked to retry
		// via relay (cutting our attempt 1 short via AttemptContext), but we
		// won't be attempting relay ourselves (no TURN available, or
		// -transport tcp forces a transport relay can't use): report a
		// clear failure instead of the bare context-canceled attemptCtx
		// cancellation that would otherwise surface here.
		closeEstablishResult(estResult)
		return nil, reportRelayWatchErr(h, &conn.PeerRelayUnusableError{TCPOnly: cfg.Transport == conn.TransportTCP}, "sender")
	}
	if err != nil {
		return nil, err
	}
	// The connection is established: relayWatch is no longer needed. Close
	// it now (the deferred Close above becomes a no-op) so its
	// AttemptContext goroutine exits right after this attempt instead of
	// lingering for the rest of the transfer.
	relayWatch.Close()
	p2pConn := estResult.Conn
	defer p2pConn.Close()
	// Ensure TCP resources (listener, UPnP) are cleaned up.
	if estResult.TCPResult != nil && estResult.TCPResult.Cleanup != nil {
		defer estResult.TCPResult.Cleanup()
	}
	reportSelected(h, estResult)
	h.OnPhaseChanged(PhaseP2PConnected)

	// Key confirmation.
	h.OnVerbose("performing key confirmation over P2P channel")
	if err := crypto.SendConfirmation(ctx, p2pConn, keys, senderPub, kp.Public, false); err != nil {
		return nil, reportConfirmationErr(ctx, h, err, "Sender")
	}
	h.OnVerbose("key confirmation successful")
	reportProtocol(protocol, h)
	reportHybridSuite(seedRaw, h)

	// Encrypted stream (receiver writes with k_r2s, reads with k_s2r).
	h.OnVerbose("establishing encrypted stream")
	encStream, err := crypto.NewEncryptedStream(p2pConn, keys.ReceiverToSender, keys.SenderToReceiver)
	if err != nil {
		return nil, err
	}

	// Parallel TCP negotiation: if both sides support it and TCP won.
	// The receiver echoes RTT probes and exchanges counts with the sender.
	var frw transfer.FrameReadWriter = encStream
	var deadliner transfer.DeadlineSetter = p2pConn
	var multiStream *transfer.MultiStream
	canParallel := protocol == 3 && senderParallelTCP && estResult.TCPResult != nil && cfg.Parallel != 1
	if canParallel {
		h.OnVerbose("negotiating parallel TCP connections")
		pfrw, pd, negErr := negotiateReceiver(ctx, encStream, p2pConn, estResult.TCPResult,
			keys.ParallelRoot, seedRaw, cfg.Parallel,
			sessionID, senderPub, kp.Public,
			func(msg string) { h.OnVerbose(msg) })
		if negErr != nil {
			return nil, fmt.Errorf("parallel negotiation failed: %w", negErr)
		} else {
			frw = pfrw
			deadliner = pd
			if ms, ok := pfrw.(*transfer.MultiStream); ok {
				multiStream = ms
				h.OnParallelStreams(ms.StreamCount())
				defer ms.Close()
			}
		}
	}

	if rtc, ok := p2pConn.(*conn.WebRTCConn); ok && protocol == 3 && senderParallelWebRTC && cfg.Parallel != 1 {
		count := webRTCParallelLimit
		if cfg.Parallel > 0 {
			count = min(cfg.Parallel, webRTCParallelLimit)
		}
		h.OnVerbose("negotiating authenticated parallel WebRTC connections")
		ms, laneReport, e := negotiateWebRTC(ctx, rtc, encStream, keys, senderPub, kp.Public, false, count)
		if e != nil {
			return nil, fmt.Errorf("parallel WebRTC setup: %w", e)
		}
		reportParallelLanes(h, laneReport)
		if ms != nil {
			frw, deadliner, multiStream = ms, ms, ms
			h.OnParallelStreams(ms.StreamCount())
			defer ms.Close()
		}
	}

	// Close signaling — no longer needed after P2P + key confirmation.
	h.OnVerbose("closing signaling connection (P2P established)")
	sigClient.Close()

	// Protocol v3 continuously drains controls and applies receiver credits.
	var transportCloser io.Closer = p2pConn
	if multiStream != nil {
		transportCloser = multiStream
	}
	if protocol == 3 {
		sessionIO := transfer.NewSession(ctx, frw, transportCloser, false)
		defer sessionIO.Close()
		ctx = sessionIO.Context()
		frw = sessionIO
	}

	// Receive via pipe.
	startTime := time.Now()
	h.OnPhaseChanged(PhaseTransferring)
	pr, pw := io.Pipe()
	defer pr.Close()
	defer pw.Close()

	receiver := transfer.NewReceiver(frw)
	receiver.MaxBytes = cfg.MaxReceiveBytes
	receiver.AllowLegacyArchiveSizeMismatch = protocol == 2
	receiver.SetIdleTimeout(deadliner, 2*time.Minute)
	outputDone := make(chan error, 1)
	receiver.Finalize = func() error {
		// Verified EOF lets the sink finish before we await its commit result.
		pw.Close()
		select {
		case err := <-outputDone:
			return err
		case <-ctx.Done():
			return context.Cause(ctx)
		}
	}

	// Channel to learn metadata before consuming the pipe.
	metaCh := make(chan *transfer.Metadata, 1)
	receiver.OnMetadata = func(meta *transfer.Metadata) {
		h.OnMetadata(meta) // before the approver can run
		metaCh <- meta
	}

	errCh := make(chan recvResult, 1)
	go func() {
		meta, err := receiver.Receive(ctx, pw, func(recv uint64) {
			h.OnProgress(recv)
		})
		pw.CloseWithError(err)
		errCh <- recvResult{meta, err}
	}()

	// Write output.
	outDir := cfg.OutputDir
	if outDir == "" {
		outDir = "."
	}

	// Wait for metadata to decide consumption strategy.
	var meta *transfer.Metadata
	select {
	case meta = <-metaCh:
	case res := <-errCh:
		// Receiver failed before sending metadata.
		transfer.WriteCancel(frw, transfer.CancelError) // no-op if the peer ended it
		if res.err != nil {
			h.OnError(res.err.Error())
			return nil, res.err
		}
		// Unexpected: completed with no error but no metadata either.
		return nil, fmt.Errorf("transfer completed without metadata")
	case <-ctx.Done():
		// Close the pipe so the receiver goroutine unblocks and exits.
		// The cause says whether the peer canceled or was lost.
		pr.CloseWithError(context.Cause(ctx))
		return nil, context.Cause(ctx)
	}

	// Let an approving handler veto the transfer before anything is created
	// or consumed. Nothing has been written to disk or cfg.Writer yet: the
	// receiver goroutine only blocks on the pipe until we start reading it.
	if approver, ok := h.(MetadataApprover); ok {
		h.OnPhaseChanged(PhaseAwaitingApproval)
		offered := *meta // the approver gets a copy; it cannot alter the transfer
		aerr := approver.ApproveMetadata(ctx, &offered)
		if aerr != nil {
			err := rejectMetadata(ctx, aerr, pr, frw, outputDone, errCh)
			h.OnError(err.Error())
			return nil, err
		}
		h.OnPhaseChanged(PhaseTransferring)
		startTime = time.Now() // duration and speed exclude the wait
	}

	var tmpPath string
	var staged *archive.StagedExtraction
	var copyErr error

	if cfg.Writer != nil {
		// Caller-provided writer (e.g., stdout).
		_, copyErr = io.Copy(cfg.Writer, pr)
	} else if meta.IsFolder {
		// Stream tar directly into staging directory — no temp file needed.
		staged, copyErr = archive.Extract(pr, outDir, cfg.MaxExtractBytes)
		if copyErr == nil {
			// TAR has its own EOF marker; drain to the verified protocol EOF.
			_, copyErr = io.Copy(io.Discard, pr)
		}
	} else {
		// Single file: write to temp file.
		tmpFile, ferr := os.CreateTemp(outDir, "sp2p-recv-*")
		if ferr != nil {
			transfer.WriteCancel(frw, transfer.CancelError)
			pr.CloseWithError(ferr)
			return nil, fmt.Errorf("creating temp file: %w", ferr)
		}
		tmpPath = tmpFile.Name()
		_, copyErr = io.Copy(tmpFile, pr)
		closeErr := tmpFile.Close()
		if copyErr == nil {
			copyErr = closeErr
		}
	}

	if copyErr != nil {
		pr.CloseWithError(copyErr)
	} else {
		pr.Close()
	}

	// Only EOF from verification can reach publication successfully.
	meta.Name = filepath.Base(meta.Name)
	if meta.Name == "." || meta.Name == "/" || meta.Name == ".." {
		meta.Name = "received-file"
	}
	var savedPath string
	if copyErr == nil {
		if staged != nil {
			savedPath, copyErr = staged.CommitAs(meta.Name)
		} else if tmpPath != "" {
			savedPath, copyErr = safeRename(tmpPath, meta.Name, outDir)
			if copyErr == nil {
				tmpPath = ""
			}
		}
	}
	outputDone <- copyErr
	result := <-errCh
	cleanup := func() error {
		var cleanupErr error
		if tmpPath != "" {
			if err := os.Remove(tmpPath); err != nil && !os.IsNotExist(err) {
				cleanupErr = fmt.Errorf("cleanup failed; recover staging at %s: %w", tmpPath, err)
			}
		}
		if staged != nil {
			cleanupErr = errors.Join(cleanupErr, staged.Rollback())
		}
		return cleanupErr
	}
	// Send cancel if we errored out (best-effort).
	if result.err != nil {
		if ctx.Err() != nil {
			transfer.WriteCancel(frw, transfer.CancelUserAbort)
		} else {
			transfer.WriteCancel(frw, transfer.CancelError)
		}
		result.err = errors.Join(result.err, cleanup())
		h.OnError(result.err.Error())
		return nil, result.err
	}
	if copyErr != nil {
		transfer.WriteCancel(frw, transfer.CancelError)
		return nil, errors.Join(fmt.Errorf("writing output: %w", copyErr), cleanup())
	}

	totalBytes, _ := receiver.Stats()
	duration := time.Since(startTime)

	h.OnPhaseChanged(PhaseDone)
	h.OnComplete(totalBytes, duration)

	return &ReceiveResult{
		Metadata:   meta,
		TotalBytes: totalBytes,
		Duration:   duration,
		SavedPath:  savedPath,
	}, nil
}

// senderReconnectWait bounds how long a receiver keeps retrying while the
// sender is reconnecting (matches the server's default sender grace).
const senderReconnectWait = 10 * time.Minute

// notFoundRetryWait caps retries of a hinted session_not_found; a variable so
// tests can shrink it.
var notFoundRetryWait = 90 * time.Second

// signalingState reports a signaling state change to handlers that care.
func signalingState(h Handler, state string) {
	if sh, ok := h.(SignalingStateHandler); ok {
		sh.OnSignalingState(state)
	}
}

// senderRetryDelay returns how long to wait before re-joining: the server's
// retryAfterMs hint clamped to 1-15 s, or 2 s without one.
func senderRetryDelay(retryAfterMs int) time.Duration {
	if retryAfterMs <= 0 {
		return 2 * time.Second
	}
	return min(max(time.Duration(retryAfterMs)*time.Millisecond, time.Second), 15*time.Second)
}

// redialSender waits out the sender's reconnect, then dials, re-joins and
// re-sends the public key, retrying dial failures (the server may itself be
// restarting) until the deadline.
func redialSender(ctx context.Context, dial func() (*signal.Client, error), sendCrypto func(*signal.Client), e signal.Error, deadline time.Time) (*signal.Client, error) {
	delay := senderRetryDelay(e.RetryAfterMs)
	for {
		select {
		case <-time.After(delay):
		case <-ctx.Done():
			return nil, ctx.Err()
		}
		c, err := dial()
		if err == nil {
			sendCrypto(c)
			return c, nil
		}
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		if time.Now().Add(delay).After(deadline) {
			return nil, err
		}
	}
}

type recvResult struct {
	meta *transfer.Metadata
	err  error
}

// errDeclinedPipe is what the receiver goroutine sees when the metadata is
// rejected, so the sender gets a fixed, non-leaky failure reason.
var errDeclinedPipe = errors.New("receiver declined the transfer")

// rejectMetadata aborts a receive whose metadata was not approved and returns
// the error to report. If the context ended (user cancel, peer cancel or loss),
// that cause is returned alone; otherwise aerr is joined with
// ErrMetadataRejected. The receiver goroutine is unblocked either way and
// nothing has been created on disk.
func rejectMetadata(ctx context.Context, aerr error, pr *io.PipeReader, frw transfer.FrameReadWriter, outputDone chan<- error, errCh <-chan recvResult) error {
	ctxDone := ctx.Err() != nil
	_, isSession := frw.(*transfer.Session)
	if isSession && !ctxDone {
		// Session serializes writes. Send the decline before unblocking the
		// receiver goroutine, so its own finalize or write error cannot reach
		// the sender first.
		transfer.WriteError(frw, errDeclinedPipe.Error())
	}
	pr.CloseWithError(errDeclinedPipe)
	outputDone <- errDeclinedPipe // satisfies Finalize if the transfer has no data
	if isSession && !ctxDone {
		// Give the sender a moment to read the decline and close; closing the
		// transport now could surface a broken pipe on its side instead.
		timer := time.NewTimer(2 * time.Second)
		defer timer.Stop()
		select {
		case <-ctx.Done():
		case <-timer.C:
		}
	} else {
		// Plain encrypted stream: let the receiver goroutine finish (it may be
		// mid-write) before using the frame writer.
		timer := time.NewTimer(5 * time.Second)
		defer timer.Stop()
		select {
		case <-errCh:
			transfer.WriteCancel(frw, transfer.CancelUserAbort)
		case <-timer.C:
		case <-ctx.Done():
		}
	}
	if ctxDone {
		return context.Cause(ctx)
	}
	return errors.Join(ErrMetadataRejected, aerr)
}
