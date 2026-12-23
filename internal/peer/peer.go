// SPDX-License-Identifier: MIT

// Package peer establishes an authenticated peer connection for stream
// applications.  It deliberately has no file-transfer concepts: callers add
// their own encrypted application protocol on Result.Frames.
package peer

import (
	"context"
	"errors"
	"fmt"
	"io"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/zyno-io/sp2p/internal/conn"
	"github.com/zyno-io/sp2p/internal/crypto"
	"github.com/zyno-io/sp2p/internal/signal"
)

// Config describes one side of an authenticated stream session.  Create
// creates and displays a capability; otherwise Code joins an existing one.
// PromptRelay must be safe without a terminal.  A nil callback means relay is
// denied unless RelayOK is set.
type Config struct {
	ServerURL     string
	Code          string
	Create        bool
	LegacyCrypto  bool
	RelayOK       bool
	ClientVersion string
	Transport     string
	OnCode        func(string)
	OnPhase       func(string)
	OnStatus      func(conn.MethodStatus)
	// OnSignalingState reports "reconnecting"/"reconnected" (creator: the
	// share link survives signaling drops), "sender-reconnecting" and
	// "waiting-for-sender"
	// (joiner). Optional.
	OnSignalingState func(string)
	OnLog            func(string)
	PromptRelay      func(context.Context) conn.RelayAnswer
}

// Result owns the established physical connection and its encrypted frame
// layer.  Close is idempotent and releases the selected transport resources.
type Result struct {
	Conn     conn.P2PConn
	Frames   *crypto.EncryptedStream
	Protocol int

	closeOnce sync.Once
	closeFn   func()
}

// Close releases the P2P connection and all resources retained by the chosen
// connection method.
func (r *Result) Close() error {
	if r == nil {
		return nil
	}
	r.closeOnce.Do(r.closeFn)
	return nil
}

// SetDeadline forwards to the selected physical transport. It lets the stream
// handshake bound a blocked TCP/WebRTC read even when Result itself is passed
// as the stream's lifecycle closer.
func (r *Result) SetDeadline(t time.Time) error {
	if r == nil || r.Conn == nil {
		return io.ErrClosedPipe
	}
	return r.Conn.SetDeadline(t)
}

// Drain waits for a WebRTC DataChannel's buffered bytes to be acknowledged by
// SCTP. TCP has kernel FIN semantics and does not expose a comparable buffer,
// so it returns immediately there. Stream uses this only for graceful terminal
// controls before cleanup closes the physical connection.
func (r *Result) Drain(ctx context.Context) error {
	if r == nil || r.Conn == nil {
		return io.ErrClosedPipe
	}
	buffered, ok := r.Conn.(interface{ BufferedAmount() uint64 })
	if !ok {
		return nil
	}
	ticker := time.NewTicker(10 * time.Millisecond)
	defer ticker.Stop()
	for buffered.BufferedAmount() != 0 {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ticker.C:
		}
	}
	return nil
}

// Open creates or joins a session, verifies the candidate and transcript, and
// returns only an authenticated v3 encrypted transport.  In particular it
// never downgrades a stream session to the legacy file protocol.
func Open(ctx context.Context, cfg Config) (*Result, error) {
	if cfg.ServerURL == "" {
		return nil, fmt.Errorf("signaling server URL is required")
	}
	if !cfg.Create && cfg.Code == "" {
		return nil, fmt.Errorf("stream code is required when joining")
	}
	logf := func(format string, args ...any) {
		if cfg.OnLog != nil {
			cfg.OnLog(fmt.Sprintf(format, args...))
		}
	}
	phase := func(name string) {
		if cfg.OnPhase != nil {
			cfg.OnPhase(name)
		}
	}

	var sessionID string
	var seedEncoded string
	var seedRaw []byte
	var err error
	if cfg.Create {
		seedEncoded, seedRaw, err = crypto.GenerateTransferSeed(cfg.LegacyCrypto)
		if err != nil {
			return nil, fmt.Errorf("generating stream seed: %w", err)
		}
	} else {
		sessionID, seedEncoded, err = crypto.ParseCode(cfg.Code)
		if err != nil {
			return nil, fmt.Errorf("parsing stream code: %w", err)
		}
		seedRaw, err = crypto.DecodeTransferSeed(seedEncoded)
		if err != nil {
			return nil, fmt.Errorf("decoding stream seed: %w", err)
		}
	}

	phase("connecting")
	var client *signal.Client
	// relayWatch is created as soon as the peer is known, so a peer-left
	// before P2P setup is never left unread in the signaling queue.
	var relayWatch *conn.RelayWatch
	defer func() {
		if relayWatch != nil {
			relayWatch.Close()
		}
	}()
	var link *signal.SenderLink
	var welcome signal.Welcome
	if cfg.Create {
		var w *signal.Welcome
		link, w, err = signal.OpenSenderLink(ctx, cfg.ServerURL, signal.Hello{
			Version: signal.ProtocolVersion, ClientType: signal.ClientTypeCLI,
			ClientOS: runtime.GOOS, ClientArch: runtime.GOARCH,
		}, cfg.OnSignalingState)
		if err != nil {
			return nil, mapLinkError(err)
		}
		defer link.Close()
		client = link.Client()
		welcome = *w
		sessionID = welcome.SessionID
		code := crypto.FormatCode(sessionID, seedEncoded)
		phase("registered")
		if cfg.OnCode != nil {
			cfg.OnCode(code)
		}
	} else {
		client, welcome, err = joinSession(ctx, cfg, sessionID, logf)
		if err != nil {
			return nil, err
		}
		defer func() { client.Close() }()
		relayWatch = conn.WatchRelay(client)
	}

	phase("key_exchange")
	var senderPub, receiverPub []byte
	var keys *crypto.DerivedKeys
	peerType := welcome.PeerClientType
	if cfg.Create {
		kp, err := crypto.GenerateTransferKeyPair()
		if err != nil {
			return nil, err
		}
		var pj *signal.PeerJoined
		client, pj, err = link.WaitForPeer(ctx)
		if err != nil {
			return nil, mapLinkError(err)
		}
		relayWatch = conn.WatchRelay(client)
		welcome = *link.Welcome() // a resume may have refreshed ICE/TURN info
		exchange, joinedType, err := waitKeyExchange(ctx, client, relayWatch, pj.ClientType)
		if err != nil {
			return nil, err
		}
		peerType = joinedType
		phase("peer_joined")
		senderPub, receiverPub = kp.Public, exchange.PublicKey
		var ciphertext []byte
		keys, ciphertext, err = crypto.DeriveSenderKeys(kp, receiverPub, exchange.MLKEM768, seedRaw, sessionID)
		if err != nil {
			return nil, fmt.Errorf("deriving stream keys: %w", err)
		}
		if err := sendKeyExchange(ctx, client, senderPub, ciphertext); err != nil {
			return nil, err
		}
	} else {
		receiver, err := crypto.GenerateTransferReceiver(seedRaw)
		if err != nil {
			return nil, err
		}
		if err := sendKeyExchange(ctx, client, receiver.Public, receiver.KEMPublic); err != nil {
			return nil, err
		}
		exchange, _, err := waitKeyExchange(ctx, client, relayWatch, peerType)
		if err != nil {
			return nil, err
		}
		senderPub, receiverPub = exchange.PublicKey, receiver.Public
		keys, err = receiver.DeriveKeys(senderPub, exchange.MLKEM768, seedRaw, sessionID)
		if err != nil {
			return nil, fmt.Errorf("deriving stream keys: %w", err)
		}
	}
	protocol, err := crypto.TransferProtocol(senderPub, receiverPub)
	if err != nil {
		return nil, err
	}
	if protocol != 3 {
		return nil, fmt.Errorf("stream peer does not support authenticated protocol v3")
	}

	// TURN credentials, even if present in Welcome, are never used for the
	// initial direct race. Relay must remain behind the explicit authenticated
	// retry and local-consent path below.
	stun, _ := iceServers(welcome.ICEServers)
	phase("p2p_connecting")
	connCfg := conn.ConnectConfig{
		SignalClient: client, IsSender: cfg.Create, STUNServers: stun,
		PeerClientType: peerType, Transport: cfg.Transport,
		DevMode: cfg.ClientVersion == "dev", OnStatus: cfg.OnStatus, OnLog: cfg.OnLog,
		Authenticate: func(attempt context.Context, candidate conn.P2PConn) (func(context.Context) error, error) {
			return crypto.AuthenticateCandidate(attempt, candidate, keys, senderPub, receiverPub, cfg.Create)
		},
	}
	result, err := establish(ctx, client, relayWatch, cfg, connCfg, welcome.TURNAvailable, logf)
	if err != nil {
		return nil, err
	}
	cleanup := func() {
		result.Conn.Close()
		if result.TCPResult != nil && result.TCPResult.Cleanup != nil {
			result.TCPResult.Cleanup()
		}
	}
	if err := crypto.SendConfirmation(ctx, result.Conn, keys, senderPub, receiverPub, cfg.Create); err != nil {
		cleanup()
		return nil, fmt.Errorf("confirming stream keys: %w", err)
	}
	if crypto.UsesHybrid(seedRaw) {
		logf("authenticated hybrid key exchange: X25519 + ML-KEM-768")
	} else {
		logf("authenticated legacy key exchange: X25519")
	}
	var writeKey, readKey []byte
	if cfg.Create {
		writeKey, readKey = keys.SenderToReceiver, keys.ReceiverToSender
	} else {
		writeKey, readKey = keys.ReceiverToSender, keys.SenderToReceiver
	}
	frames, err := crypto.NewEncryptedStream(result.Conn, writeKey, readKey)
	if err != nil {
		cleanup()
		return nil, fmt.Errorf("creating encrypted stream: %w", err)
	}
	if link != nil {
		closeCtx, cancel := context.WithTimeout(ctx, time.Second)
		link.CloseDone(closeCtx)
		cancel()
	}
	phase("p2p_connected")
	return &Result{Conn: result.Conn, Frames: frames, Protocol: protocol, closeFn: cleanup}, nil
}

// mapLinkError turns sender-link errors into this package's plain-text form.
func mapLinkError(err error) error {
	var se *signal.ServerError
	if errors.As(err, &se) {
		switch se.Code {
		case signal.ErrCodeResumeRejected, signal.ErrCodeSessionIDTaken:
			return fmt.Errorf("the server no longer recognizes this link (it may have restarted without its saved key); start a new transfer")
		}
		if se.Code == signal.ErrCodeVersionMismatch {
			return fmt.Errorf("unsupported signaling protocol; upgrade the peer/server")
		}
		return fmt.Errorf("signaling server error: %s", se.Message)
	}
	return err
}

// senderReconnectWait bounds how long a joiner keeps retrying while the
// sender is reconnecting.
const senderReconnectWait = 10 * time.Minute

// notFoundRetryWait caps retries of a hinted session_not_found; a variable so
// tests can shrink it.
var notFoundRetryWait = 90 * time.Second

// senderReconnectingError is the retryable join rejection.
type senderReconnectingError struct {
	retryAfterMs int
	notFound     bool // hinted session_not_found rather than sender_reconnecting
	message      string
}

func (e *senderReconnectingError) Error() string {
	return "signaling server error: the sender is reconnecting; try again shortly"
}

// joinSession connects, joins and waits for the Welcome, retrying while the
// sender's link is reconnecting.
func joinSession(ctx context.Context, cfg Config, sessionID string, logf func(string, ...any)) (*signal.Client, signal.Welcome, error) {
	var reconnectDeadline, notFoundDeadline time.Time
	for {
		client, err := signal.Connect(ctx, cfg.ServerURL)
		if err != nil {
			// Dial failures are retried while any retry window is open.
			deadline := reconnectDeadline
			if notFoundDeadline.After(deadline) {
				deadline = notFoundDeadline
			}
			if !deadline.IsZero() && ctx.Err() == nil && time.Now().Before(deadline) {
				if err := sleepCtx(ctx, 2*time.Second); err != nil {
					return nil, signal.Welcome{}, err
				}
				continue
			}
			return nil, signal.Welcome{}, fmt.Errorf("connecting to signaling server: %w", err)
		}
		if err := client.Send(ctx, signal.TypeJoin, signal.Join{
			Version: signal.ProtocolVersion, SessionID: sessionID, ClientType: signal.ClientTypeCLI,
			ClientOS: runtime.GOOS, ClientArch: runtime.GOARCH,
		}); err != nil {
			client.Close()
			return nil, signal.Welcome{}, fmt.Errorf("joining session: %w", err)
		}
		welcome, err := waitWelcome(ctx, client)
		if err == nil {
			return client, welcome, nil
		}
		client.Close()
		var rec *senderReconnectingError
		if !errors.As(err, &rec) {
			return nil, signal.Welcome{}, err
		}
		if rec.notFound {
			if notFoundDeadline.IsZero() {
				notFoundDeadline = time.Now().Add(notFoundRetryWait)
				logf("session not found yet; retrying join")
				if cfg.OnSignalingState != nil {
					cfg.OnSignalingState("waiting-for-sender")
				}
			}
		} else if reconnectDeadline.IsZero() {
			reconnectDeadline = time.Now().Add(senderReconnectWait)
			logf("sender is reconnecting; retrying join")
			if cfg.OnSignalingState != nil {
				cfg.OnSignalingState("sender-reconnecting")
			}
		}
		delay := 2 * time.Second
		if rec.retryAfterMs > 0 {
			delay = min(max(time.Duration(rec.retryAfterMs)*time.Millisecond, time.Second), 15*time.Second)
		}
		deadline := reconnectDeadline
		if rec.notFound {
			deadline = notFoundDeadline
		}
		if !time.Now().Add(delay).Before(deadline) {
			if rec.notFound {
				return nil, signal.Welcome{}, fmt.Errorf("signaling server error: %s", rec.message)
			}
			return nil, signal.Welcome{}, fmt.Errorf("the sender did not reconnect in time")
		}
		if err := sleepCtx(ctx, delay); err != nil {
			return nil, signal.Welcome{}, err
		}
	}
}

func sleepCtx(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-t.C:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func waitWelcome(ctx context.Context, client *signal.Client) (signal.Welcome, error) {
	select {
	case env := <-client.Incoming:
		if env == nil {
			return signal.Welcome{}, fmt.Errorf("signaling connection lost")
		}
		if env.Type == signal.TypeError {
			var e signal.Error
			if env.ParsePayload(&e) == nil {
				if e.Code == signal.ErrCodeSenderReconnecting {
					return signal.Welcome{}, &senderReconnectingError{retryAfterMs: e.RetryAfterMs}
				}
				if e.Code == signal.ErrCodeSessionNotFound && e.RetryAfterMs > 0 {
					return signal.Welcome{}, &senderReconnectingError{retryAfterMs: e.RetryAfterMs, notFound: true, message: e.Message}
				}
			}
			return signal.Welcome{}, signalError(env)
		}
		if env.Type != signal.TypeWelcome {
			return signal.Welcome{}, fmt.Errorf("unexpected signaling message: %s", env.Type)
		}
		var welcome signal.Welcome
		if err := env.ParsePayload(&welcome); err != nil {
			return signal.Welcome{}, fmt.Errorf("parsing welcome: %w", err)
		}
		return welcome, nil
	case <-ctx.Done():
		return signal.Welcome{}, ctx.Err()
	}
}

func sendKeyExchange(ctx context.Context, client *signal.Client, public, kem []byte) error {
	if err := client.Send(ctx, signal.TypeCrypto, signal.CryptoExchange{PublicKey: public, MLKEM768: kem}); err != nil {
		return fmt.Errorf("sending key exchange: %w", err)
	}
	return nil
}

func waitKeyExchange(ctx context.Context, client *signal.Client, watch *conn.RelayWatch, peerType string) (signal.CryptoExchange, string, error) {
	for {
		select {
		case env := <-client.Incoming:
			if env == nil {
				return signal.CryptoExchange{}, "", fmt.Errorf("signaling connection lost")
			}
			switch env.Type {
			case signal.TypePeerJoined:
				var joined signal.PeerJoined
				if err := env.ParsePayload(&joined); err != nil {
					return signal.CryptoExchange{}, "", fmt.Errorf("parsing peer join: %w", err)
				}
				peerType = joined.ClientType
			case signal.TypeCrypto:
				var exchange signal.CryptoExchange
				if err := env.ParsePayload(&exchange); err != nil {
					return signal.CryptoExchange{}, "", fmt.Errorf("parsing peer key: %w", err)
				}
				if len(exchange.PublicKey) != crypto.KeySize {
					return signal.CryptoExchange{}, "", fmt.Errorf("invalid peer public key")
				}
				return exchange, peerType, nil
			case signal.TypePeerLeft:
				return signal.CryptoExchange{}, "", fmt.Errorf("peer disconnected")
			case signal.TypeError:
				return signal.CryptoExchange{}, "", signalError(env)
			}
		case <-watch.Left():
			return signal.CryptoExchange{}, "", fmt.Errorf("peer disconnected")
		case <-ctx.Done():
			return signal.CryptoExchange{}, "", ctx.Err()
		}
	}
}

func establish(ctx context.Context, client *signal.Client, relayWatch *conn.RelayWatch, cfg Config, connCfg conn.ConnectConfig, turnAvailable bool, logf func(string, ...any)) (*conn.EstablishResult, error) {
	defer relayWatch.Close()

	attemptCtx := relayWatch.AttemptContext(ctx)
	result, err := conn.Establish(attemptCtx, connCfg)
	if err != nil && relayWatch.PeerLeft() {
		closeEstablishResult(result)
		return nil, fmt.Errorf("peer disconnected")
	}
	if err == nil {
		return result, nil
	}
	if ctx.Err() == nil {
		if wErr := relayWatch.Err(); wErr != nil {
			// Attempt 1 was cut short by (or, for signaling loss, merely
			// coincided with) something other than a plain peer-left
			// (handled above) or genuine cancellation of ctx itself: report
			// what actually happened instead of the bare context-canceled
			// attemptCtx's own cancellation would otherwise surface.
			closeEstablishResult(result)
			return nil, mapRelayErr(wErr)
		}
	}
	if !turnAvailable || cfg.Transport == conn.TransportTCP {
		if ctx.Err() == nil && relayWatch.PeerRequestedRelay() {
			// The peer gave up on its own direct attempt and asked to retry
			// via relay (cutting our attempt 1 short via AttemptContext),
			// but we won't be attempting relay ourselves: report a clear
			// failure instead of the bare context-canceled attemptCtx
			// cancellation that would otherwise surface here.
			closeEstablishResult(result)
			return nil, mapRelayErr(&conn.PeerRelayUnusableError{TCPOnly: cfg.Transport == conn.TransportTCP})
		}
		return nil, err
	}
	logf("direct connection failed; requesting TURN relay")
	connCfg.Transport = conn.TransportWebRTC
	result, err = conn.RetryWithRelay(ctx, client, relayWatch, connCfg, conn.RelayOptions{
		RelayOK: cfg.RelayOK,
		Prompt:  cfg.PromptRelay,
		OnLog:   cfg.OnLog,
	})
	if err != nil {
		return nil, mapRelayErr(err)
	}
	return result, nil
}

// mapRelayErr turns a conn.RetryWithRelay error into peer's plain-text
// contract: since this package has no separate user-facing message channel
// (unlike flow.Handler.OnError), err.Error() itself is what a human sees. It
// wraps rather than replaces the original error so errors.Is(err,
// conn.ErrPeerDeclinedRelay) still matches further up the call chain (e.g.
// internal/cli/machine.go's peer_relay_denied code for tunnel/rsync).
func mapRelayErr(err error) error {
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return err
	}
	var declined *conn.PeerDeclinedRelayError
	switch {
	case errors.As(err, &declined):
		text := "direct connection failed and the peer declined the relay"
		if declined.Reason == signal.RelayDeniedUnavailable {
			text = "direct connection failed and the peer could not be asked to allow the relay; they can rerun sp2p with -allow-relay"
		}
		return &relayTextError{text: text, err: err}
	case errors.Is(err, conn.ErrPeerLeft):
		return &relayTextError{text: "peer disconnected", err: err}
	case errors.Is(err, conn.ErrPeerRelayTimeout):
		return &relayTextError{text: "timed out waiting for the peer to allow the relay", err: err}
	case errors.Is(err, conn.ErrSignalingLost):
		return &relayTextError{text: "signaling connection lost", err: err}
	case errors.Is(err, conn.ErrTURNCredentialsTimeout):
		return &relayTextError{text: "server did not provide TURN credentials", err: err}
	case errors.Is(err, conn.ErrRelayNotAllowed):
		return &relayTextError{text: "direct connection failed and relay was not allowed", err: err}
	case errors.Is(err, conn.ErrPeerRelayUnusable):
		return &relayTextError{text: err.Error(), err: err}
	}
	return err
}

// relayTextError pairs a friendly, human-facing message with an underlying
// error that errors.Is/errors.As can still traverse.
type relayTextError struct {
	text string
	err  error
}

func (e *relayTextError) Error() string { return e.text }
func (e *relayTextError) Unwrap() error { return e.err }

func closeEstablishResult(result *conn.EstablishResult) {
	if result == nil {
		return
	}
	if result.Conn != nil {
		_ = result.Conn.Close()
	}
	if result.TCPResult != nil && result.TCPResult.Cleanup != nil {
		result.TCPResult.Cleanup()
	}
}

func iceServers(servers []signal.ICEServer) ([]string, []conn.TURNServer) {
	var stun []string
	var turn []conn.TURNServer
	for _, server := range servers {
		isTurn := false
		for _, url := range server.URLs {
			if strings.HasPrefix(url, "turn:") || strings.HasPrefix(url, "turns:") {
				isTurn = true
				break
			}
		}
		if isTurn {
			turn = append(turn, conn.TURNServer{URLs: server.URLs, Username: server.Username, Credential: server.Credential})
		} else {
			stun = append(stun, server.URLs...)
		}
	}
	if len(stun) == 0 {
		stun = conn.DefaultSTUNServers()
	}
	return stun, turn
}

func signalError(env *signal.Envelope) error {
	var message signal.Error
	if err := env.ParsePayload(&message); err != nil {
		return fmt.Errorf("malformed signaling error")
	}
	if message.Code == signal.ErrCodeVersionMismatch {
		return fmt.Errorf("unsupported signaling protocol; upgrade the peer/server")
	}
	return fmt.Errorf("signaling server error: %s", message.Message)
}

// Ensure conn.P2PConn remains the only transport requirement exposed here.
var _ io.Closer = (*Result)(nil)
