// SPDX-License-Identifier: MIT

package flow

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"runtime"
	"sync"
	"time"

	"github.com/zyno-io/sp2p/internal/conn"
	"github.com/zyno-io/sp2p/internal/crypto"
	"github.com/zyno-io/sp2p/internal/semver"
	"github.com/zyno-io/sp2p/internal/signal"
	"github.com/zyno-io/sp2p/internal/transfer"
)

// SendConfig holds configuration for the send flow.
type SendConfig struct {
	ServerURL          string             // WebSocket URL for signaling server
	BaseURL            string             // Public base URL for share links
	Meta               *transfer.Metadata // File metadata (from PrepareInput)
	Reader             io.Reader          // File data source
	LegacyCrypto       bool               // Create an unversioned link for an older receiver
	RelayOK            bool               // Allow TURN relay without prompting
	ClientVersion      string             // Client version for update check
	ClientApp          string             // native host app id ("desktop", "ios", "android"); empty for the CLI
	CompressLevel      int                // zstd compression level (0=disabled, 1-9)
	Transport          string             // conn.TransportAuto, conn.TransportTCP, or conn.TransportWebRTC
	Parallel           int                // connections: 0=auto, 1=single, 2-6=request count (WebRTC auto uses up to 8)
	MaxRearms          int                // re-arm the share link up to this many times after a pairing fails before key confirmation (0=off: the send fails)
	KeyExchangeTimeout time.Duration      // with MaxRearms > 0: how long a joined peer may take to send its key exchange (0=30s)
}

// Send runs the complete send orchestration.
func Send(ctx context.Context, cfg SendConfig, h Handler) error {
	meta := cfg.Meta
	streamedArchive := meta.IsFolder && meta.StreamMode
	preferTCP := cfg.Transport == conn.TransportAuto && (streamedArchive || meta.Size >= tcpPreferThreshold)
	autoParallel := streamedArchive || meta.Size >= parallelMinFileSize

	// Generate encryption seed.
	seedEncoded, seedRaw, err := crypto.GenerateTransferSeed(cfg.LegacyCrypto)
	if err != nil {
		return fmt.Errorf("generating seed: %w", err)
	}

	// Connect to signaling server.
	h.OnVerbose(fmt.Sprintf("connecting to signaling server: %s", cfg.ServerURL))
	h.OnPhaseChanged(PhaseConnecting)
	var onState func(string)
	if sh, ok := h.(SignalingStateHandler); ok {
		onState = sh.OnSignalingState
	}
	link, welcome, err := signal.OpenSenderLink(ctx, cfg.ServerURL, signal.Hello{
		Version:    signal.ProtocolVersion,
		ClientType: signal.ClientTypeCLI,
		ClientOS:   runtime.GOOS,
		ClientArch: runtime.GOARCH,
		ClientApp:  cfg.ClientApp,
	}, onState)
	if err != nil {
		return senderLinkError(err, h)
	}
	defer link.Close()

	sessionID := welcome.SessionID
	iceServers := welcome.ICEServers
	turnAvailable := welcome.TURNAvailable
	// Prefer client-configured URL (from -server or -url flag) over the
	// server's canonical URL, since the client knows the address it
	// actually connected to (e.g., LAN IP vs localhost).
	baseURL := cfg.BaseURL
	if baseURL == "" {
		baseURL = welcome.BaseURL
	}
	if semver.IsNewer(cfg.ClientVersion, welcome.ServerVersion) {
		h.OnUpdateAvailable(cfg.ClientVersion, welcome.ServerVersion)
	}
	h.OnVerbose(fmt.Sprintf("session %s: %d ICE servers, TURN available: %v", sessionID, len(iceServers), turnAvailable))

	// Encrypt and send file-info preview (best-effort). The link re-sends it
	// after a resume.
	if metaJSON, err := json.Marshal(meta); err == nil {
		if encBlob, err := crypto.EncryptFileInfo(seedRaw, metaJSON); err == nil {
			encoded := base64.StdEncoding.EncodeToString(encBlob)
			link.SetFileInfo(ctx, signal.FileInfo{Data: encoded})
		}
	}

	// Display transfer code.
	h.OnPhaseChanged(PhaseRegistered)
	code := crypto.FormatCode(sessionID, seedEncoded)
	h.OnTransferCode(code, baseURL)
	reportLinkExpiry(h, link.ExpiresAt())

	// Pairing: wait for a peer, exchange keys, establish P2P and confirm the
	// keys. With MaxRearms > 0 a failure before key confirmation re-arms the
	// same link for the next receiver; otherwise it ends the send.
	var (
		sigClient          *signal.Client
		kp                 *crypto.KeyPair
		keys               *crypto.DerivedKeys
		receiverPub        []byte
		protocol           int
		peerParallelTCP    bool
		peerParallelWebRTC bool
		estResult          *conn.EstablishResult
	)
	linkOpen := true // the link has not yet been closed or abandoned
	if cfg.MaxRearms > 0 {
		// A re-arming sender owns its link's fate: any failure before the
		// P2P handoff cancels it instead of leaving it detached.
		defer func() {
			if linkOpen {
				link.Cancel()
			}
		}()
	}
	rearms := 0
	for {
		var ph *pairingHandler
		ah := h
		if cfg.MaxRearms > 0 && link.CanRearm() {
			ph = &pairingHandler{Handler: h}
			ah = ph
		}
		err := func() (err error) {
			// Everything the attempt touches is local to it, so a stale
			// attempt's lingering goroutines can never affect the next one.
			var (
				akp         *crypto.KeyPair
				akeys       *crypto.DerivedKeys
				arecv       []byte
				aproto      int
				aTCP, aWRTC bool
				asig        *signal.Client
				aest        *conn.EstablishResult
				amethodMu   sync.Mutex
				amethod     string
			)
			ah.OnVerbose("generating X25519 key pair")
			akp, err = crypto.GenerateTransferKeyPair()
			if err != nil {
				return &terminalPairing{err}
			}
			// Wait for peer (resuming the signaling session if it drops).
			var pj *signal.PeerJoined
			asig, pj, err = link.WaitForPeer(ctx)
			if err != nil {
				linkOpen = false
				return &terminalPairing{senderLinkError(err, h)}
			}
			// A resume may have refreshed ICE servers and TURN availability.
			welcome = link.Welcome()
			iceServers = welcome.ICEServers
			turnAvailable = welcome.TURNAvailable
			// Watch relay-retry, relay-denied and peer-left from here on, so a
			// peer-left between key exchange and P2P setup is never left unread (the
			// server keeps a resumable sender's socket open after the receiver goes).
			relayWatch := conn.WatchRelay(asig)
			defer relayWatch.Close()
			peerClientType := pj.ClientType
			if peers, ok := h.(PeerHandler); ok {
				peers.OnPeerClientType(peerClientType)
			}
			ah.OnVerbose(fmt.Sprintf("peer joined (clientType=%s)", peerClientType))
			ah.OnPhaseChanged(PhasePeerJoined)
			ah.OnPhaseChanged(PhaseKeyExchange)

			var peerExchange signal.CryptoExchange
			var timeout <-chan time.Time
			if ph != nil {
				// A stranger that joins and stays silent must not hold the
				// link forever.
				wait := cfg.KeyExchangeTimeout
				if wait <= 0 {
					wait = defaultKeyExchangeTimeout
				}
				t := time.NewTimer(wait)
				defer t.Stop()
				timeout = t.C
			}
			for arecv == nil {
				select {
				case env := <-asig.Incoming:
					if env == nil {
						return conn.ErrSignalingLost
					}
					switch env.Type {
					case signal.TypeCrypto:
						if err := env.ParsePayload(&peerExchange); err != nil {
							return fmt.Errorf("parsing crypto: %w", err)
						}
						if len(peerExchange.PublicKey) != crypto.KeySize {
							return fmt.Errorf("invalid receiver public key")
						}
						arecv = peerExchange.PublicKey
						aTCP = peerExchange.ParallelTCPV3
						aWRTC = peerExchange.ParallelWebRTC
					case signal.TypePeerLeft:
						ah.OnError("Receiver disconnected")
						return conn.ErrPeerLeft
					case signal.TypeError:
						var e signal.Error
						if err := env.ParsePayload(&e); err != nil {
							return &terminalPairing{fmt.Errorf("server error (malformed payload)")}
						}
						return &terminalPairing{signalingError(e)}
					}
				case <-relayWatch.Left():
					ah.OnError("Receiver disconnected")
					return conn.ErrPeerLeft
				case <-timeout:
					return errKeyExchangeTimeout
				case <-ctx.Done():
					return ctx.Err()
				}
			}

			aproto, err = crypto.TransferProtocol(akp.Public, arecv)
			if err != nil {
				return err
			}
			var kemCiphertext []byte
			akeys, kemCiphertext, err = crypto.DeriveSenderKeys(akp, arecv, peerExchange.MLKEM768, seedRaw, sessionID)
			if err != nil {
				return fmt.Errorf("encryption handshake failed: %w", err)
			}
			if err := asig.Send(ctx, signal.TypeCrypto, signal.CryptoExchange{
				PublicKey:      akp.Public,
				MLKEM768:       kemCiphertext,
				ParallelTCPV3:  peerClientType == signal.ClientTypeCLI && cfg.Parallel != 1,
				ParallelWebRTC: cfg.Parallel != 1,
				PreferTCP:      preferTCP,
			}); err != nil {
				return fmt.Errorf("sending key exchange response: %w", err)
			}
			ah.OnVerifyCode(akeys.VerifyCode)

			// Establish P2P connection.
			ah.OnPhaseChanged(PhaseP2PConnecting)
			stunServers, _ := iceServersToConn(iceServers)
			ah.OnVerbose(fmt.Sprintf("starting P2P connection with %d STUN servers", len(stunServers)))
			onStatus := func(s conn.MethodStatus) {
				if s.State == "connected" {
					amethodMu.Lock()
					amethod = s.Method
					amethodMu.Unlock()
				}
				ah.OnConnectionStatus(s)
			}
			onLog := func(msg string) { ah.OnVerbose(msg) }

			// relayWatch (created after the peer joined) keeps these signals out of
			// processSignaling, and cancels attempt 1 the instant the peer reaches
			// its own relay step or leaves.
			connCfg := conn.ConnectConfig{
				SignalClient:   asig,
				IsSender:       true,
				STUNServers:    stunServers,
				PeerClientType: peerClientType,
				Transport:      cfg.Transport,
				OnStatus:       onStatus,
				OnLog:          onLog,
				DevMode:        cfg.ClientVersion == "dev",
			}
			if preferTCP {
				// Selection is sender-led after candidate authentication for CLI peers.
				connCfg.TCPPreferWait = tcpPreferWait
				ah.OnVerbose(fmt.Sprintf("TCP preferred, will wait %v for TCP if WebRTC connects first", tcpPreferWait))
			}
			// Client type is only an unauthenticated transport hint, never an auth gate.
			if aproto == 3 {
				connCfg.Authenticate = func(ctx context.Context, c conn.P2PConn) (func(context.Context) error, error) {
					ah.OnVerbose("authenticating v3 connection candidate")
					return crypto.AuthenticateCandidate(ctx, c, akeys, akp.Public, arecv, true)
				}
			}
			attemptCtx := relayWatch.AttemptContext(ctx)
			aest, err = conn.Establish(attemptCtx, connCfg)
			// With a connection in hand, a closed signaling connection on the
			// other side does not matter: see conn.RelayWatch.AttemptContext.
			if err != nil && relayWatch.PeerLeft() {
				closeEstablishResult(aest)
				aest = nil
				ah.OnError("Receiver disconnected")
				return conn.ErrPeerLeft
			}
			if err != nil && ctx.Err() == nil {
				if wErr := relayWatch.Err(); wErr != nil {
					// Attempt 1 was cut short by (or, for signaling loss, merely
					// coincided with) something other than a plain peer-left
					// (handled above) or genuine cancellation of ctx itself: report
					// what actually happened — e.g. "the receiver declined the
					// relay" or "Signaling server disconnected" — instead of the
					// bare context-canceled attemptCtx's own cancellation would
					// otherwise surface.
					closeEstablishResult(aest)
					aest = nil
					return reportRelayWatchErr(ah, wErr, "receiver")
				}
			}
			if err != nil && turnAvailable && cfg.Transport != conn.TransportTCP {
				// TURN relay requires WebRTC; do not re-enable TCP or keep its preference delay.
				connCfg.Transport = conn.TransportWebRTC
				connCfg.TCPPreferWait = 0
				aest, err = retryWithRelay(ctx, asig, relayWatch, cfg.RelayOK, ah, connCfg, "receiver")
			} else if err != nil && ctx.Err() == nil && relayWatch.PeerRequestedRelay() {
				// The receiver gave up on its own direct attempt and asked to retry
				// via relay (cutting our attempt 1 short via AttemptContext), but we
				// won't be attempting relay ourselves (no TURN available, or
				// -transport tcp forces a transport relay can't use): report a
				// clear failure instead of the bare context-canceled attemptCtx
				// cancellation that would otherwise surface here.
				closeEstablishResult(aest)
				aest = nil
				return reportRelayWatchErr(ah, &conn.PeerRelayUnusableError{TCPOnly: cfg.Transport == conn.TransportTCP}, "receiver")
			}
			if err != nil {
				return err
			}
			// The connection is established: relayWatch is no longer needed. Close
			// it now (the deferred Close above becomes a no-op) so its
			// AttemptContext goroutine exits right after this attempt instead of
			// lingering for the rest of the transfer.
			relayWatch.Close()
			reportSelected(ah, aest)
			ah.OnPhaseChanged(PhaseP2PConnected)

			// If a large file ended up on WebRTC despite the TCP preference window,
			// suggest the user force TCP next time.
			amethodMu.Lock()
			method := amethod
			amethodMu.Unlock()
			if preferTCP && method == "WebRTC" {
				ah.OnVerbose("tip: for faster throughput, use -transport tcp (WebRTC is limited by SCTP congestion control)")
			}

			// Key confirmation.
			ah.OnVerbose("performing key confirmation over P2P channel")
			if err := crypto.SendConfirmation(ctx, aest.Conn, akeys, akp.Public, arecv, true); err != nil {
				closeEstablishResult(aest)
				aest = nil
				return reportConfirmationErr(ctx, ah, err, "Receiver")
			}
			kp, keys, receiverPub, protocol = akp, akeys, arecv, aproto
			peerParallelTCP, peerParallelWebRTC = aTCP, aWRTC
			sigClient, estResult = asig, aest
			return nil
		}()
		if err == nil {
			break
		}
		if ph != nil {
			if reason, ok := classifyPairing(err); ok && ctx.Err() == nil && rearms < cfg.MaxRearms {
				rearms++
				h.OnVerbose(fmt.Sprintf("pairing failed (%v); re-arming share link (%d/%d)", err, rearms, cfg.MaxRearms))
				if rh, ok := h.(RearmHandler); ok {
					rh.OnRearm(reason, rearms, cfg.MaxRearms)
				}
				if rerr := link.Rearm(ctx); rerr != nil {
					linkOpen = false
					return senderLinkError(rerr, h)
				}
				h.OnPhaseChanged(PhaseRegistered)
				continue
			}
			ph.flush()
		}
		return err
	}
	p2pConn := estResult.Conn
	defer p2pConn.Close()
	// Ensure TCP resources (listener, UPnP) are cleaned up.
	if estResult.TCPResult != nil && estResult.TCPResult.Cleanup != nil {
		defer estResult.TCPResult.Cleanup()
	}

	h.OnVerbose("key confirmation successful")
	reportProtocol(protocol, h)
	reportHybridSuite(seedRaw, h)

	// Encrypted stream.
	h.OnVerbose("establishing encrypted stream")
	encStream, err := crypto.NewEncryptedStream(p2pConn, keys.SenderToReceiver, keys.ReceiverToSender)
	if err != nil {
		return err
	}

	// Parallel TCP negotiation: if both sides support it and TCP won.
	var frw transfer.FrameReadWriter = encStream
	var deadliner transfer.DeadlineSetter = p2pConn
	var multiStream *transfer.MultiStream
	canParallel := protocol == 3 && peerParallelTCP && estResult.TCPResult != nil && cfg.Parallel != 1
	if canParallel {
		h.OnVerbose("negotiating parallel TCP connections")
		pfrw, pd, negErr := negotiateSender(ctx, encStream, p2pConn, estResult.TCPResult,
			keys.ParallelRoot, seedRaw, autoParallel, cfg.Parallel,
			sessionID, kp.Public, receiverPub,
			func(msg string) { h.OnVerbose(msg) })
		if negErr != nil {
			return fmt.Errorf("parallel negotiation failed: %w", negErr)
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

	if rtc, ok := p2pConn.(*conn.WebRTCConn); ok && protocol == 3 && peerParallelWebRTC && cfg.Parallel != 1 {
		count := webRTCParallelLimit
		if cfg.Parallel > 0 {
			count = min(cfg.Parallel, webRTCParallelLimit)
		}
		if cfg.Parallel == 0 && !autoParallel {
			count = 1
		}
		h.OnVerbose("negotiating authenticated parallel WebRTC connections")
		ms, laneReport, e := negotiateWebRTC(ctx, rtc, encStream, keys, kp.Public, receiverPub, true, count)
		if e != nil {
			return fmt.Errorf("parallel WebRTC setup: %w", e)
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
	closeCtx, closeCancel := context.WithTimeout(ctx, time.Second)
	link.CloseDone(closeCtx)
	closeCancel()
	linkOpen = false
	sigClient.Close()

	// Protocol v3 continuously drains controls and applies receiver credits.
	var transportCloser io.Closer = p2pConn
	if multiStream != nil {
		transportCloser = multiStream
	}
	if protocol == 3 {
		sessionIO := transfer.NewSession(ctx, frw, transportCloser, true)
		defer sessionIO.Close()
		ctx = sessionIO.Context()
		frw = sessionIO
	}

	// Transfer.
	startTime := time.Now()
	h.OnMetadata(meta)
	h.OnPhaseChanged(PhaseTransferring)
	sender := transfer.NewSender(frw, meta)
	sender.SetIdleTimeout(deadliner, 2*time.Minute)
	if cfg.CompressLevel > 0 {
		if err := sender.SetCompression(cfg.CompressLevel); err != nil {
			return fmt.Errorf("setting compression: %w", err)
		}
		h.OnVerbose(fmt.Sprintf("compression enabled (zstd, level %d)", cfg.CompressLevel))
	}
	sendErr := sender.Send(ctx, cfg.Reader, func(sent uint64) {
		h.OnProgress(sent)
	})

	// Send cancel if we errored out (best-effort). The cancel frame may
	// have a sequence gap from reserved-but-unwritten pipeline nonces,
	// but the receiver's ReadFrame handles this for MsgCancel specifically.
	if sendErr != nil {
		if ctx.Err() != nil {
			transfer.WriteCancel(frw, transfer.CancelUserAbort)
		} else {
			transfer.WriteCancel(frw, transfer.CancelError)
		}
		h.OnError(sendErr.Error())
		return sendErr
	}

	totalBytes, _ := sender.Stats()
	duration := time.Since(startTime)
	h.OnPhaseChanged(PhaseDone)
	h.OnComplete(totalBytes, duration)
	return nil
}
