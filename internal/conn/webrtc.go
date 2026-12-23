// SPDX-License-Identifier: MIT

package conn

import (
	"context"
	"fmt"
	"io"
	"log"
	"sync"
	"sync/atomic"
	"time"

	"github.com/pion/webrtc/v4"

	"github.com/zyno-io/sp2p/internal/signal"
	"github.com/zyno-io/sp2p/internal/transfer"
)

const (
	dataChannelLabel     = "sp2p"
	dataChannelBuffer    = 64 * 1024 * 1024 // 64 MB buffered amount
	dataChannelWriteSize = 256 * 1024       // browser-compatible outbound DataChannel message size
	// Advertise that we accept a complete encrypted protocol frame. The frame
	// parser still rejects anything larger, so this does not loosen its bound.
	sctpMaxMsgSize = transfer.MaxFrameSize + transfer.FrameHeaderSize

	iceGatheringWindow    = 3 * time.Second
	maxEarlyICECandidates = 128
)

// WebRTCConfig holds configuration for WebRTC connections.
type WebRTCConfig struct {
	STUNServers    []string
	TURNServers    []TURNServer
	IsSender       bool
	PeerClientType string // "cli", "browser", or "" — used to disable features incompatible with browsers
	OnStatus       StatusCallback
	OnLog          func(string)
}

// TURNServer describes a TURN relay server with credentials.
type TURNServer struct {
	URLs       []string
	Username   string
	Credential string
}

// DefaultSTUNServers returns common public STUN servers.
func DefaultSTUNServers() []string {
	return []string{
		"stun:stun.l.google.com:19302",
		"stun:stun1.l.google.com:19302",
	}
}

// WebRTCConn wraps a WebRTC DataChannel as a P2PConn.
type WebRTCConn struct {
	pc   *webrtc.PeerConnection
	dc   *webrtc.DataChannel
	dcMu sync.RWMutex

	readBuf       chan []byte
	readLeft      []byte
	readMu        sync.Mutex
	receiveBudget *webRTCReceiveBudget
	enqueueMu     sync.Mutex

	writeMu   sync.Mutex
	flowMu    sync.Mutex
	flowCond  *sync.Cond
	closed    chan struct{}
	closeOnce sync.Once
	// pion's PeerConnection.Close returns immediately to any second caller
	// (including pion's own close when the peer shuts down) while the first
	// close, which sends the TURN deallocations, is still running, so the
	// process could exit first. pcCloseOnce runs one GracefulClose, which
	// waits for any close already in progress, and makes every Close wait.
	pcCloseOnce   sync.Once
	pcCloseErr    error
	deadlineMu    sync.Mutex
	deadlineTimer *time.Timer
	bufferLimit   atomic.Uint64
	// browserPeer selects the VP8-only API for extra lanes (see newOfferAPI).
	browserPeer bool
}

// newWebRTCAPI returns the API for a connection. With a browser peer it
// registers only VP8, so our offers can carry a video section (see
// addBufferHint) and our answers to a browser's video section stay small
// within the 12 KiB lane SDP limit.
func newWebRTCAPI(se webrtc.SettingEngine, browserPeer bool) (*webrtc.API, error) {
	if !browserPeer {
		return webrtc.NewAPI(webrtc.WithSettingEngine(se)), nil
	}
	me := &webrtc.MediaEngine{}
	if err := me.RegisterCodec(webrtc.RTPCodecParameters{
		RTPCodecCapability: webrtc.RTPCodecCapability{MimeType: webrtc.MimeTypeVP8, ClockRate: 90000},
		PayloadType:        96,
	}, webrtc.RTPCodecTypeVideo); err != nil {
		return nil, fmt.Errorf("registering buffer hint codec: %w", err)
	}
	return webrtc.NewAPI(webrtc.WithSettingEngine(se), webrtc.WithMediaEngine(me)), nil
}

// addBufferHint adds a video section that never carries media. Chrome then
// uses 1 MiB receive / 256 KiB send UDP socket buffers for the bundled
// transport instead of 64 KiB, avoiding burst drops at a browser receiver.
// Pion only supports track-less transceivers as recvonly; a browser without
// a track answers inactive.
func addBufferHint(pc *webrtc.PeerConnection) error {
	_, err := pc.AddTransceiverFromKind(webrtc.RTPCodecTypeVideo,
		webrtc.RTPTransceiverInit{Direction: webrtc.RTPTransceiverDirectionRecvonly})
	return err
}

// newOfferPeerConnection creates a peer connection with the API selected by
// browserPeer (see newWebRTCAPI) and, when this side will be the one
// proposing SDP to a browser peer, adds the buffer hint before any offer is
// created. isSender selects the offerer: the primary connection's sender
// offers, and so does a WebRTCLane's sender (see NewLane) — an answerer never
// offers, so it never needs the hint. Centralizing this here keeps
// EstablishWebRTC and NewLane from duplicating the same conditional.
func newOfferPeerConnection(se webrtc.SettingEngine, config webrtc.Configuration, browserPeer, isSender bool) (*webrtc.PeerConnection, error) {
	api, err := newWebRTCAPI(se, browserPeer)
	if err != nil {
		return nil, err
	}
	pc, err := api.NewPeerConnection(config)
	if err != nil {
		return nil, fmt.Errorf("creating peer connection: %w", err)
	}
	if browserPeer && isSender {
		if err := addBufferHint(pc); err != nil {
			pc.Close()
			return nil, fmt.Errorf("adding buffer hint: %w", err)
		}
	}
	return pc, nil
}

// EstablishWebRTC creates a WebRTC connection using the signaling client.
// It handles SDP offer/answer exchange and ICE candidate gathering.
func EstablishWebRTC(ctx context.Context, sigClient *signal.Client, cfg WebRTCConfig) (*WebRTCConn, error) {
	if cfg.OnStatus != nil {
		cfg.OnStatus(MethodStatus{Method: "WebRTC", State: "trying", Detail: "STUN gathering..."})
	}
	logVerbose(cfg.OnLog, "WebRTC: %d STUN servers, %d TURN servers", len(cfg.STUNServers), len(cfg.TURNServers))

	iceServers := make([]webrtc.ICEServer, 0, len(cfg.STUNServers)+len(cfg.TURNServers))
	for _, s := range cfg.STUNServers {
		iceServers = append(iceServers, webrtc.ICEServer{URLs: []string{s}})
	}
	for _, t := range cfg.TURNServers {
		iceServers = append(iceServers, webrtc.ICEServer{
			URLs:           t.URLs,
			Username:       t.Username,
			Credential:     t.Credential,
			CredentialType: webrtc.ICECredentialTypePassword,
		})
	}

	// Tune the SCTP transport for high-throughput bulk transfers.
	se := webrtc.SettingEngine{}
	se.SetSCTPMaxMessageSize(sctpMaxMsgSize)
	// Increase the receive buffer from the 1 MB default so the receiver
	// can advertise a larger window, preventing the sender's congestion
	// window from being capped by the receiver's RWND.
	se.SetSCTPMaxReceiveBufferSize(8 * 1024 * 1024) // 8 MB
	// Skip SCTP checksums — DTLS already provides integrity, so the
	// per-packet CRC32c is redundant overhead. Only enable for CLI↔CLI
	// connections; browsers may not support RFC 8261 zero-checksum.
	if cfg.PeerClientType != "browser" {
		se.EnableSCTPZeroChecksum(true)
	}
	browserPeer := cfg.PeerClientType == "browser"
	pc, err := newOfferPeerConnection(se, webrtc.Configuration{ICEServers: iceServers}, browserPeer, cfg.IsSender)
	if err != nil {
		reportFailed(cfg.OnStatus, "WebRTC", err)
		return nil, err
	}

	conn := &WebRTCConn{
		pc:            pc,
		readBuf:       make(chan []byte, 256),
		closed:        make(chan struct{}),
		receiveBudget: &webRTCReceiveBudget{},
		browserPeer:   browserPeer,
	}
	conn.flowCond = sync.NewCond(&conn.flowMu)

	// Close the connection when the peer disconnects (e.g. browser tab closed).
	// Run in a goroutine to avoid deadlocking pion's internal locks.
	pc.OnConnectionStateChange(func(state webrtc.PeerConnectionState) {
		logVerbose(cfg.OnLog, "WebRTC: connection state → %s", state.String())
		switch state {
		case webrtc.PeerConnectionStateDisconnected,
			webrtc.PeerConnectionStateFailed,
			webrtc.PeerConnectionStateClosed:
			go conn.Close()
		}
	})

	// Trickle candidates throughout setup, including those gathered after we
	// send the local description.
	pc.OnICECandidate(func(c *webrtc.ICECandidate) {
		if c == nil {
			return
		}
		logVerbose(cfg.OnLog, "WebRTC: local ICE candidate: %s %s", c.Typ.String(), c.Address)
		init := c.ToJSON()
		if err := sigClient.Send(ctx, signal.TypeCandidate, signal.Candidate{
			Candidate:     init.Candidate,
			SDPMid:        deref(init.SDPMid),
			SDPMLineIndex: derefU16(init.SDPMLineIndex),
		}); err != nil {
			log.Printf("warning: failed to send ICE candidate: %v", err)
		}
	})

	dcReady := make(chan struct{})
	var dcOnce sync.Once

	if cfg.IsSender {
		// Sender creates the data channel and offer.
		dc, err := pc.CreateDataChannel(dataChannelLabel, nil)
		if err != nil {
			conn.Close()
			reportFailed(cfg.OnStatus, "WebRTC", err)
			return nil, fmt.Errorf("creating data channel: %w", err)
		}
		conn.setDataChannel(dc)
		setupDataChannel(dc, conn, dcReady, &dcOnce, nil)

		offer, err := pc.CreateOffer(nil)
		if err != nil {
			conn.Close()
			reportFailed(cfg.OnStatus, "WebRTC", err)
			return nil, fmt.Errorf("creating offer: %w", err)
		}
		if err := setLocalDescription(ctx, pc, offer); err != nil {
			conn.Close()
			reportFailed(cfg.OnStatus, "WebRTC", err)
			return nil, err
		}

		// Send the offer with ICE candidates included.
		localDesc := pc.LocalDescription()
		offerSDP := trimOutgoingSDP(localDesc.SDP)
		logVerbose(cfg.OnLog, "WebRTC: sending SDP offer:\n%s", offerSDP)
		if err := sigClient.Send(ctx, signal.TypeOffer, signal.SDP{
			SDP:  offerSDP,
			Type: localDesc.Type.String(),
		}); err != nil {
			conn.Close()
			reportFailed(cfg.OnStatus, "WebRTC", err)
			return nil, fmt.Errorf("sending offer: %w", err)
		}
	} else {
		// Receiver waits for data channel.
		pc.OnDataChannel(func(dc *webrtc.DataChannel) {
			if !conn.setDataChannel(dc) {
				go conn.Close()
				return
			}
			setupDataChannel(dc, conn, dcReady, &dcOnce, nil)
		})
	}

	// Process signaling messages for SDP and ICE.
	// Pass dcReady so the receiver can also exit when the data channel opens
	// directly, in case the peer's "connected" signal fails to arrive.
	if err := processSignaling(ctx, sigClient, pc, cfg.IsSender, dcReady, cfg.OnLog); err != nil {
		conn.Close()
		reportFailed(cfg.OnStatus, "WebRTC", err)
		return nil, err
	}

	// Wait for data channel to open.
	select {
	case <-dcReady:
	case <-ctx.Done():
		conn.Close()
		return nil, ctx.Err()
	}

	// Log the selected ICE candidate pair so verbose output shows
	// whether the connection is direct (host/srflx) or relayed (relay).
	relayed := false
	if pair, err := pc.SCTP().Transport().ICETransport().GetSelectedCandidatePair(); err == nil && pair != nil {
		relayed = pair.Local.Typ == webrtc.ICECandidateTypeRelay || pair.Remote.Typ == webrtc.ICECandidateTypeRelay
		logVerbose(cfg.OnLog, "WebRTC: selected candidate pair: local %s %s:%d ↔ remote %s %s:%d",
			pair.Local.Typ.String(), pair.Local.Address, pair.Local.Port,
			pair.Remote.Typ.String(), pair.Remote.Address, pair.Remote.Port)
	}

	if cfg.OnStatus != nil {
		cfg.OnStatus(MethodStatus{Method: "WebRTC", State: "connected", Relayed: relayed})
	}

	// Signal connected via signaling server (best-effort — the data channel
	// is already open, and the receiver also watches dcReady as a fallback).
	if err := sigClient.Send(ctx, signal.TypeConnected, signal.Connected{}); err != nil {
		log.Printf("warning: failed to send connected signal: %v", err)
	}

	return conn, nil
}

// setLocalDescription includes early candidates in SDP without letting slow
// STUN lookups consume the peer's connection deadline. Primary connections
// also advertise later candidates through OnICECandidate.
func setLocalDescription(ctx context.Context, pc *webrtc.PeerConnection, desc webrtc.SessionDescription) error {
	complete := webrtc.GatheringCompletePromise(pc)
	if err := pc.SetLocalDescription(desc); err != nil {
		return fmt.Errorf("setting local description: %w", err)
	}
	timer := time.NewTimer(iceGatheringWindow)
	defer timer.Stop()
	select {
	case <-complete:
	case <-timer.C:
	case <-ctx.Done():
	}
	return ctx.Err()
}

func processSignaling(ctx context.Context, sigClient *signal.Client, pc *webrtc.PeerConnection, isSender bool, dcReady <-chan struct{}, onLog func(string)) error {
	var pending []webrtc.ICECandidateInit
	remoteDescriptionSet := false
	setRemoteDescription := func(desc webrtc.SessionDescription) error {
		if err := pc.SetRemoteDescription(desc); err != nil {
			return err
		}
		remoteDescriptionSet = true
		for _, candidate := range pending {
			_ = pc.AddICECandidate(candidate)
		}
		pending = nil
		return nil
	}

	// The server closes the socket right after reporting that the peer left.
	// The data channel may still be about to open; the caller's context bounds
	// the wait (see RelayWatch.AttemptContext).
	signalingEnded := func(err error) error {
		select {
		case <-sigClient.PeerLeftCh():
		default:
			return err
		}
		select {
		case <-dcReady:
			return nil
		case <-ctx.Done():
			return ctx.Err()
		}
	}

	for {
		select {
		case env := <-sigClient.Incoming:
			if env == nil {
				return signalingEnded(fmt.Errorf("signaling connection lost"))
			}
			switch env.Type {
			case signal.TypeOffer:
				if isSender {
					continue // sender shouldn't get offers
				}
				var sdp signal.SDP
				if err := env.ParsePayload(&sdp); err != nil {
					return fmt.Errorf("parsing offer: %w", err)
				}
				logVerbose(onLog, "WebRTC: received SDP offer:\n%s", sdp.SDP)
				if err := setRemoteDescription(webrtc.SessionDescription{
					Type: webrtc.SDPTypeOffer,
					SDP:  sdp.SDP,
				}); err != nil {
					return fmt.Errorf("setting remote offer: %w", err)
				}

				answer, err := pc.CreateAnswer(nil)
				if err != nil {
					return fmt.Errorf("creating answer: %w", err)
				}
				if err := setLocalDescription(ctx, pc, answer); err != nil {
					return err
				}

				localDesc := pc.LocalDescription()
				answerSDP := trimOutgoingSDP(localDesc.SDP)
				logVerbose(onLog, "WebRTC: sending SDP answer:\n%s", answerSDP)
				if err := sigClient.Send(ctx, signal.TypeAnswer, signal.SDP{
					SDP:  answerSDP,
					Type: localDesc.Type.String(),
				}); err != nil {
					return fmt.Errorf("sending answer: %w", err)
				}

			case signal.TypeAnswer:
				if !isSender {
					continue
				}
				var sdp signal.SDP
				if err := env.ParsePayload(&sdp); err != nil {
					return fmt.Errorf("parsing answer: %w", err)
				}
				logVerbose(onLog, "WebRTC: received SDP answer:\n%s", sdp.SDP)
				if err := setRemoteDescription(webrtc.SessionDescription{
					Type: webrtc.SDPTypeAnswer,
					SDP:  sdp.SDP,
				}); err != nil {
					return fmt.Errorf("setting remote answer: %w", err)
				}

			case signal.TypeCandidate:
				var cand signal.Candidate
				if err := env.ParsePayload(&cand); err != nil {
					continue
				}
				logVerbose(onLog, "WebRTC: received remote ICE candidate: %s", cand.Candidate)
				sdpMid := cand.SDPMid
				sdpMLineIndex := cand.SDPMLineIndex
				candidate := webrtc.ICECandidateInit{
					Candidate:     cand.Candidate,
					SDPMid:        &sdpMid,
					SDPMLineIndex: &sdpMLineIndex,
				}
				if remoteDescriptionSet {
					_ = pc.AddICECandidate(candidate)
				} else if len(pending) < maxEarlyICECandidates {
					pending = append(pending, candidate)
				}

			case signal.TypeConnected:
				if !isSender {
					return nil // receiver done after peer signals connected
				}

			case signal.TypePeerLeft:
				return fmt.Errorf("peer disconnected")

			case signal.TypeError:
				var errMsg signal.Error
				env.ParsePayload(&errMsg)
				return fmt.Errorf("signaling error: %s", errMsg.Message)
			}

		case <-dcReady:
			// Both peers can stop exchanging candidates once the channel opens.
			return nil

		case <-sigClient.Done():
			return signalingEnded(fmt.Errorf("signaling connection closed"))

		case <-ctx.Done():
			return ctx.Err()
		}
	}
}

// setupDataChannel wires a DataChannel's flow control, message, and close
// handlers. onEvent, when non-nil, is called with a short, address-free
// event name ("dc=open", "dc=close", "close=budget_exceeded") for a
// WebRTCLane's Trace() — it is nil for the primary connection, which keeps
// no such trace.
func setupDataChannel(dc *webrtc.DataChannel, conn *WebRTCConn, ready chan struct{}, closeOnce *sync.Once, onEvent func(string)) {
	conn.bufferLimit.Store(dataChannelBuffer)
	dc.SetBufferedAmountLowThreshold(dataChannelBuffer / 2)

	dc.OnBufferedAmountLow(func() {
		conn.flowMu.Lock()
		conn.flowCond.Broadcast()
		conn.flowMu.Unlock()
	})

	dc.OnOpen(func() {
		if onEvent != nil {
			onEvent("dc=open")
		}
		closeOnce.Do(func() { close(ready) })
	})

	dc.OnMessage(func(msg webrtc.DataChannelMessage) {
		conn.enqueueMu.Lock()
		defer conn.enqueueMu.Unlock()
		select {
		case <-conn.closed:
			return
		default:
		}
		if msg.IsString || len(msg.Data) == 0 || len(msg.Data) > sctpMaxMsgSize || !conn.receiveBudget.reserve(len(msg.Data)) {
			if onEvent != nil {
				onEvent("close=budget_exceeded")
			}
			go conn.Close()
			return
		}
		data := make([]byte, len(msg.Data))
		copy(data, msg.Data)
		select {
		case conn.readBuf <- data:
		case <-conn.closed:
			conn.receiveBudget.release(len(data), true)
		}
	})

	dc.OnClose(func() {
		if onEvent != nil {
			onEvent("dc=close")
		}
		conn.closeOnce.Do(func() {
			close(conn.closed)
			conn.flowMu.Lock()
			conn.flowCond.Broadcast()
			conn.flowMu.Unlock()
		})
	})
}

func (c *WebRTCConn) Read(p []byte) (int, error) {
	c.readMu.Lock()
	defer c.readMu.Unlock()

	// Drain leftover from previous read.
	if len(c.readLeft) > 0 {
		n := copy(p, c.readLeft)
		c.readLeft = c.readLeft[n:]
		c.receiveBudget.release(n, len(c.readLeft) == 0)
		return n, nil
	}

	// Prioritize draining buffered data so that a closed channel
	// doesn't cause us to return EOF while data remains.
	select {
	case data := <-c.readBuf:
		n := copy(p, data)
		if n < len(data) {
			c.readLeft = data[n:]
		}
		c.receiveBudget.release(n, n == len(data))
		return n, nil
	default:
	}

	// No data immediately available; block until data or close.
	select {
	case data := <-c.readBuf:
		n := copy(p, data)
		if n < len(data) {
			c.readLeft = data[n:]
		}
		c.receiveBudget.release(n, n == len(data))
		return n, nil
	case <-c.closed:
		// One final drain attempt.
		select {
		case data := <-c.readBuf:
			n := copy(p, data)
			if n < len(data) {
				c.readLeft = data[n:]
			}
			c.receiveBudget.release(n, n == len(data))
			return n, nil
		default:
			return 0, io.EOF
		}
	}
}

// BufferedAmount returns the number of bytes queued in the DataChannel's
// send buffer that have not yet been transmitted to the peer.
func (c *WebRTCConn) BufferedAmount() uint64 {
	dc := c.dataChannel()
	if dc == nil {
		return 0
	}
	return dc.BufferedAmount()
}

func (c *WebRTCConn) Write(p []byte) (int, error) {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	dc := c.dataChannel()
	if dc == nil {
		return 0, io.ErrClosedPipe
	}

	// Keep outgoing DataChannel messages browser-compatible. The transfer
	// protocol's length prefix allows receivers to reassemble these chunks.
	const maxMsg = dataChannelWriteSize
	total := 0
	for len(p) > 0 {
		chunk := p
		if len(chunk) > maxMsg {
			chunk = p[:maxMsg]
		}

		// Wait until the DataChannel buffer drains below the threshold
		// to avoid unbounded memory growth.
		c.flowMu.Lock()
		for dc.BufferedAmount() > c.bufferLimit.Load() {
			select {
			case <-c.closed:
				c.flowMu.Unlock()
				return total, io.ErrClosedPipe
			default:
			}
			c.flowCond.Wait()
		}
		c.flowMu.Unlock()

		if err := dc.Send(chunk); err != nil {
			return total, err
		}
		total += len(chunk)
		p = p[len(chunk):]
	}
	return total, nil
}

// SetSendBufferLimit is used only once authenticated parallel negotiation has
// committed. The single-connection default remains unchanged.
func (c *WebRTCConn) SetSendBufferLimit(limit uint64) {
	c.bufferLimit.Store(limit)
	if dc := c.dataChannel(); dc != nil {
		dc.SetBufferedAmountLowThreshold(limit / 2)
	}
	c.flowMu.Lock()
	c.flowCond.Broadcast()
	c.flowMu.Unlock()
}

func (c *WebRTCConn) Close() error {
	c.closeOnce.Do(func() {
		close(c.closed)
		c.flowMu.Lock()
		c.flowCond.Broadcast()
		c.flowMu.Unlock()
	})
	if dc := c.dataChannel(); dc != nil {
		dc.Close()
	}
	// GracefulClose waits for a close already in progress (and pion's other
	// internal goroutines). Callers inside pion callbacks must use their own
	// goroutine (go c.Close()).
	c.pcCloseOnce.Do(func() { c.pcCloseErr = c.pc.GracefulClose() })
	return c.pcCloseErr
}

func (c *WebRTCConn) SetDeadline(t time.Time) error {
	c.deadlineMu.Lock()
	defer c.deadlineMu.Unlock()

	if c.deadlineTimer != nil {
		c.deadlineTimer.Stop()
		c.deadlineTimer = nil
	}

	if t.IsZero() {
		return nil
	}

	d := time.Until(t)
	if d <= 0 {
		c.Close()
		return nil
	}

	c.deadlineTimer = time.AfterFunc(d, func() {
		c.Close()
	})
	return nil
}

func deref(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}

func derefU16(v *uint16) uint16 {
	if v == nil {
		return 0
	}
	return *v
}

func reportFailed(cb StatusCallback, method string, err error) {
	if cb != nil {
		cb(MethodStatus{Method: method, State: "failed", Detail: err.Error()})
	}
}
