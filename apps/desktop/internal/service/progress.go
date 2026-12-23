// SPDX-License-Identifier: MIT

package service

import (
	"slices"
	"time"
)

// Steps every transfer goes through, in order (TransferState.Step).
const (
	StepServer = "server"
	StepPeer   = "peer"
	StepKeys   = "keys"
	StepRoute  = "route"
	StepData   = "data"
)

var stepOrder = []string{StepServer, StepPeer, StepKeys, StepRoute, StepData}

// advance moves the transfer on to step. It never goes back; only a re-arm does.
func (t *transferEntry) advance(step string) {
	if slices.Index(stepOrder, step) > slices.Index(stepOrder, t.st.Step) {
		t.st.Step = step
	}
}

// stepForPhase maps a core phase to the step it starts, or "".
func stepForPhase(kind, phase string) string {
	switch phase {
	case "registered", "peer_joined":
		return StepPeer
	case "key_exchange":
		// A receiver reports this once it reaches the server, before it has
		// joined the sender's session; OnPeer moves it on.
		if kind == KindReceive {
			return StepPeer
		}
		return StepKeys
	case "p2p_connecting":
		return StepRoute
	case "p2p_connected", "awaiting_approval", "transferring":
		return StepData
	}
	return ""
}

const (
	speedWindow  = 5 * time.Second
	speedMinSpan = 500 * time.Millisecond
)

// speedMeter measures the current speed over the last speedWindow, so it
// follows changes without jumping on every progress event.
type speedMeter struct {
	samples []speedSample
	bps     int64
}

type speedSample struct {
	at    time.Time
	bytes int64
}

func (m *speedMeter) add(bytes int64, now time.Time) int64 {
	m.samples = append(m.samples, speedSample{now, bytes})
	// Keep one sample at or before the window's start, so the span covers it.
	for len(m.samples) > 2 && now.Sub(m.samples[1].at) >= speedWindow {
		m.samples = m.samples[1:]
	}
	first := m.samples[0]
	if span := now.Sub(first.at); span >= speedMinSpan {
		m.bps = max(0, int64(float64(bytes-first.bytes)/span.Seconds()))
	}
	return m.bps
}
