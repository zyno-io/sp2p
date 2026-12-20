// SPDX-License-Identifier: MIT

package signal

import "strings"

// WebSocketURL converts a base URL to its WebSocket equivalent, appending /ws
// unless the URL already has a ws(s):// scheme (indicating the caller
// provided an explicit WebSocket URL).
func WebSocketURL(base string) string {
	if strings.HasPrefix(base, "ws://") || strings.HasPrefix(base, "wss://") {
		return base
	}
	ws := strings.Replace(base, "https://", "wss://", 1)
	ws = strings.Replace(ws, "http://", "ws://", 1)
	return ws + "/ws"
}

// BaseURL converts a server URL (which may be ws(s)://) back to http(s)://.
func BaseURL(serverURL string) string {
	base := strings.Replace(serverURL, "wss://", "https://", 1)
	base = strings.Replace(base, "ws://", "http://", 1)
	return strings.TrimSuffix(base, "/ws")
}
