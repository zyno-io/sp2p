// SPDX-License-Identifier: MIT

package service

import "github.com/zyno-io/sp2p/appcore"

// errorCopy is the user-facing text for each error code. The core's own
// message is carried separately (ErrorDetail) and only shown as a secondary
// line, set with textContent.
var errorCopy = map[string]string{
	appcore.CodeInvalidLink:           "That isn't a valid sp2p link or code.",
	appcore.CodePreviewInvalid:        "The code doesn't match. Check the link.",
	appcore.CodeWrongCode:             "The code doesn't match. Check the link.",
	appcore.CodeSenderOffline:         "The sender isn't connected. Ask them to open sp2p.",
	appcore.CodePreviewUnavailable:    "No preview available. You can still accept.",
	appcore.CodeLinkExpired:           "This link has expired or was closed.",
	appcore.CodeLinkClosed:            "This link has expired or was closed.",
	appcore.CodeDeclined:              "You declined the transfer.",
	appcore.CodePeerDeclined:          "The other side declined.",
	appcore.CodePeerLeft:              "The other side disconnected.",
	appcore.CodeTransferDetailsChange: "The incoming transfer doesn't match the preview, so it was stopped.",
	appcore.CodeRelayDenied:           "No direct connection was possible and the relay wasn't allowed.",
	appcore.CodeTooLarge:              "Not enough free space (or over the size limit).",
	appcore.CodeCancelled:             "Cancelled.",
	appcore.CodeNetwork:               "Network problem. Check your connection.",
	appcore.CodeInternal:              "Something went wrong.",
	CodeStalePreview:                  "The details changed. Review them and try again.",
	CodeInvalidState:                  "That can't be done right now.",
	CodeInvalidDestination:            "That folder can't be used.",
	CodeNotFound:                      "That item is gone.",
	CodeTooMany:                       "Too many open links. Dismiss some first.",
	appcore.CodeInvalidRequest:        "Something went wrong.",
}

// copyFor returns the message for an error code. The protocol code shows the
// core's message (it says what the user can do, such as asking the sender to
// update); an unknown code falls back to the generic message.
func copyFor(code, coreMessage string) string {
	if code == appcore.CodeProtocol {
		if coreMessage != "" {
			return coreMessage
		}
		return "The other side uses an incompatible version of sp2p."
	}
	if s, ok := errorCopy[code]; ok {
		return s
	}
	return errorCopy[appcore.CodeInternal]
}

// softPreviewError reports whether a preview failure leaves the transfer
// possible: the sender may still be reachable, so the user can retry or
// accept anyway.
func softPreviewError(code string) bool {
	switch code {
	case appcore.CodeSenderOffline, appcore.CodePreviewUnavailable, appcore.CodeNetwork:
		return true
	}
	return false
}

// deadLinkCode reports whether a preview failure means the link can never
// work (a wrong code, an expired or closed link).
func deadLinkCode(code string) bool {
	switch code {
	case appcore.CodePreviewInvalid, appcore.CodeInvalidLink, appcore.CodeWrongCode,
		appcore.CodeLinkExpired, appcore.CodeLinkClosed:
		return true
	}
	return false
}
