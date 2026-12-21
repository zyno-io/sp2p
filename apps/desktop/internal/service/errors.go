// SPDX-License-Identifier: MIT

package service

import "github.com/zyno-io/sp2p/appcore"

// errorCopy is the user-facing text for the service's own codes. Core codes
// use appcore's sentence (appcore.Message); the core's technical detail is
// carried separately (ErrorDetail) and only shown as a secondary line, set
// with textContent.
var errorCopy = map[string]string{
	CodeStalePreview:       "The details changed. Review them and try again.",
	CodeInvalidState:       "That can't be done right now.",
	CodeInvalidDestination: "That folder can't be used.",
	CodeNotFound:           "That item is gone.",
	CodeTooMany:            "Too many open links. Dismiss some first.",
}

// copyFor returns the message for an error code: the service's own copy, or
// appcore's sentence (generic for an unknown code).
func copyFor(code string) string {
	if s, ok := errorCopy[code]; ok {
		return s
	}
	return appcore.Message(code)
}

// errorTexts returns the message and detail for an error. appcore errors
// carry a user-facing message and a separate technical detail; anything else
// gets the code's copy, with its text as the detail.
func errorTexts(err error, code string) (msg, detail string) {
	if err == nil {
		return copyFor(code), ""
	}
	if appcore.ErrorCode(err) != "" {
		return err.Error(), appcore.ErrorDetail(err)
	}
	return copyFor(code), err.Error()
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
