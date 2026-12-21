// SPDX-License-Identifier: MIT

//go:build windows

package platform

import (
	"fmt"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	kernel32        = windows.NewLazySystemDLL("kernel32.dll")
	procPowerCreate = kernel32.NewProc("PowerCreateRequest")
	procPowerSet    = kernel32.NewProc("PowerSetRequest")
	procPowerClear  = kernel32.NewProc("PowerClearRequest")
)

const (
	powerRequestContextVersion      = 0
	powerRequestContextSimpleString = 0x1
	powerRequestSystemRequired      = 1
)

// reasonContext mirrors REASON_CONTEXT with the SimpleReasonString arm.
type reasonContext struct {
	Version uint32
	Flags   uint32
	Reason  *uint16
}

// keepAwake uses a power request handle (not thread-bound, unlike
// SetThreadExecutionState). PowerRequestSystemRequired lets the display sleep.
func keepAwake(reason string) (func(), error) {
	r, err := windows.UTF16PtrFromString(reason)
	if err != nil {
		return nil, fmt.Errorf("reason: %w", err)
	}
	ctx := reasonContext{Version: powerRequestContextVersion, Flags: powerRequestContextSimpleString, Reason: r}
	h, _, e := procPowerCreate.Call(uintptr(unsafe.Pointer(&ctx)))
	if windows.Handle(h) == windows.InvalidHandle || h == 0 {
		return nil, fmt.Errorf("PowerCreateRequest: %w", e)
	}
	handle := windows.Handle(h)
	if ok, _, e := procPowerSet.Call(h, powerRequestSystemRequired); ok == 0 {
		_ = windows.CloseHandle(handle)
		return nil, fmt.Errorf("PowerSetRequest: %w", e)
	}
	return func() {
		procPowerClear.Call(uintptr(handle), powerRequestSystemRequired)
		_ = windows.CloseHandle(handle)
	}, nil
}
