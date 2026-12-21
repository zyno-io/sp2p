// SPDX-License-Identifier: MIT

//go:build darwin

package platform

/*
#cgo LDFLAGS: -framework IOKit -framework CoreFoundation
#include <IOKit/pwr_mgt/IOPMLib.h>
#include <CoreFoundation/CoreFoundation.h>

static int sp2pAssert(const char *reason, unsigned int *id) {
	CFStringRef r = CFStringCreateWithCString(NULL, reason, kCFStringEncodingUTF8);
	if (r == NULL) return -1;
	IOPMAssertionID aid = 0;
	IOReturn rc = IOPMAssertionCreateWithName(kIOPMAssertionTypePreventUserIdleSystemSleep,
		kIOPMAssertionLevelOn, r, &aid);
	CFRelease(r);
	*id = aid;
	return (int)rc;
}

static int sp2pRelease(unsigned int id) { return (int)IOPMAssertionRelease((IOPMAssertionID)id); }
*/
import "C"

import (
	"fmt"
	"unsafe"
)

func keepAwake(reason string) (func(), error) {
	cs := C.CString(reason)
	defer C.free(unsafe.Pointer(cs))
	var id C.uint
	if rc := C.sp2pAssert(cs, &id); rc != 0 {
		return nil, fmt.Errorf("IOPMAssertionCreateWithName: IOReturn %#x", uint32(rc))
	}
	return func() { C.sp2pRelease(id) }, nil
}
