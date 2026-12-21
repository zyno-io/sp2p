// SPDX-License-Identifier: MIT

package platform

import (
	"errors"
	"runtime"
	"testing"
)

func TestKeepAwakeReleaseIsCallableAndIdempotent(t *testing.T) {
	rel, err := KeepAwake("SP2P test")
	if rel == nil {
		t.Fatal("release is nil")
	}
	if err != nil && !errors.Is(err, ErrUnsupported) {
		t.Fatalf("KeepAwake: %v", err)
	}
	if err != nil && (runtime.GOOS == "darwin" || runtime.GOOS == "windows") {
		t.Fatalf("KeepAwake failed on %s: %v", runtime.GOOS, err)
	}
	rel()
	rel()
}
