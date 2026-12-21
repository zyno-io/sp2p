// SPDX-License-Identifier: MIT

package platform

import "sync"

// KeepAwake prevents idle system sleep (the display may still sleep) until
// the returned release is called. release is idempotent and never nil. On an
// OS without support it returns a no-op release and ErrUnsupported; callers
// treat that as "no assertion held".
func KeepAwake(reason string) (release func(), err error) {
	rel, err := keepAwake(reason)
	if err != nil {
		return func() {}, err
	}
	var once sync.Once
	return func() { once.Do(rel) }, nil
}
