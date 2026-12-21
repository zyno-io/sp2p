// SPDX-License-Identifier: MIT

//go:build !darwin && !windows

package platform

func keepAwake(string) (func(), error) { return nil, ErrUnsupported }
