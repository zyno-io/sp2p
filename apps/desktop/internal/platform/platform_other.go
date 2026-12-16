// SPDX-License-Identifier: MIT

//go:build !darwin && !windows

package platform

func downloadsDir() string { return "" }

func reveal(string) error { return ErrUnsupported }
