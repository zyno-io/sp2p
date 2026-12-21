// SPDX-License-Identifier: MIT

package main

import "testing"

func TestUpdateURL(t *testing.T) {
	tests := []struct{ server, goos, want string }{
		{"https://sp2p.io", "darwin", "https://sp2p.io/dl/sp2p-desktop_darwin_universal.dmg"},
		{"https://sp2p.io/", "windows", "https://sp2p.io/dl/sp2p-desktop_windows_amd64.exe"},
		{"https://sp2p.io", "linux", ""},
		{"", "darwin", ""},
	}
	for _, tt := range tests {
		if got := updateURL(tt.server, tt.goos); got != tt.want {
			t.Errorf("updateURL(%q, %q) = %q, want %q", tt.server, tt.goos, got, tt.want)
		}
	}
}
