// SPDX-License-Identifier: MIT

package appcore

import "testing"

// The website's Android "Open in app" intent resolves to sp2p://<host>/r?c=<code>.
func TestParseLinkAcceptsAndroidIntentQueryForm(t *testing.T) {
	const code = "abc23xyz-3kTMd92mB1x0Qw7RZeYh5A"
	l, err := ParseLink("sp2p://sp2p.io/r?c="+code, "")
	if err != nil {
		t.Fatalf("ParseLink: %v", err)
	}
	if l.ServerURL() != "https://sp2p.io" || l.SessionID() != "abc23xyz" {
		t.Fatalf("got server %q session %q", l.ServerURL(), l.SessionID())
	}
	fragment, err := ParseLink("sp2p://sp2p.io/r#"+code, "")
	if err != nil || fragment.SessionID() != l.SessionID() {
		t.Fatalf("fragment form: %v", err)
	}
	// The query form is only for the sp2p scheme.
	if _, err := ParseLink("https://sp2p.io/r?c="+code, ""); err == nil {
		t.Fatal("https query form must be rejected")
	}
}
