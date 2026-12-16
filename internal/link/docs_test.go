// SPDX-License-Identifier: MIT

package link

import (
	"os"
	"regexp"
	"testing"
)

// Every concrete example link in the user-facing docs must parse.
func TestDocExampleLinksParse(t *testing.T) {
	re := regexp.MustCompile(`(?:https|sp2p)://sp2p\.io/r[#?][A-Za-z0-9=.-]+`)
	for _, path := range []string{"../../README.md", "../../man/sp2p.1"} {
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		found := re.FindAllString(string(data), -1)
		if len(found) == 0 {
			t.Errorf("%s: no example links found", path)
		}
		for _, ex := range found {
			if _, err := Parse(ex, ""); err != nil {
				t.Errorf("%s: example link does not parse: %v", path, err)
			}
		}
	}
}
