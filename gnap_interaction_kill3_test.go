package pca

import (
	"strings"
	"testing"
)

// gnap_interaction.go GnapNewUserCode: every one of the 32 alphabet characters can be drawn, the last included (index byte%32).
func TestK6xGnapUserCodeUsesWholeAlphabet(t *testing.T) {
	seen := map[rune]bool{}
	for i := 0; i < 2000; i++ {
		c, err := GnapNewUserCode(12)
		if err != nil {
			t.Fatal(err)
		}
		for _, r := range c {
			if !strings.ContainsRune(gnapCodeAlphabet, r) {
				t.Fatalf("%q outside the alphabet", c)
			}
			seen[r] = true
		}
	}
	if len(seen) != len(gnapCodeAlphabet) {
		t.Fatalf("drew %d of %d alphabet characters", len(seen), len(gnapCodeAlphabet))
	}
}

// gnap_interaction.go gnapRedirectURL: empty query segments are skipped and the segments after them are kept.
func TestK6xGnapRedirectURLSkipsEmptySegments(t *testing.T) {
	for uri, want := range map[string]string{
		"https://example.com/cb?x=1&&y=2": "https://example.com/cb?x=1&y=2&hash=H&interact_ref=R",
		"https://example.com/cb?&x=1":     "https://example.com/cb?x=1&hash=H&interact_ref=R",
	} {
		got, err := gnapRedirectURL(uri, "H", "R")
		if err != nil || got != want {
			t.Errorf("%s: %q %v, want %q", uri, got, err, want)
		}
	}
}
