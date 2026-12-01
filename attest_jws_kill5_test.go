package pca

import "testing"

// Only 0xED narrows its first continuation byte to 0x80..0x9F: other three-byte leads keep 0x80..0xBF.
func TestP4xNodeUTF8StringOnlyEDExcludesSurrogates(t *testing.T) {
	const r = "\uFFFD"
	for _, c := range []struct{ in, want string }{
		{"\xe2\xa0\x80", "\u2820"},
		{"\xee\xbf\xbf", "\uEFFF"},
		{"\xed\x9f\xbf", "\uD7FF"},
		{"\xed\xa0\x80", r + r + r},
		{"\xed\xbf\xbf", r + r + r},
	} {
		if got := nodeUTF8String([]byte(c.in)); got != c.want {
			t.Errorf("nodeUTF8String(%q) = %q, want %q", c.in, got, c.want)
		}
	}
}
