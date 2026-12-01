package pca

import "testing"

func TestM2xNodeUTF8StringLeadAndContinuationEdges(t *testing.T) {
	const r = "�"
	for _, c := range []struct{ in, want string }{
		{"\xf1\x80\x80\x80", "\U00040000"},
		{"\xf4\x8f\xbf\xbf", "\U0010FFFF"},
		{"\xf4\x90\x80\x80", r + r + r + r},
		{"\xe1\x80\xc0\x80", r + r + r},
		{"\xe1\x80\xbf", "က\u0000"[:0] + "ဿ"},
	} {
		if got := nodeUTF8String([]byte(c.in)); got != c.want {
			t.Errorf("nodeUTF8String(%q) = %q, want %q", c.in, got, c.want)
		}
	}
}
