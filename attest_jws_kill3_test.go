package pca

import "testing"

func TestN7xNodeUTF8StringDecoderEdges(t *testing.T) {
	for _, c := range []struct{ in, want string }{
		{"\xc3\xc0", "��"},                   // 0xC0 is not a continuation byte
		{"\xf5\x80\x80\x80", "����"}, // 0xF5 never leads a sequence
		{"\xf0\x80\x80\x80", "����"}, // an overlong 4-byte form
		{"\xf0\x90\x80\x80", "\U00010000"},
		{"\xe2A\xc2\x80", "�A\u0080"}, // the lower bound is back to 0x80 after an ended sequence
	} {
		if got := nodeUTF8String([]byte(c.in)); got != c.want {
			t.Errorf("nodeUTF8String(%q) = %q, want %q", c.in, got, c.want)
		}
	}
}
