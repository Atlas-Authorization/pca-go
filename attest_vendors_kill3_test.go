package pca

import "testing"

func TestM5xDecodeIssuerChainHeaderTruncatedEscape(t *testing.T) {
	for _, in := range []string{"ab%", "ab%4", "%"} {
		s, err := DecodeIssuerChainHeader(in)
		if s != "" || err == nil || err.Error() != "URI malformed" {
			t.Fatalf("%q: got %q %v", in, s, err)
		}
	}
	if s, err := DecodeIssuerChainHeader("a%41"); err != nil || s != "aA" {
		t.Fatalf("a complete trailing escape decodes: %q %v", s, err)
	}
}
