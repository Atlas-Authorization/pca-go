package pca

import (
	"bytes"
	"strings"
	"testing"
)

func TestKillBindNetworkTokenErrorsAreSurfaced(t *testing.T) {
	base := func() BindNetworkTokenOptions {
		return BindNetworkTokenOptions{Provider: "visa", TokenRef: "tokref_abcdef12", Grant: map[string]any{"id": "g"}, IssuerNonce: "n0123456789abcdef",
			HolderSecret: bytes.Repeat([]byte{3}, 32), HolderPublic: bytes.Repeat([]byte{4}, 32)}
	}
	if _, err := BindNetworkToken(base()); err != nil {
		t.Fatalf("the base options must bind: %v", err)
	}
	o := base()
	o.IssuerNonce = nil
	if _, err := BindNetworkToken(o); err == nil || !strings.Contains(err.Error(), "Cannot read properties of undefined") {
		t.Fatalf("a missing nonce must surface the length read error: %v", err)
	}
	o = base()
	o.IssuerNonce = "n0123456789abcd"
	if _, err := BindNetworkToken(o); err == nil || !strings.Contains(err.Error(), "at least 16") {
		t.Fatalf("a 15 char nonce is refused: %v", err)
	}
	o = base()
	o.Grant = "\xed\xa0\x80"
	if out, err := BindNetworkToken(o); err == nil || out != nil {
		t.Fatalf("a grant that cannot be hashed must refuse: %v %v", out, err)
	}
}
