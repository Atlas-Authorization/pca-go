package pca

import (
	"encoding/base64"
	"strings"
	"testing"
)

func TestKill2NodeUTF8StringBoundaries(t *testing.T) {
	for _, c := range []struct{ in, want string }{
		{"\xdf\xbf", "߿"},
		{"\xc2\x80", "\u0080"},
		{"\xe0\xa0\x80", "ࠀ"},
		{"\xe0\x80\x80", "���"},
		{"\xe2A\xc3\xa9", "�Aé"},
		{"éA", "éA"},
		{"éé", "éé"},
		{"€€", "€€"},
		{"\xe2\x82A\xe2\x82\xac", "�A€"},
	} {
		if got := nodeUTF8String([]byte(c.in)); got != c.want {
			t.Errorf("nodeUTF8String(%q) = %q, want %q", c.in, got, c.want)
		}
	}
}

// A header or payload segment of exactly the size cap is read; only a larger one is refused.
func TestKill2ParseJWTSegmentAtTheCap(t *testing.T) {
	pad := func(obj string) string {
		return base64.RawURLEncoding.EncodeToString([]byte(obj + strings.Repeat(" ", maxLenientJSONBytes-len(obj))))
	}
	small := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"x"}`))
	if p, err := parseJWT(pad(`{"alg":"x"}`)+".e30.AA", "t"); err != nil || p == nil || p.alg != "x" {
		t.Fatalf("header at the cap: %v", err)
	}
	if p, err := parseJWT(small+"."+pad(`{}`)+".AA", "t"); err != nil || p == nil {
		t.Fatalf("payload at the cap: %v", err)
	}
}
