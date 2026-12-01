package pca

import (
	"strings"
	"testing"
)

func TestM2xCmpSetKeepsBooleansApart(t *testing.T) {
	s := &cmpSet{}
	s.add(true)
	s.add(false)
	s.add("")
	if len(s.keys) != 3 {
		t.Fatalf("true, false and the empty string are three members: %v", s.keys)
	}
}

func TestM2xCmpPrettyOmitsUndefinedMembers(t *testing.T) {
	out := cmpPretty(map[string]any{"a": "x", "b": xpUndef}, "")
	if strings.Contains(out, `"b"`) || !strings.Contains(out, `"a": "x"`) {
		t.Fatalf("%q", out)
	}
}

func TestM2xCmpSafeDigestOfUndefined(t *testing.T) {
	if got := cmpSafeDigest(xpUndef); got != "(undigestible)" {
		t.Fatalf("%q", got)
	}
}
