package pca

import (
	"strings"
	"testing"
)

// Only the first character of a string chain is the grant.
func TestP8xLiftGrantStringChainTakesTheFirstCharacter(t *testing.T) {
	got, err := tkLiftGrant(map[string]any{"cap_chain": "éxy"})
	if err != nil || got != "é" {
		t.Fatalf("%q %v", got, err)
	}
}

// An artifact of exactly the size limit is parsed; one byte more is refused.
func TestP8xDecodeSizeLimitBoundary(t *testing.T) {
	head, tail := `{"a":"`, `"}`
	exact := head + strings.Repeat("a", MaxArtifactBytes-len(head)-len(tail)) + tail
	if len(exact) != MaxArtifactBytes {
		t.Fatalf("precondition: %d bytes", len(exact))
	}
	m, err := tkDecode(exact)
	if err != nil || m == nil {
		t.Fatalf("exactly at the limit: %v", err)
	}
	if _, err := tkDecode(exact + " "); err == nil || err.Error() != ArtifactSizeReason {
		t.Fatalf("one byte over: %v", err)
	}
}

func TestP8xPathnameOfOpaqueAuthorityForms(t *testing.T) {
	for in, want := range map[string]string{
		"foo://host":    "",   // an authority with no path at all
		"foo://host/p":  "/p", // path after the authority
		"foo:///x":      "/x", // an empty authority keeps the rooted path
		"foo://host/p/": "/p/",
	} {
		got, err := tkPathname(in)
		if err != nil || got != want {
			t.Errorf("tkPathname(%q) = %q, %v; want %q", in, got, err, want)
		}
	}
}

// A rejected authority returns no path.
func TestP8xAuthorityPathErrorReturnsNoPath(t *testing.T) {
	p, err := tkAuthorityPath("/x")
	if err == nil || p != "" {
		t.Fatalf("%q %v", p, err)
	}
}
