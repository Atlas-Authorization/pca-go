package pca

import (
	"fmt"
	"testing"
)

// caveat_lang.go NewChainView: a hop that is not an object yields an empty hash with the error.
func TestChainViewNonObjectHopHash(t *testing.T) {
	v := NewChainView(nil, []any{"not an object"})
	if h, err := v.Hash(0); err == nil || h != "" {
		t.Fatalf("%q %v", h, err)
	}
}

// caveat_lang.go BoundCaveats: a view in which no hop reports a longer list falls back to the last hop.
func TestBoundCaveatsFallsBackToLastHop(t *testing.T) {
	view := ChainView{
		N:     3,
		Leaf:  map[string]any{"caveats": []any{map[string]any{"type": "x"}}},
		Hash:  func(i int) (string, error) { return fmt.Sprintf("h%d", i), nil },
		Count: func(int) int { return 0 },
	}
	out, ok := BoundCaveats(nil, view)
	if !ok || len(out) != 1 || out[0].Hop != 2 || out[0].CapHash != "h2" {
		t.Fatalf("%+v %v", out, ok)
	}
}
