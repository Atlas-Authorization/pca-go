package pca

import "testing"

func TestM4xIxGetPathPastAScalarMisses(t *testing.T) {
	if v, ok := ixGetPath(map[string]any{"a": "leaf"}, []string{"a", "b"}); ok || v != nil {
		t.Fatalf("a segment below a string leaf: %v %v", v, ok)
	}
	if v, ok := ixGetPath("scalar", []string{"x"}); ok || v != nil {
		t.Fatalf("a segment on a scalar root: %v %v", v, ok)
	}
	if v, ok := ixGetPath("scalar", nil); !ok || v != "scalar" {
		t.Fatalf("no segments is the root: %v %v", v, ok)
	}
}
