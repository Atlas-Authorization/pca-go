package pca

import "testing"

// An array is indexed only by a canonical decimal key that is in range.
func TestK5xMcpIndexOfAnArray(t *testing.T) {
	l := []any{"a", "b"}
	if got := mcpIndex(l, "1"); got != "b" {
		t.Errorf("index 1: %v", got)
	}
	for _, k := range []string{"x", "01", "-1", "2", "9"} {
		if got := mcpIndex(l, k); got != nil {
			t.Errorf("key %q: %v", k, got)
		}
	}
}
