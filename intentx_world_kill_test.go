package pca

import "testing"

func TestKillIxGetPathArrayIndexBounds(t *testing.T) {
	arr := []any{"a", "b"}
	for i, want := range []string{"a", "b"} {
		v, ok := ixGetPath(arr, []string{string(rune('0' + i))})
		if !ok || v != want {
			t.Fatalf("index %d: %v %v", i, v, ok)
		}
	}
	for _, s := range []string{"2", "-1", "01", "x"} {
		if v, ok := ixGetPath(arr, []string{s}); ok || v != nil {
			t.Fatalf("segment %q must miss: %v %v", s, v, ok)
		}
	}
}
