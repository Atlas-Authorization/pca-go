package pca

import (
	"math"
	"testing"
)

// A numeric coordinate [0, -0] names cell 0 and the cell index is read from the first member (+0, not -0).
func TestIxCellFromCoordsReadsFirstMember(t *testing.T) {
	vs := map[string]any{"dims": []any{map[string]any{"path": "x", "kind": "num"}}}
	out, ok := ixCellFromCoords(vs, map[string]any{"x": []any{0.0, math.Copysign(0, -1)}}).([]any)
	if !ok || len(out) != 1 {
		t.Fatalf("got %v", out)
	}
	if f, _ := out[0].(float64); f != 0 || math.Signbit(f) {
		t.Fatalf("read the second member: %v", out[0])
	}
}
