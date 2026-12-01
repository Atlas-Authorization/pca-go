package pca

import "testing"

func p4xCatDim(values ...any) map[string]any {
	vals := []any{}
	for _, v := range values {
		vals = append(vals, map[string]any{"value": v})
	}
	return map[string]any{"dims": []any{map[string]any{"path": "x", "kind": "cat", "values": vals}}}
}

func TestP4xCellCoordsMissingAndNegativeIndex(t *testing.T) {
	vs := p4xCatDim("a", "b")
	if got := n4xIxPanicMsg(func() { ixCellCoords(vs, []any{}) }); got != "cell index missing" {
		t.Fatalf("short cell: %q", got)
	}
	if got := n4xIxPanicMsg(func() { ixCellCoords(vs, []any{float64(-1)}) }); got != "cell index out of range" {
		t.Fatalf("negative index: %q", got)
	}
	if got := n4xIxPanicMsg(func() { ixCellCoords(vs, []any{float64(2)}) }); got != "cell index out of range" {
		t.Fatalf("index past end: %q", got)
	}
	if out := ixCellCoords(vs, []any{float64(1)}); out["x"].([]any)[0] != "b" {
		t.Fatalf("index 1 names b: %v", out)
	}
}

func TestP4xCellFromCoordsCategorical(t *testing.T) {
	vs := p4xCatDim("a", "b", "a")
	// a coordinate that is not a list names nothing
	if got := ixCellFromCoords(vs, map[string]any{"x": "a"}); got != nil {
		t.Fatalf("non-list coordinate: %v", got)
	}
	// the first matching value wins
	out, ok := ixCellFromCoords(vs, map[string]any{"x": []any{"a"}}).([]any)
	if !ok || len(out) != 1 || out[0] != float64(0) {
		t.Fatalf("first match: %v", out)
	}
	out, ok = ixCellFromCoords(vs, map[string]any{"x": []any{"b"}}).([]any)
	if !ok || len(out) != 1 || out[0] != float64(1) {
		t.Fatalf("second value: %v", out)
	}
	if got := ixCellFromCoords(vs, map[string]any{"x": []any{"z"}}); got != nil {
		t.Fatalf("unknown value: %v", got)
	}
}
