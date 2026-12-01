package pca

import (
	"fmt"
	"testing"
)

// Each shared coordinate is worth ten units of mass in the boundary-pair score (not nine): the cell that shares the
// typical cell's second coordinate beats a heavier cell that shares nothing when the mass gap is just under ten.
func TestIxBoundaryWitnessesSharedCoordinateWorthTen(t *testing.T) {
	kd := map[string]any{"path": "action.params.k", "kind": "num", "lo": 0.0, "hi": 100.0, "cuts": []any{1.0, 2.0}}
	pd := map[string]any{"path": "action.params.p", "kind": "num", "lo": 0.0, "hi": 9.0, "cuts": []any{0.0}}
	vs := map[string]any{"verb": "pay", "weight": 1200.0, "reversibility": "reversible", "dims": []any{kd, pd}}
	grant := map[string]any{"predicates": []any{
		map[string]any{"verb": "pay", "resource": "*", "where": []any{
			map[string]any{"field": "action.params.k", "op": "gte", "value": 3.0},
			map[string]any{"field": "action.params.p", "op": "lte", "value": 0.0}}},
		map[string]any{"verb": "pay", "resource": "*", "where": []any{
			map[string]any{"field": "action.params.k", "op": "gte", "value": 1.0},
			map[string]any{"field": "action.params.k", "op": "lte", "value": 1.0}}},
	}, "caveats": []any{}}
	ws := ixBoundaryWitnesses(grant, map[string]any{"verbs": []any{vs}}, nil)
	in := ixwWitness(ws, "boundary", "inside", "pay|action.params.k|1~2")
	if in == nil {
		t.Fatalf("missing boundary witness: %v", ws)
	}
	if fmt.Sprint(in["cell"]) != "[1 0]" {
		t.Fatalf("cell %v", in["cell"])
	}
}
