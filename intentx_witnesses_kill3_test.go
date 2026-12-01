package pca

import (
	"fmt"
	"testing"
)

func p3xWitnesses(t *testing.T, grant map[string]any, vs map[string]any) []any {
	t.Helper()
	out, err := ixTry(func() any { return ixBoundaryWitnesses(grant, map[string]any{"verbs": []any{vs}}, nil) })
	if err != nil {
		t.Fatalf("witnesses: %v", err)
	}
	return out.([]any)
}

// A shared coordinate is worth exactly ten units of mass: with the mass gap at 10.5 the heavier cell that shares nothing
// beats the lighter one that shares a coordinate (a weight of eleven per shared coordinate would pick the lighter one).
func TestP3xBoundaryWitnessesSharedCoordinateNotWorthEleven(t *testing.T) {
	kd := map[string]any{"path": "action.params.k", "kind": "num", "lo": 0.0, "hi": 100.0, "cuts": []any{1.0, 2.0}}
	pd := map[string]any{"path": "action.params.p", "kind": "num", "lo": 0.0, "hi": 9.0, "cuts": []any{0.0}}
	vs := map[string]any{"verb": "pay", "weight": 1325.625, "reversibility": "reversible", "dims": []any{kd, pd}}
	grant := map[string]any{"predicates": []any{
		map[string]any{"verb": "pay", "resource": "*", "where": []any{
			map[string]any{"field": "action.params.k", "op": "gte", "value": 3.0},
			map[string]any{"field": "action.params.p", "op": "lte", "value": 0.0}}},
		map[string]any{"verb": "pay", "resource": "*", "where": []any{
			map[string]any{"field": "action.params.k", "op": "gte", "value": 1.0},
			map[string]any{"field": "action.params.k", "op": "lte", "value": 1.0}}},
	}, "caveats": []any{}}
	ws := p3xWitnesses(t, grant, vs)
	in := ixwWitness(ws, "boundary", "inside", "pay|action.params.k|1~2")
	if in == nil {
		t.Fatalf("missing boundary witness: %v", ws)
	}
	if fmt.Sprint(in["cell"]) != "[1 1]" {
		t.Fatalf("cell %v", in["cell"])
	}
}

// The last cell of a numeric dimension has no upper neighbour: the walk never leaves the cell grid.
func TestP3xBoundaryWitnessesLastCellHasNoUpperNeighbour(t *testing.T) {
	vs := map[string]any{"verb": "pay", "weight": 1.0, "reversibility": "reversible", "dims": []any{ixwNum("action.params.a")}}
	grant := map[string]any{"predicates": []any{map[string]any{"verb": "pay", "resource": "*", "where": []any{
		map[string]any{"field": "action.params.a", "op": "gte", "value": 1.0}}}}, "caveats": []any{}}
	ws := p3xWitnesses(t, grant, vs)
	if len(ws) != 3 {
		t.Fatalf("want the verb witness and one boundary pair, got %v", ws)
	}
	in := ixwWitness(ws, "boundary", "inside", "pay|action.params.a|0~1")
	out := ixwWitness(ws, "boundary", "outside", "pay|action.params.a|0~1")
	if in == nil || out == nil || fmt.Sprint(in["cell"]) != "[1]" || fmt.Sprint(out["cell"]) != "[0]" {
		t.Fatalf("pair %v", ws)
	}
}

// A dimension with a single cell is never probed as unconstrained.
func TestP3xBoundaryWitnessesSingleCellDimIsNotProbed(t *testing.T) {
	kind := map[string]any{"path": "action.params.kind", "kind": "cat", "values": []any{map[string]any{"kind": "exact", "value": "x"}}}
	vs := map[string]any{"verb": "pay", "weight": 1.0, "reversibility": "reversible", "dims": []any{ixwNum("action.params.a"), kind}}
	ws := p3xWitnesses(t, ixwGrant(ixwLte("action.params.a", 1)), vs)
	if w := ixwWitness(ws, "unconstrained", "inside", "pay|action.params.kind|unconstrained"); w != nil {
		t.Fatalf("a one-cell dimension was probed: %v", w)
	}
}

// An unconstrained numeric dimension is probed at its last cell.
func TestP3xBoundaryWitnessesUnconstrainedNumUsesLastCell(t *testing.T) {
	vs := map[string]any{"verb": "pay", "weight": 1.0, "reversibility": "reversible",
		"dims": []any{ixwNum("action.params.a"), ixwNum("action.params.b")}}
	ws := p3xWitnesses(t, ixwGrant(ixwLte("action.params.a", 1)), vs)
	u := ixwWitness(ws, "unconstrained", "inside", "pay|action.params.b|unconstrained")
	if u == nil || fmt.Sprint(u["cell"]) != "[0 2]" {
		t.Fatalf("unconstrained witness %v in %v", u, ws)
	}
}

// With no "other" value to probe, the unconstrained categorical probe uses the index -1, which the cell representation refuses.
func TestP3xBoundaryWitnessesUnconstrainedCatWithoutOtherFailsAtMinusOne(t *testing.T) {
	kind := map[string]any{"path": "action.params.kind", "kind": "cat", "values": []any{
		map[string]any{"kind": "exact", "value": "x"}, map[string]any{"kind": "exact", "value": "y"}}}
	vs := map[string]any{"verb": "pay", "weight": 1.0, "reversibility": "reversible", "dims": []any{ixwNum("action.params.a"), kind}}
	_, err := ixTry(func() any {
		return ixBoundaryWitnesses(ixwGrant(ixwLte("action.params.a", 1)), map[string]any{"verbs": []any{vs}}, nil)
	})
	if err == nil || err.Error() != "cell index -1 out of range" {
		t.Fatalf("got %v", err)
	}
}
