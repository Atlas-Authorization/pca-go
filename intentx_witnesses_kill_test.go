package pca

import (
	"fmt"
	"testing"
)

func ixwNum(path string) map[string]any {
	return map[string]any{"path": path, "kind": "num", "lo": 0.0, "hi": 2.0, "cuts": []any{1.0}}
}

func ixwWitness(ws []any, kind, side, facet string) map[string]any {
	for _, wv := range ws {
		w := wv.(map[string]any)
		if w["kind"] == kind && w["side"] == side && w["facet"] == facet {
			return w
		}
	}
	return nil
}

func ixwGrant(conds ...any) map[string]any {
	return map[string]any{"predicates": []any{map[string]any{"verb": "pay", "resource": "*", "where": conds}}, "caveats": []any{}}
}

func ixwLte(path string, v float64) map[string]any {
	return map[string]any{"field": path, "op": "lte", "value": v}
}

// The boundary pair for a facet is the accepted cell sharing the most coordinates with the typical cell, not the lightest one.
func TestIxBoundaryWitnessesPrefersSharedCoordinates(t *testing.T) {
	vs := map[string]any{"verb": "pay", "weight": 1.0, "reversibility": "reversible",
		"dims": []any{ixwNum("action.params.a"), ixwNum("action.params.b")}}
	grant := ixwGrant(ixwLte("action.params.a", 1), ixwLte("action.params.b", 1))
	ws := ixBoundaryWitnesses(grant, map[string]any{"verbs": []any{vs}}, nil)
	in := ixwWitness(ws, "boundary", "inside", "pay|action.params.a|1~2")
	out := ixwWitness(ws, "boundary", "outside", "pay|action.params.a|1~2")
	if in == nil || out == nil {
		t.Fatalf("missing boundary pair: %v", ws)
	}
	if fmt.Sprint(in["cell"]) != "[1 0]" || fmt.Sprint(out["cell"]) != "[2 0]" {
		t.Fatalf("pair %v / %v", in["cell"], out["cell"])
	}
}

// An unconstrained categorical dimension is probed at the first "other" value.
func TestIxBoundaryWitnessesUnconstrainedUsesFirstOther(t *testing.T) {
	kind := map[string]any{"path": "action.params.kind", "kind": "cat", "values": []any{
		map[string]any{"kind": "exact", "value": "x"}, map[string]any{"kind": "other"}, map[string]any{"kind": "other"}}}
	vs := map[string]any{"verb": "pay", "weight": 1.0, "reversibility": "reversible",
		"dims": []any{ixwNum("action.params.a"), kind}}
	grant := ixwGrant(ixwLte("action.params.a", 1))
	ws := ixBoundaryWitnesses(grant, map[string]any{"verbs": []any{vs}}, nil)
	u := ixwWitness(ws, "unconstrained", "inside", "pay|action.params.kind|unconstrained")
	if u == nil {
		t.Fatalf("missing unconstrained witness: %v", ws)
	}
	if fmt.Sprint(u["cell"]) != "[0 1]" {
		t.Fatalf("cell %v", u["cell"])
	}
}
