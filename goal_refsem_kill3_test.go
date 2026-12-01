package pca

import (
	"math"
	"testing"
)

func m3xBoundQ(n any) any { return map[string]any{"k": "q", "q": map[string]any{"n": n}} }

// ne is the negation of eq in the three-valued logic: true -> false, false -> true, unknown stays unknown.
func TestM3xGoalRefCmpNeThreeValued(t *testing.T) {
	if got := goalRefCmp("ne", killGrQ("a", 1), killGrQ("a", 1)); got != 0 {
		t.Errorf("equal: %d", got)
	}
	if got := goalRefCmp("ne", killGrQ("a", 1), killGrQ("a", 2)); got != 2 {
		t.Errorf("different: %d", got)
	}
	if got := goalRefCmp("ne", killGrQ("a", 1), killGrQ("b", 1)); got != 1 {
		t.Errorf("different units: %d", got)
	}
}

func m3xBoundFixture() (b, gr map[string]any) {
	b = map[string]any{"sel": map[string]any{"k": "gids", "gids": []any{"g1"}}, "scope": map[string]any{"k": "session"},
		"window": map[string]any{"k": "task"}, "agg": "max", "value": map[string]any{"k": "param", "path": "amt"},
		"cap": map[string]any{"n": 5.0}, "onExceed": "deny"}
	return b, map[string]any{"gid": "g1"}
}

// A bound that is not exceeded admits (2); a non-numeric value in a max aggregate makes the maximum NaN, which exceeds nothing.
func TestM3xGoalRefBoundMaxWithNaNValueIsNotExceeded(t *testing.T) {
	b, gr := m3xBoundFixture()
	prev := map[string]any{"gid": "g1", "act": map[string]any{"verb": "v", "t": 0.5, "params": map[string]any{"amt": m3xBoundQ(100.0)}}}
	a := map[string]any{"verb": "v", "t": 1.0, "params": map[string]any{"amt": m3xBoundQ("abc")}}
	if got := goalRefBound(b, gr, a, map[string]any{"adms": []any{prev}}, map[string]any{}); got != 2 {
		t.Fatalf("NaN maximum: %d, want 2", got)
	}
	// control: with only numbers the 100 exceeds the cap of 5 and the bound denies
	a["params"] = map[string]any{"amt": m3xBoundQ(1.0)}
	if got := goalRefBound(b, gr, a, map[string]any{"adms": []any{prev}}, map[string]any{}); got != 0 {
		t.Fatalf("numeric maximum over the cap: %d, want 0", got)
	}
	if !math.IsNaN(anlToNumber("abc")) {
		t.Fatal("precondition: a non-numeric string reads as NaN")
	}
}

// A distinct-count bound that is within its cap admits.
func TestM3xGoalRefBoundDistinctWithinCapAdmits(t *testing.T) {
	b, gr := m3xBoundFixture()
	b["agg"], b["key"] = "distinct", "k1"
	a := map[string]any{"verb": "v", "t": 1.0, "params": map[string]any{"k1": "x"}}
	if got := goalRefBound(b, gr, a, map[string]any{"adms": []any{}}, map[string]any{}); got != 2 {
		t.Fatalf("within the cap: %d, want 2", got)
	}
}
