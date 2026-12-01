package pca

import (
	"math"
	"testing"
)

func TestP8xIsLeafCondition(t *testing.T) {
	cases := []struct {
		name string
		c    map[string]any
		want bool
	}{
		{"field only", map[string]any{"field": "a.b"}, true},
		{"field and op", map[string]any{"field": "a.b", "op": "eq"}, true},
		{"no field", map[string]any{"op": "eq"}, false},
		{"non-string field", map[string]any{"field": 5.0}, false},
		{"group with a field", map[string]any{"all_of": []any{}, "field": "a.b"}, false},
		{"negation with a field", map[string]any{"not": map[string]any{}, "field": "a.b"}, false},
	}
	for _, c := range cases {
		if got := IsLeafCondition(c.c); got != c.want {
			t.Errorf("%s: got %v", c.name, got)
		}
	}
}

func TestP8xEvaluateConditionBudgetsAndVerdict(t *testing.T) {
	ctx := map[string]any{"subject": map[string]any{"s": "a"}}
	re := map[string]any{"field": "subject.s", "op": "matches", "value": "a"}
	// no budget: a fresh one is opened
	if !EvaluateCondition(re, ctx, nil) {
		t.Fatal("a nil budget must open a fresh document budget")
	}
	// the caller's own budget is the one charged: an exhausted one refuses the match
	spent := &regexBudget{evaluations: maxRegexEvaluationsPerDoc}
	if EvaluateCondition(re, ctx, spent) {
		t.Fatal("an exhausted caller budget must not be replaced by a fresh one")
	}
	if spent.refusals == 0 {
		t.Fatal("the refusal must land on the caller's budget")
	}
	// the verdict is true only when the condition decides true
	if !EvaluateCondition(map[string]any{"field": "subject.s", "op": "eq", "value": "a"}, ctx, nil) {
		t.Fatal("a true condition")
	}
	if EvaluateCondition(map[string]any{"field": "subject.s", "op": "eq", "value": "b"}, ctx, nil) {
		t.Fatal("a false condition")
	}
	if EvaluateCondition(map[string]any{"field": "subject.nope", "op": "eq", "value": "b"}, ctx, nil) {
		t.Fatal("an undecidable condition")
	}
}

func TestP8xReceiptForRefusesUncanonicalChecks(t *testing.T) {
	p := map[string]any{"iat": 1.0, "action": map[string]any{"verb": "read", "resource": "r"}}
	r, err := ReceiptFor("", 0, p, ReceiptVerify{Allow: true, Checks: map[string]any{"c": math.NaN()}}, nil)
	if err == nil || r.Hash != "" || r.ActionDigest != "" {
		t.Fatalf("got %+v %v", r, err)
	}
}

func TestP8xPlanNodeLeafConditionDigest(t *testing.T) {
	leaf, err := PlanNodeLeaf(map[string]any{"id": "n1", "verb": "v", "resource": "r"})
	if err != nil || leaf == nil {
		t.Fatalf("a valid node: %v %v", leaf, err)
	}
	leaf, err = PlanNodeLeaf(map[string]any{"id": "n1", "verb": "v", "resource": "r", "pre": math.NaN()})
	if err == nil || leaf != nil {
		t.Fatalf("an uncanonical precondition: %v %v", leaf, err)
	}
	leaf, err = PlanNodeLeaf(map[string]any{"id": "n1", "verb": "v", "resource": "r", "post": math.NaN()})
	if err == nil || leaf != nil {
		t.Fatalf("an uncanonical postcondition: %v %v", leaf, err)
	}
}

func TestP8xIsBudgetAllocCaveatLimits(t *testing.T) {
	for limit, want := range map[float64]bool{0: true, 0.5: true, 1: true, -0.5: false, -1: false, math.NaN(): false, math.Inf(1): false} {
		if got := IsBudgetAllocCaveat(map[string]any{"type": BudgetAllocCaveat, "limit": limit}); got != want {
			t.Errorf("limit %v: got %v", limit, got)
		}
	}
}
