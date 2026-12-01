package pca

import (
	"fmt"
	"math"
	"testing"
)

// The total is summed in verb-insertion order: the other verbs first, in cell order, then each classifier verb. The two small
// terms together round differently from either one added to the large classifier term, so the order shows in the total.
// The classifier term also saturates its mislabel sum at 1 (gammaBar 5) and uses the unfolded (1 - p).
func TestP3xLpAwareTotalOrdersOtherVerbsBeforeClassifierVerbs(t *testing.T) {
	omega := map[string]any{"verbs": []any{
		ixLpKillCatVerb("S", []any{map[string]any{"kind": "exact", "value": "A"}}),
		map[string]any{"verb": "X", "weight": 6.25, "dims": []any{}},
		map[string]any{"verb": "Y", "weight": 6.25, "dims": []any{}},
	}}
	omega["verbs"].([]any)[0].(map[string]any)["weight"] = 7e16
	l, err := NewIntentLearner(omega, map[string]any{"tau": 0.5}, nil)
	if err != nil {
		t.Fatal(err)
	}
	spec := map[string]any{"verb": "S", "path": "x", "cal": map[string]any{"labels": []any{"A"}, "gammaBar": []any{[]any{5.0}}}}
	res, err := IntentClassifierAwareResidualRisk(l, []any{spec})
	if err != nil {
		t.Fatal(err)
	}
	pv := res["perVerb"].(map[string]any)
	s := pv["S"].(float64)
	if math.Abs(s-7e16*0.2)/(7e16*0.2) > 1e-9 {
		t.Fatalf("S %v want about %v", s, 7e16*0.2)
	}
	if s < 9.1e15 || s >= 1.8e16 {
		t.Fatalf("setup: S %v must sit in [2^53, 2^54) so its ulp is 2", s)
	}
	if got := res["total"].(float64); got != s+2 {
		t.Fatalf("total %v want %v", got, s+2)
	}
}

// The classifier label's mislabel sum is capped at 1 before it is compared with gammaMax.
func TestP3xLpJitCellsCapsTheWorstMislabelRateAtOne(t *testing.T) {
	omega := map[string]any{"verbs": []any{ixLpKillCatVerb("v", []any{
		map[string]any{"kind": "exact", "value": "A"},
		map[string]any{"kind": "exact", "value": "B"},
	})}}
	l, err := NewIntentLearner(omega, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	ixLpKillObserve(t, l, "v", "A", 1)
	ixLpKillObserve(t, l, "v", "B", 0)
	spec := ixLpKillSpec("v", "x", []any{[]any{0.3, 0.5}, []any{5.0, 5.0}})
	cells, err := IntentClassifierJitCells(l, spec, 1.5)
	if err != nil || len(cells) != 0 {
		t.Fatalf("a capped rate of 1 is not above 1.5: %v %v", cells, err)
	}
	cells, err = IntentClassifierJitCells(l, spec, 0.5)
	if err != nil || len(cells) != 1 || fmt.Sprint(cells[0].(map[string]any)["cell"]) != "[0]" {
		t.Fatalf("a capped rate of 1 is above 0.5: %v %v", cells, err)
	}
}

// The first dimension with the spec's path is the classifier dimension, even when a later dimension repeats the path.
func TestP3xLpClassifierDimensionIsTheFirstWithThePath(t *testing.T) {
	omega := map[string]any{"verbs": []any{map[string]any{"verb": "v", "weight": 1.0, "dims": []any{
		map[string]any{"path": "x", "kind": "cat", "values": []any{map[string]any{"kind": "exact", "value": "A"}}},
		map[string]any{"path": "x", "kind": "num", "lo": 0.0, "hi": 1.0, "cuts": []any{}},
	}}}}
	l, err := NewIntentLearner(omega, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	spec := ixLpKillSpec("v", "x", []any{[]any{0.5, 0.5}, []any{0.5, 0.5}})
	if _, err := IntentClassifierJitCells(l, spec, 0.1); err != nil {
		t.Fatalf("the first dimension with the path is categorical: %v", err)
	}
}
