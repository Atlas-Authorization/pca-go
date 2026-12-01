package pca

import (
	"reflect"
	"testing"
)

func TestM5xAnlSetPathEmptyPathIsIdentity(t *testing.T) {
	o := map[string]any{"a": 1.0}
	got := anlSetPath(o, nil, 2.0)
	if !reflect.DeepEqual(got, map[string]any{"a": 1.0}) {
		t.Fatalf("got %v", got)
	}
}

func TestM5xAnlAnyListRefusesNonList(t *testing.T) {
	if _, err := anlTry(func() any { return anlAnyList("x") }); err == nil {
		t.Fatal("a non-list is not iterable")
	}
	if got := anlAnyList([]any{1.0}); len(got) != 1 {
		t.Fatalf("got %v", got)
	}
}

// A probe clock or history stamp that is not a finite number refuses, echoing the history.
func TestM5xFlipProbeNonFiniteRefuses(t *testing.T) {
	policy := map[string]any{"predicates": []any{kill5FlipPred("*", kill5FlipCond("action.params.n", "gt", 5.0))}}
	act := kill5FlipAction("r", map[string]any{"n": 3.0})
	hist := []any{1000.0}
	probe := map[string]any{"now": "x", "history": hist, "windowSecs": 60.0, "limit": 5.0}
	res := kill5FlipRun(policy, act, map[string]any{"probe": probe})
	if res["refused"] != "probe budget exhausted" {
		t.Fatalf("refused: %v", res["refused"])
	}
	if p, _ := res["probe"].(map[string]any); !reflect.DeepEqual(p, map[string]any{"history": hist}) {
		t.Fatalf("probe: %v", res["probe"])
	}
}

// Candidates equally far from the current value are offered smaller first, whatever order they were listed in.
func TestM5xFlipEqualDistanceCandidatesAscend(t *testing.T) {
	policy := map[string]any{"predicates": []any{
		kill5FlipPred("*", kill5FlipCond("action.params.n", "lt", 4.0)),
		kill5FlipPred("*", kill5FlipCond("action.params.n", "gt", 6.0)),
	}}
	res := kill5FlipRun(policy, kill5FlipAction("r", map[string]any{"n": 5.0}), n5yFlipSchema(map[string]any{"values": []any{7.0, 3.0}}))
	if to := n5yFlipSetParam(t, res)["repair"].(map[string]any)["to"]; to != 3.0 {
		t.Fatalf("%v", to)
	}
}
