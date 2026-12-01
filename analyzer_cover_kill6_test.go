package pca

import (
	"fmt"
	"reflect"
	"testing"
)

// With no maxMutants given, exactly 200 mutants are kept.
func TestP7xCoverageDefaultKeepsTwoHundredMutants(t *testing.T) {
	var preds []any
	for i := 0; i < 205; i++ {
		preds = append(preds, map[string]any{"verb": fmt.Sprintf("v%d", i)})
	}
	policy := map[string]any{"predicates": preds, "caveats": []any{}, "vetoes": []any{}, "tighten": []any{}}
	if got := anlCoverage(policy, []any{}, map[string]any{"maxMutants": 1000.0})["mutants"].(map[string]any)["total"]; got != 205 {
		t.Fatalf("precondition: one mutant per predicate: %v", got)
	}
	if got := anlCoverage(policy, []any{}, map[string]any{})["mutants"].(map[string]any)["total"]; got != 200 {
		t.Fatalf("the default cap: %v", got)
	}
}

// A survivor limit that is not a number prints as it was written.
func TestP7xCoverageGateStringLimitsPrintAsWritten(t *testing.T) {
	report := map[string]any{
		"score":       map[string]any{"clauses": 1.0, "boundaries": 1.0, "mutation": 1.0},
		"mutants":     map[string]any{"survivors": []any{"a", "b"}},
		"unreachable": []any{},
	}
	got := anlCoverageGate(report, map[string]any{"maxSurvivors": "1.0"})
	want := map[string]any{"ok": false, "reasons": []any{"2 surviving mutants > 1.0"}}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("%v", got)
	}
}
