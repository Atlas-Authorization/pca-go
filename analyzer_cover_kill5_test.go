package pca

import (
	"encoding/json"
	"math"
	"reflect"
	"testing"
)

func TestP7xCoverageZeroMaxMutantsKeepsNone(t *testing.T) {
	policy := map[string]any{
		"predicates": []any{map[string]any{"verb": "a"}, map[string]any{"verb": "b"}},
		"caveats":    []any{}, "vetoes": []any{}, "tighten": []any{},
	}
	if full := anlCoverage(policy, []any{}, map[string]any{"maxMutants": 100.0}); full["mutants"].(map[string]any)["total"] != 2 {
		t.Fatalf("precondition: the policy has two mutants: %v", full["mutants"])
	}
	cov := anlCoverage(policy, []any{}, map[string]any{"maxMutants": 0.0})
	if got := cov["mutants"].(map[string]any)["total"]; got != 0 {
		t.Fatalf("maxMutants 0 keeps no mutant: %v", got)
	}
}

func TestP7xToFixed(t *testing.T) {
	for _, c := range []struct {
		x      float64
		digits int
		want   string
	}{
		{math.NaN(), 2, "NaN"}, {math.Inf(1), 2, "Infinity"}, {math.Inf(-1), 2, "-Infinity"},
		{0, 2, "0.00"}, {5, 2, "5.00"}, {0.25, 2, "0.25"}, {0.125, 2, "0.13"}, {-0.125, 2, "-0.13"},
		{2.5, 0, "3"}, {-2.5, 0, "-3"}, {1.005, 2, "1.00"}, {-3, 1, "-3.0"}, {0.001, 2, "0.00"}, {1234.5, 1, "1234.5"},
	} {
		if got := anlToFixed(c.x, c.digits); got != c.want {
			t.Errorf("anlToFixed(%v, %d) = %q, want %q", c.x, c.digits, got, c.want)
		}
	}
}

func TestP7xCoverageGateNumberLimitsPrintAsNumbers(t *testing.T) {
	report := map[string]any{
		"score":       map[string]any{"clauses": 0.25, "boundaries": 1.0, "mutation": 1.0},
		"mutants":     map[string]any{"survivors": []any{"a", "b"}},
		"unreachable": []any{},
	}
	got := anlCoverageGate(report, map[string]any{"clauses": json.Number("0.50"), "maxSurvivors": json.Number("1.0")})
	want := map[string]any{"ok": false, "reasons": []any{"clause coverage 0.25 < 0.5", "2 surviving mutants > 1"}}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("%v", got)
	}
}
