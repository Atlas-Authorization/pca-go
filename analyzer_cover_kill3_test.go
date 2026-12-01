package pca

import "testing"

func TestN5xMutantsRaiseAVetoThreshold(t *testing.T) {
	policy := map[string]any{
		"predicates": []any{}, "caveats": []any{}, "tighten": []any{},
		"vetoes": []any{map[string]any{"id": "v1", "when": map[string]any{"verb": "x"}, "over": map[string]any{"path": "amt", "threshold": 5.0}}},
	}
	for _, m := range anlMutantsOf(policy, 2) {
		if m.id != "veto:v1:threshold+" {
			continue
		}
		v := m.policy["vetoes"].([]any)[0].(map[string]any)
		over := v["over"].(map[string]any)
		if over["threshold"] != 7.0 || over["path"] != "amt" {
			t.Fatalf("over %v", over)
		}
		return
	}
	t.Fatal("no threshold mutant")
}

// A negative maxMutants drops that many mutants from the end.
func TestN5xCoverageNegativeMaxMutants(t *testing.T) {
	policy := map[string]any{
		"predicates": []any{map[string]any{"verb": "a"}, map[string]any{"verb": "b"}},
		"caveats":    []any{}, "vetoes": []any{}, "tighten": []any{},
	}
	for _, c := range []struct {
		max   float64
		total int
	}{{-1, 1}, {-5, 0}, {1, 1}, {100, 2}} {
		cov := anlCoverage(policy, []any{}, map[string]any{"maxMutants": c.max})
		if got := cov["mutants"].(map[string]any)["total"]; got != c.total {
			t.Fatalf("maxMutants %v: total %v, want %d", c.max, got, c.total)
		}
	}
}
