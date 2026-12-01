package pca

import "testing"

// A plan without budget.max_steps reports no step ceiling; a numeric one is capped at the step count.
func TestM5xDagExposureMaxSteps(t *testing.T) {
	mk := func(budget map[string]any) map[string]any {
		return map[string]any{
			"steps":  []any{map[string]any{"id": "a", "deps": []any{}}},
			"edges":  []any{},
			"budget": budget,
		}
	}
	if got := AnalyzerDagExposure(mk(map[string]any{"caps": map[string]any{}}))["maxSteps"]; got != nil {
		t.Fatalf("no max_steps: %v", got)
	}
	if got := AnalyzerDagExposure(mk(map[string]any{"caps": map[string]any{}, "max_steps": 5.0}))["maxSteps"]; got != 1.0 {
		t.Fatalf("max_steps above the step count is capped: %v", got)
	}
}
