package pca

import "testing"

// An edge into a step the plan does not have is the reference's TypeError, not a Go nil-map fault.
func TestN6xDagExposureEdgeToUnknownStep(t *testing.T) {
	b := map[string]any{
		"steps":  []any{map[string]any{"id": "a", "deps": []any{}}},
		"edges":  []any{map[string]any{"from": map[string]any{"step": "a"}, "to": map[string]any{"step": "zz"}}},
		"budget": map[string]any{"caps": map[string]any{}},
	}
	_, err := anlTry(func() any { return AnalyzerDagExposure(b) })
	if err == nil || err.Error() != "cannot read properties of undefined (reading 'add')" {
		t.Fatalf("got %v", err)
	}
}
