package pca

import "testing"

func TestN5xMeasureGrantFidelityIsOneWithoutMaxRisk(t *testing.T) {
	omega := map[string]any{"verbs": []any{map[string]any{"verb": "x", "weight": 0.1, "dims": []any{}}}}
	acc := func(vs, o map[string]any) float64 { return 1 } // fully acceptable: R_max is 0
	m := ixMeasureGrant(omega, map[string]any{}, acc, map[string]any{"samples": 50.0})
	if rm := m["riskMax"].(float64); rm != 0 {
		t.Fatalf("setup: riskMax %v", rm)
	}
	if f := m["fidelity"].(float64); f != 1 {
		t.Fatalf("fidelity with no maximum risk is 1, got %v", f)
	}
}
