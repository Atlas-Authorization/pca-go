package pca

import (
	"math"
	"testing"
)

func TestM1xMeasureGrantFidelityBelowUnitRisk(t *testing.T) {
	omega := map[string]any{"verbs": []any{map[string]any{"verb": "x", "weight": 0.1, "dims": []any{}}}}
	acc := func(vs, o map[string]any) float64 { return 0.5 }
	for _, grant := range []any{map[string]any{}, []any{}, map[string]any{"caveats": []any{}}} {
		m := ixMeasureGrant(omega, grant, acc, map[string]any{"samples": 50.0})
		risk, rm := m["risk"].(float64), m["riskMax"].(float64)
		if !(risk > 0) {
			continue
		}
		if !(rm > 0 && rm <= 1) {
			t.Fatalf("fixture must keep the maximum risk in (0,1]: %v", m)
		}
		if f := m["fidelity"].(float64); math.Abs(f-(1-risk/rm)) > 1e-12 {
			t.Fatalf("fidelity is 1 - R/Rmax whenever Rmax > 0: %v", m)
		}
		return
	}
	t.Fatal("no candidate grant admitted a sample")
}
