package pca

import (
	"math"
	"testing"
)

func TestIxWilsonKnownIntervals(t *testing.T) {
	z := 1.959963984540054
	near := func(a, b float64) bool { return math.Abs(a-b) < 1e-4 }
	w := ixWilson(5, 10, z)
	if p := w["p"].(float64); p != 0.5 || !near(w["lo"].(float64), 0.2366) || !near(w["hi"].(float64), 0.7634) {
		t.Fatalf("5/10: %v", w)
	}
	w = ixWilson(0, 10, z)
	if lo, hi := w["lo"].(float64), w["hi"].(float64); lo != 0 || !near(hi, 0.2775) {
		t.Fatalf("0/10: %v", w)
	}
	w = ixWilson(10, 10, z)
	if lo, hi := w["lo"].(float64), w["hi"].(float64); !near(lo, 0.7225) || !near(hi, 1) || hi > 1 {
		t.Fatalf("10/10: %v", w)
	}
}

func TestIxMeasureGrantExactFidelityBelowUnitRisk(t *testing.T) {
	omega := map[string]any{"verbs": []any{map[string]any{"verb": "x", "weight": 0.1, "dims": []any{}}}}
	acc := func(vs, o map[string]any) float64 { return 0.5 }
	for _, grant := range []any{map[string]any{}, []any{}, map[string]any{"caveats": []any{}}} {
		m := ixMeasureGrantExact(omega, grant, acc)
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
	t.Fatal("no candidate grant admitted the cell")
}
