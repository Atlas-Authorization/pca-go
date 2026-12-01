package pca

import (
	"math"
	"testing"
)

func TestP1xWilsonNeedsASample(t *testing.T) {
	z := 1.959963984540054
	for _, n := range []float64{0, -1} {
		w := ixWilson(0, n, z)
		if p := w["p"].(float64); !math.IsNaN(p) || w["lo"].(float64) != 0 || w["hi"].(float64) != 1 {
			t.Fatalf("n=%v: %v", n, w)
		}
	}
	// a single trial is already a sample
	w := ixWilson(1, 1, z)
	if p := w["p"].(float64); p != 1 || math.IsNaN(w["lo"].(float64)) || w["lo"].(float64) <= 0 || w["lo"].(float64) >= 1 || w["hi"].(float64) != 1 {
		t.Fatalf("1/1: %v", w)
	}
}

func TestP1xMeasureGrantFidelityWithoutMaxRiskIsOne(t *testing.T) {
	omega := map[string]any{"verbs": []any{map[string]any{"verb": "x", "weight": 0.1, "dims": []any{}}}}
	acc := func(vs, o map[string]any) float64 { return 1 }
	m := ixMeasureGrantExact(omega, map[string]any{}, acc)
	if f := m["fidelity"].(float64); f != 1 || m["riskMax"].(float64) != 0 {
		t.Fatalf("a fully acceptable space has no maximum risk and fidelity 1: %v", m)
	}
}

func TestP1xMeasureGrantDefaultsToTwentyThousandSamples(t *testing.T) {
	omega := map[string]any{"verbs": []any{map[string]any{"verb": "x", "weight": 0.1, "dims": []any{}}}}
	m := ixMeasureGrant(omega, map[string]any{}, func(vs, o map[string]any) float64 { return 0.5 }, map[string]any{})
	if m["samples"].(float64) != 20000 {
		t.Fatalf("samples = %v", m["samples"])
	}
}
