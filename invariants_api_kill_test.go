package pca

import "testing"

func TestInvariantsApiKillRiskWeightsRange(t *testing.T) {
	r := NewInvRng(7)
	var lo, hi [6]bool
	for i := 0; i < 600; i++ {
		w := InvArbRiskWeights(r)
		for k, v := range []float64{w.Alpha, w.Beta, w.Gamma, w.Delta, w.Epsilon, w.Zeta} {
			if v < 0 || v > 2 {
				t.Fatalf("weight %d out of [0, 2]: %v", k, v)
			}
			lo[k] = lo[k] || v == 0
			hi[k] = hi[k] || v == 2
		}
	}
	for k := range lo {
		if !lo[k] || !hi[k] {
			t.Fatalf("weight %d never reached its bounds 0 and 2: %v %v", k, lo[k], hi[k])
		}
	}
}

func TestInvariantsApiKillRiskDeltasRange(t *testing.T) {
	r := NewInvRng(11)
	var lo, hi [6]bool
	for i := 0; i < 600; i++ {
		d := InvArbRiskDeltas(r)
		for k, v := range []float64{d.DSem, d.DBlast, d.DTaint, d.DAge, d.DRev, d.DConf} {
			if v < 0 || v > 1 {
				t.Fatalf("delta %d out of [0, 1]: %v", k, v)
			}
			lo[k] = lo[k] || v == 0
			hi[k] = hi[k] || v == 1
		}
	}
	for k := range lo {
		if !lo[k] || !hi[k] {
			t.Fatalf("delta %d never reached its bounds 0 and 1: %v %v", k, lo[k], hi[k])
		}
	}
}

func TestInvariantsApiKillWorsenBy(t *testing.T) {
	b := RiskInputs{SemanticDistance: 0.5, Reversibility: 0.5, BlastRadius: 0.5, Taint: 0.5, Confidence: 0.5, Age: 0.5}
	got := InvWorsenBy(b, InvRiskDeltas{DSem: 0.25, DBlast: 0.25, DTaint: 0.25, DAge: 0.25, DRev: 0.25, DConf: 0.25})
	want := RiskInputs{SemanticDistance: 0.75, Reversibility: 0.25, BlastRadius: 0.75, Taint: 0.75, Confidence: 0.25, Age: 0.75}
	if got != want {
		t.Fatalf("worsen: %+v want %+v", got, want)
	}
}
