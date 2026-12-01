package pca

import (
	"math"
	"testing"
)

func TestK16xWalletOmegaCatDimNeedsAValueList(t *testing.T) {
	n7zOmegaErr(t, "cat without values", map[string]any{"verbs": []any{map[string]any{"verb": "v", "weight": 1.0,
		"dims": []any{map[string]any{"kind": "cat", "path": "x"}}}}})
	n7zOmegaErr(t, "cat with a non-list values", map[string]any{"verbs": []any{map[string]any{"verb": "v", "weight": 1.0,
		"dims": []any{map[string]any{"kind": "cat", "path": "x", "values": "a"}}}}})
}

func TestK16xWalletHarmonicSmallIsExactSum(t *testing.T) {
	for n, want := range map[float64]float64{1: 1, 2: 1.5, 3: 11.0 / 6, 10: 7381.0 / 2520} {
		if got := walletHarmonic(n); math.Abs(got-want) > 1e-12 {
			t.Errorf("H(%v) = %v, want %v", n, got, want)
		}
	}
}

func k16xHarmX() *WalletHarm {
	return &WalletHarm{Dim: func(_ *WalletDim, x any) float64 { f, _ := x.(float64); return f }}
}

func TestK16xWalletIntervalHarmMean(t *testing.T) {
	uni := &WalletDim{Kind: "num", Lo: 0, Hi: 100}
	if got := walletIntervalHarm(uni, 1, 4, k16xHarmX()); math.Abs(got-2.5) > 1e-12 {
		t.Errorf("uniform mean of x over 1..4: %v", got)
	}
	// an empty interval has no weight: the harm at its first point
	if got := walletIntervalHarm(uni, 5, 2, k16xHarmX()); got != 5 {
		t.Errorf("empty interval: %v", got)
	}
	// a total weight at or below 1 is still a weight: (1/2*1 + 1/3*2) / (1/2 + 1/3) = 1.4
	lg := &WalletDim{Kind: "num", Dist: "loguniform", Lo: 0, Hi: 100}
	if got := walletIntervalHarm(lg, 1, 2, k16xHarmX()); math.Abs(got-1.4) > 1e-12 {
		t.Errorf("loguniform mean of x over 1..2: %v", got)
	}
}
