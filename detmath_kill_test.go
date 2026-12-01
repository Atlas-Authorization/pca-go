package pca

import "testing"

// A tiny argument has |x| * 2^96 below 2^52, so the fixed-point shift is a right shift.
func TestDetExpKillTinyArgumentRoundsToOne(t *testing.T) {
	for _, x := range []float64{1e-20, -1e-20, 1e-30} {
		if got := DetExp(x); got != 1 {
			t.Fatalf("DetExp(%g) = %v, want 1", x, got)
		}
	}
}

// 2^-53 is exactly the tie between 1 and the next double. The fixed-point sum is 1 + 2^-53 exactly (the 2^-107 tail truncates away)
// and rounds to even, 1. Reducing against a wrongly rounded multiple of ln 2 (k one too high) leaves a few units of fixed-point
// truncation error that push the sum over the tie.
func TestDetExpKillTieRoundsToEvenWithNearestMultiple(t *testing.T) {
	if got := DetExp(0x1p-53); got != 1 {
		t.Fatalf("DetExp(2^-53) = %v, want exactly 1", got)
	}
}
