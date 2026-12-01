package pca

import (
	"math"
	"testing"
)

// Above the largest finite argument the answer is +Inf, however large the argument: the fixed-point multiple of ln 2 of a huge
// argument does not even fit an int64, so only the early return keeps the result right.
func TestP6xDetExpAboveTheOverflowThresholdIsInfinite(t *testing.T) {
	for _, x := range []float64{709.79, 710, 1000, 1e6, 5e18, 1e19, 3e19, 1e100, 1e200, 1e300, math.MaxFloat64, math.Inf(1)} {
		if got := DetExp(x); !math.IsInf(got, 1) {
			t.Fatalf("DetExp(%v) = %v, want +Inf", x, got)
		}
	}
}
