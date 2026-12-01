package pca

import (
	"math"
	"testing"
)

// The lowest mantissa bit of the argument counts: e^(1+2^-52) is about 1.4 ulp above e^1, so the two results differ.
func TestM3xDetExpUsesTheLowestMantissaBit(t *testing.T) {
	if got, base := DetExp(math.Nextafter(1, 2)), DetExp(1); !(got > base) {
		t.Fatalf("DetExp(1+2^-52) = %v, DetExp(1) = %v", got, base)
	}
}
