package pca

import (
	"math"
	"testing"
)

func TestN2yDetLnFixedRejectsNonPositiveAndInfinite(t *testing.T) {
	for _, x := range []float64{0, -1, math.NaN(), math.Inf(1), math.Inf(-1)} {
		if l, ok := detLnFixed(x); ok || l != nil {
			t.Fatalf("detLnFixed(%v) = %v, %v; want nil, false", x, l, ok)
		}
	}
	if _, ok := detLnFixed(2); !ok {
		t.Fatal("detLnFixed(2) must be ok")
	}
}

func TestN2yDetLnUsesFullMantissa(t *testing.T) {
	if got := DetLn(2); got != math.Ln2 {
		t.Fatalf("DetLn(2) = %v, want %v", got, math.Ln2)
	}
	// 1 + 2^-52 differs from 1 only in the lowest mantissa bit; ln is about 2^-52, not 0.
	if got := DetLn(1 + 0x1p-52); math.Abs(got-0x1p-52) > 0x1p-80 {
		t.Fatalf("DetLn(1+2^-52) = %v, want about 2^-52", got)
	}
	if got := DetLog2(1 + 0x1p-52); got == 0 || math.Abs(got-0x1p-52/math.Ln2) > 0x1p-80 {
		t.Fatalf("DetLog2(1+2^-52) = %v", got)
	}
}

func TestN2yDetExpHugeNegativeIsZero(t *testing.T) {
	x := -746.0
	for i := 0; i < 40; i++ {
		if got := DetExp(x); got != 0 {
			t.Fatalf("DetExp(%v) = %v, want 0", x, got)
		}
		x *= 1.9
	}
	if got := DetExp(-math.MaxFloat64); got != 0 {
		t.Fatalf("DetExp(-MaxFloat64) = %v, want 0", got)
	}
}
