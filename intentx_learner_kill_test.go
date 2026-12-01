package pca

import (
	"math"
	"testing"
)

func TestIntentLearnerKillLog2Edges(t *testing.T) {
	if !math.IsNaN(ixLog2(math.NaN())) || !math.IsNaN(ixLog2(-1)) || !math.IsNaN(ixLog2(math.Inf(-1))) {
		t.Error("NaN and negative inputs give NaN")
	}
	if !math.IsInf(ixLog2(0), -1) || !math.IsInf(ixLog2(math.Inf(1)), 1) {
		t.Error("log2(0) = -Inf and log2(+Inf) = +Inf")
	}
	if ixLog2(1) != 0 || ixLog2(2) != 1 || ixLog2(8) != 3 || ixLog2(0.5) != -1 || ixLog2(1024) != 10 {
		t.Errorf("powers of two are exact: %v %v %v %v %v", ixLog2(1), ixLog2(2), ixLog2(8), ixLog2(0.5), ixLog2(1024))
	}
	// the smallest subnormal rescales by 2^54
	if got := ixLog2(math.SmallestNonzeroFloat64); got != -1074 {
		t.Errorf("subnormal: %v", got)
	}
	if got := ixLog2(math.Ldexp(1, -1040)); got != -1040 {
		t.Errorf("subnormal power of two: %v", got)
	}
}

func TestIntentLearnerKillLog2Accuracy(t *testing.T) {
	// mantissas on both sides of sqrt(2) take different normalisation branches
	for _, x := range []float64{1.01, 1.2, 1.4, 1.4142, 1.42, 1.5, 1.9, 3, 5, 7, 10, 0.3, 0.1, 100, 12345.678, 1e-5, 1e10} {
		want := math.Log2(x)
		if got := ixLog2(x); math.Abs(got-want) > 2e-15*math.Max(1, math.Abs(want)) {
			t.Errorf("log2(%v) = %v, want about %v", x, got, want)
		}
	}
}

func TestIntentLearnerKillSmallHelpers(t *testing.T) {
	for _, c := range []struct {
		v    any
		want bool
	}{
		{float64(3), true}, {float64(-2), true}, {3.5, false}, {math.NaN(), false}, {math.Inf(1), false}, {math.Inf(-1), false}, {"3", false}, {3, false}, {nil, false},
	} {
		if got := ixLrIsInteger(c.v); got != c.want {
			t.Errorf("ixLrIsInteger(%#v) = %v", c.v, got)
		}
	}
	if ixLrOr1(math.NaN()) != 1 || ixLrOr1(0) != 1 || ixLrOr1(2.5) != 2.5 || ixLrOr1(-3) != -3 {
		t.Error("ixLrOr1")
	}
	o := map[string]any{"a": 1.5, "n": nil}
	if ixLrOpt(o, "a", 9.0) != 1.5 || ixLrOpt(o, "n", 9.0) != 9.0 || ixLrOpt(o, "z", 9.0) != 9.0 {
		t.Error("ixLrOpt: a present value wins, null and absent take the default")
	}
	if ixLrOptF(o, "a", 9) != 1.5 || ixLrOptF(o, "z", 9) != 9 {
		t.Error("ixLrOptF")
	}
}

func TestIntentLearnerKillBinaryEntropy(t *testing.T) {
	for _, p := range []float64{0, 1, -0.5, 2, math.Inf(1)} {
		if got := ixLrBinEnt(p); got != 0 {
			t.Errorf("H(%v) = %v", p, got)
		}
	}
	if got := ixLrBinEnt(0.5); got != 1 {
		t.Errorf("H(0.5) = %v", got)
	}
	// a second call (cached) agrees
	if a, b := ixLrBinEnt(0.25), ixLrBinEnt(0.25); a != b || math.Abs(a-0.8112781244591328) > 1e-12 {
		t.Errorf("H(0.25) = %v then %v", a, b)
	}
}
