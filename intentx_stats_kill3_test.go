package pca

import (
	"math"
	"math/big"
	"testing"
)

// p7xBracket is the documented bracket search over a monotone predicate: walk the upper end out by doubling steps until the predicate
// fails, walk the lower end down by doubling steps until it holds (or reaches 0), then bisect to one tolerance.
func p7xBracket(start int64, exceeds func(int64) bool) (hi, lo int64, ok bool) {
	hi = start
	step := cpTol
	for exceeds(hi) {
		hi = cpClamp(hi + step)
		step *= 2
	}
	lo = cpClamp(hi - cpTol)
	step = cpTol
	for lo > 0 && !exceeds(lo) {
		hi = lo
		lo = cpClamp(lo - step)
		step *= 2
	}
	if lo == 0 && !exceeds(0) {
		return 0, 0, false
	}
	for hi-lo > cpTol {
		mid := (lo + hi) / 2
		if exceeds(mid) {
			lo = mid
		} else {
			hi = mid
		}
	}
	return hi, lo, true
}

// The certificate's bracket search, driven with a synthetic monotone predicate (the exceedance holds below a boundary) so the walk
// out, the walk in and the bisection are all exercised; the bound is the boundary's tolerance cell.
func TestP7xClopperBracketSearchFindsTheBoundary(t *testing.T) {
	const k, n, alpha = 3.0, 10.0, 0.05
	start := cpClamp(int64(math.Ceil(cpFloatGuess(3, 10, alpha)*float64(cpA))) + cpTol)
	old := intentCpExceeds
	defer func() { intentCpExceeds = old }()
	for name, boundary := range map[string]int64{"far above": start + 1_000_000, "near the top": cpA - 5000, "at the top": cpA - 1,
		"above": start + 3000, "below": start - 3000, "tiny": 5000, "one": 1} {
		b := boundary
		pred := func(a int64) bool { return a < b }
		intentCpExceeds = func(_, _ int, a int64, _ *big.Int, _ uint) bool { return pred(a) }
		wantHi, wantLo, ok := p7xBracket(start, pred)
		if !ok {
			t.Fatalf("%s: the oracle found no bracket", name)
		}
		cert, err := IntentClopperPearsonCertified(k, n, alpha)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if cert.UpperUnits != wantHi || cert.LowerUnits != wantLo || cert.Upper != float64(wantHi)/float64(cpA) {
			t.Errorf("%s: got %d/%d, want %d/%d", name, cert.UpperUnits, cert.LowerUnits, wantHi, wantLo)
		}
		if !(wantLo < b && b <= wantHi) {
			t.Fatalf("%s: the oracle bracket %d..%d misses %d", name, wantLo, wantHi, b)
		}
	}
}

// A predicate that never holds, even at 0, is reported as unreachable.
func TestP7xClopperNeverExceedingIsAnError(t *testing.T) {
	old := intentCpExceeds
	defer func() { intentCpExceeds = old }()
	intentCpExceeds = func(_, _ int, _ int64, _ *big.Int, _ uint) bool { return false }
	cert, err := IntentClopperPearsonCertified(3, 10, 0.05)
	if err == nil || err.Error() != "clopperPearsonUpper: unreachable (cdfRec(0) = 1)" || cert != (IntentClopperCertificate{}) {
		t.Fatalf("%v %v", cert, err)
	}
}

// The Wilson upper end never exceeds 1, even when rounding would put it a hair above.
func TestP7xWilsonUpperEndIsClampedToOne(t *testing.T) {
	for n := 1.0; n <= 400; n++ {
		for _, z := range []float64{0.5, 1, 1.959963984540054, 2.5758293035489004, 3.2905267314919255} {
			if _, _, hi := IntentWilsonInterval(n, n, z); hi > 1 {
				t.Fatalf("n=%v z=%v: upper end %v", n, z, hi)
			}
		}
	}
}
