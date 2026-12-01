package pca

import (
	"fmt"
	"testing"
)

// Mutation kills for wallet_omega.go (round 4).

func TestP2xOmegaIntervalHarmSampledSlices(t *testing.T) {
	// 8192 points split into 1024 slices of 8: each slice is weighed at its rounded midpoint 8i+4, so the mean is exactly 4096
	d := &WalletDim{Kind: "num", Lo: 0, Hi: 20000}
	if got := walletIntervalHarm(d, 0, 8191, k16xHarmX()); got != 4096 {
		t.Fatalf("sliced mean: %v", got)
	}
}

func TestP2xOmegaDimCellStatsNumericMass(t *testing.T) {
	d := &WalletDim{Kind: "num", Path: "x", Lo: 0, Hi: 9, Cuts: []float64{5}}
	mass, harm := WalletDimCellStats(d, 0, WalletDefaultHarm)
	if mass != 0.5 || harm != 1 {
		t.Fatalf("cell 0..4 of 0..9: %v %v", mass, harm)
	}
	cat := &WalletDim{Kind: "cat", Path: "c", Values: []WalletOmegaValue{{"exact", "a"}, {"exact", "b"}, {"other", ""}, {"other", ""}}}
	if mass, harm := WalletDimCellStats(cat, 1, WalletDefaultHarm); mass != 0.25 || harm != 1 {
		t.Fatalf("categorical cell: %v %v", mass, harm)
	}
}

func TestP2xOmegaLogUniformWeightExactSpanBoundary(t *testing.T) {
	d := &WalletDim{Kind: "num", Dist: "loguniform", Lo: 0, Hi: 20000}
	exact := func(a, b float64) float64 {
		s := 0.0
		for x := b; x >= a; x-- {
			s += 1 / (x + 1)
		}
		return s
	}
	if got, want := walletIntervalWeight(d, 5000, 9095), exact(5000, 9095); got != want {
		t.Fatalf("a span of exactly 4096 is summed point by point: %v want %v", got, want)
	}
	if got, want := walletIntervalWeight(d, 5000, 9096), walletHarmonic(9097)-walletHarmonic(5000); got != want {
		t.Fatalf("a longer span is a difference of harmonic numbers: %v want %v", got, want)
	}
}

func TestP2xOmegaNumRepAndCuts(t *testing.T) {
	d := &WalletDim{Kind: "num", Lo: 0, Hi: 10, Cuts: []float64{0}}
	if got := walletNumRep(d, 0); got != 0 {
		t.Fatalf("first cell: %v", got)
	}
	if got := walletNumRep(d, 1); got != 1 {
		t.Fatalf("a later cell is represented by its low end: %v", got)
	}
	one := &WalletDim{Kind: "num", Lo: 0, Hi: 10, Cuts: []float64{1}}
	want := []WalletCellRange{{0, 0}, {1, 1}, {2, 10}}
	got := WalletNumCells(one)
	if len(got) != 3 || got[0] != want[0] || got[1] != want[1] || got[2] != want[2] {
		t.Fatalf("a one-point cell before a cut: %v", got)
	}
}

func TestP2xOmegaDefaultHarmMeanOfAZeroCell(t *testing.T) {
	amount := &WalletDim{Kind: "num", Path: "amount", Lo: 0, Hi: 100}
	if got := WalletDefaultHarm.DimMean(amount, 0, 0); got != 1 {
		t.Fatalf("the single point 0 has no extra harm: %v", got)
	}
}

func TestP2xOmegaCatCellOfEqualPrefixesKeepsTheFirst(t *testing.T) {
	d := &WalletDim{Kind: "cat", Values: []WalletOmegaValue{{"prefix", "a"}, {"prefix", "a"}}}
	if got := walletCatCellOf(d, "abc"); got != 0 {
		t.Fatalf("the earlier of two equal prefixes wins: %d", got)
	}
}

func TestP2xOmegaCellOfValueOutside(t *testing.T) {
	num := &WalletDim{Kind: "num", Lo: 0, Hi: 10}
	if got := walletCellOfValue(num, 50.0); got != -1 {
		t.Fatalf("a number past the top: %d", got)
	}
	cat := &WalletDim{Kind: "cat", Values: []WalletOmegaValue{{"other", ""}}}
	if got := walletCellOfValue(cat, 5.0); got != -1 {
		t.Fatalf("a number under a categorical dimension: %d", got)
	}
}

func TestP2xOmegaCatRepLastCandidate(t *testing.T) {
	vals := []WalletOmegaValue{{"prefix", "p"}, {"exact", "px"}}
	for k := 1; k < 63; k++ {
		vals = append(vals, WalletOmegaValue{"exact", "px" + fmt.Sprint(k)})
	}
	d := &WalletDim{Kind: "cat", Values: vals}
	if got := walletCatRep(d, 0); got != "px63" {
		t.Fatalf("the 64th candidate is still tried: %q", got)
	}
}

func TestP2xOmegaBinomialCdfEdges(t *testing.T) {
	lf := cpLogFactorials(5)
	if got := cpBinomialCdf(6, 5, 0.3, lf); got != 1 {
		t.Fatalf("k above n: %v", got)
	}
	if got := cpBinomialCdf(1, 5, 0, lf); got != 1 {
		t.Fatalf("p = 0: %v", got)
	}
	if got := cpBinomialCdf(1, 5, 1.5, lf); got != 0 {
		t.Fatalf("p above 1: %v", got)
	}
	if got := cpBinomialCdf(1, 5, 1, lf); got != 0 {
		t.Fatalf("p = 1: %v", got)
	}
}

func TestP2xOmegaCertifyBracketPath(t *testing.T) {
	// the number of probes pins the doubling of the upward and downward steps and the narrowing of the upper end
	calls := 0
	hi, err := cpCertifyBracket(0, func(a int64) bool { calls++; return a < 10000 })
	if err != nil || hi != 10240 || calls != 17 {
		t.Fatalf("hi %d after %d probes, err %v", hi, calls, err)
	}
	// only the grid point 0 exceeds: the bracket reaches 0 and 0 is certified
	hi, err = cpCertifyBracket(0, func(a int64) bool { return a == 0 })
	if err != nil || hi != cpTol {
		t.Fatalf("a bound at the grid origin: %d %v", hi, err)
	}
	// nothing exceeds: refused, with a zero result
	hi, err = cpCertifyBracket(100, func(int64) bool { return false })
	if err == nil || hi != 0 {
		t.Fatalf("an unreachable bracket returns 0: %d %v", hi, err)
	}
}
