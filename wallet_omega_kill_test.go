package pca

import (
	"fmt"
	"math"
	"reflect"
	"testing"
)

func walletKillOmegaJSON(dims ...any) map[string]any {
	return map[string]any{"verbs": []any{map[string]any{"verb": "v", "reversibility": "reversible", "weight": 1.0, "dims": dims}}}
}

func TestWalletOmegaKillFromJSONRefusals(t *testing.T) {
	numDim := func(cut any) map[string]any {
		return map[string]any{"kind": "num", "path": "amount", "lo": 0.0, "hi": 10.0, "cuts": []any{cut}}
	}
	if _, err := WalletOmegaFromJSON(walletKillOmegaJSON(numDim(5.0))); err != nil {
		t.Fatalf("numeric cut: %v", err)
	}
	if _, err := WalletOmegaFromJSON(walletKillOmegaJSON(numDim("x"))); err == nil || err.Error() != "wallet omega: malformed outcome space" {
		t.Fatalf("non-numeric cut accepted: %v", err)
	}
	if _, err := WalletOmegaFromJSON(walletKillOmegaJSON(map[string]any{"kind": "weird", "path": "p"})); err == nil || err.Error() != "wallet omega: malformed outcome space" {
		t.Fatalf("unknown dimension kind accepted: %v", err)
	}
}

func TestWalletOmegaKillNumCells(t *testing.T) {
	d := &WalletDim{Kind: "num", Lo: 0, Hi: 10, Cuts: []float64{-5, 20, 5}}
	want := []WalletCellRange{{0, 4}, {5, 5}, {6, 10}}
	if got := WalletNumCells(d); !reflect.DeepEqual(got, want) {
		t.Fatalf("out-of-range cuts must be ignored: %v", got)
	}
	d = &WalletDim{Kind: "num", Lo: 0, Hi: 10, Cuts: []float64{0}}
	want = []WalletCellRange{{0, 0}, {1, 10}}
	if got := WalletNumCells(d); !reflect.DeepEqual(got, want) {
		t.Fatalf("a cut at lo makes no empty cell: %v", got)
	}
}

func TestWalletOmegaKillCatCellOfPrefixFirst(t *testing.T) {
	d := &WalletDim{Kind: "cat", Values: []WalletOmegaValue{{"prefix", "a"}, {"other", WalletOtherValue}}}
	if got := walletCatCellOf(d, "abc"); got != 0 {
		t.Fatalf("a prefix at index 0 must match: %d", got)
	}
	if got := walletCatCellOf(d, "zzz"); got != 1 {
		t.Fatalf("other: %d", got)
	}
}

func TestWalletOmegaKillCellOfValueNonFinite(t *testing.T) {
	d := &WalletDim{Kind: "num", Lo: 0, Hi: 10}
	if got := walletCellOfValue(d, "abc"); got != -1 {
		t.Fatalf("a string is outside a numeric dimension: %d", got)
	}
	wide := &WalletDim{Kind: "num", Lo: math.Inf(-1), Hi: math.Inf(1)}
	for _, x := range []float64{math.Inf(-1), math.Inf(1), math.NaN()} {
		if got := walletCellOfValue(wide, x); got != -1 {
			t.Fatalf("non-finite %v must be outside: %d", x, got)
		}
	}
	if got := walletCellOfValue(wide, 3.0); got != 0 {
		t.Fatalf("finite: %d", got)
	}
}

func TestWalletOmegaKillCatRep(t *testing.T) {
	d := &WalletDim{Kind: "cat", Values: []WalletOmegaValue{{"prefix", "p"}, {"exact", "px"}}}
	if got := walletCatRep(d, 0); got != "px1" {
		t.Fatalf("first free suffix: %q", got)
	}
	// exact values px, px1..px63 occupy every candidate with k < 64, so the fallback is the bare base.
	vals := []WalletOmegaValue{{"prefix", "p"}, {"exact", "px"}}
	for k := 1; k < 64; k++ {
		vals = append(vals, WalletOmegaValue{"exact", "px" + fmt.Sprint(k)})
	}
	d = &WalletDim{Kind: "cat", Values: vals}
	if got := walletCatRep(d, 0); got != "px" {
		t.Fatalf("no free suffix below 64: %q", got)
	}
}

func TestWalletOmegaKillHarmonicAsymptotic(t *testing.T) {
	if got := walletHarmonic(4097); got != 8.895347978001228 {
		t.Fatalf("asymptotic harmonic number: %v", got)
	}
	if got := walletHarmonic(0); got != 0 {
		t.Fatalf("harmonic(0): %v", got)
	}
}

func TestWalletOmegaKillIntervalWeightEmpty(t *testing.T) {
	d := &WalletDim{Kind: "num", Lo: 0, Hi: 100}
	if got := walletIntervalWeight(d, 5, 2); got != 0 {
		t.Fatalf("empty interval weight: %v", got)
	}
	if got := walletIntervalWeight(d, 2, 5); got != 4 {
		t.Fatalf("uniform weight: %v", got)
	}
}

func TestWalletOmegaKillDefaultHarmDim(t *testing.T) {
	amount := &WalletDim{Kind: "num", Path: "amount"}
	other := &WalletDim{Kind: "num", Path: "count"}
	if got := WalletDefaultHarm.Dim(amount, 200.0); got != 3 {
		t.Fatalf("amount harm: %v", got)
	}
	if got := WalletDefaultHarm.Dim(other, 200.0); got != 1 {
		t.Fatalf("non-amount harm: %v", got)
	}
}

func TestWalletOmegaKillIntervalHarmExactSpan(t *testing.T) {
	d := &WalletDim{Kind: "num", Lo: 0, Hi: 10000}
	calls := 0
	h := &WalletHarm{Dim: func(*WalletDim, any) float64 { calls++; return 1 }}
	walletIntervalHarm(d, 1, 4096, h)
	if calls != 4096 {
		t.Fatalf("a span of exactly 4096 is summed point by point: %d calls", calls)
	}
	calls = 0
	walletIntervalHarm(d, 1, 4097, h)
	if calls != 1024 {
		t.Fatalf("a longer span is sampled in 1024 slices: %d calls", calls)
	}
}

func TestWalletOmegaKillCpClamp(t *testing.T) {
	if got := cpClamp(cpA + 1); got != cpA {
		t.Fatalf("clamp above: %d", got)
	}
	if got := cpClamp(-1); got != 0 {
		t.Fatalf("clamp below: %d", got)
	}
	if got := cpClamp(7); got != 7 {
		t.Fatalf("clamp inside: %d", got)
	}
}

func TestWalletOmegaKillCertifyBracket(t *testing.T) {
	if _, err := cpCertifyBracket(100, func(int64) bool { return false }); err == nil || err.Error() != "clopperPearsonUpper: unreachable (cdfRec(0) = 1)" {
		t.Fatalf("a bound below the grid is refused: %v", err)
	}
	if hi, err := cpCertifyBracket(0, func(a int64) bool { return a < 100 }); err != nil || hi != cpTol {
		t.Fatalf("exceeds(0) true at lo 0: %d %v", hi, err)
	}
	if hi, err := cpCertifyBracket(2000, func(a int64) bool { return a < 1000 }); err != nil || hi != 1232 {
		t.Fatalf("bisection: %d %v", hi, err)
	}
}

func TestWalletOmegaKillClopperPearsonRefusals(t *testing.T) {
	if v, err := ClopperPearsonUpper(-1, 5, 0.5); err == nil || v != 0 || err.Error() != "clopperPearsonUpper: need integers 0 <= k <= n" {
		t.Fatalf("bad k: %v %v", v, err)
	}
	if _, err := ClopperPearsonUpper(1, 5, 1); err == nil || err.Error() != "clopperPearsonUpper: alpha must be in (0, 1)" {
		t.Fatalf("alpha 1: %v", err)
	}
}
