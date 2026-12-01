package pca

import (
	"math"
	"testing"
)

func smkOp(res string, lo, w, call, ret float64) *StoreOp {
	return &StoreOp{Client: "c", Kind: "consume", Key: "k", Lo: lo, W: w, Call: call, Ret: ret, Res: res}
}

// A budget of 0 means the default, not "no budget": a one-operation history is "ok".
func TestStoreSearchDefaultBudgetIsUsed(t *testing.T) {
	if got := StoreSearchLinearizable([]*StoreOp{smkOp("false", math.Inf(-1), 0, 0, 1)}, 0); got != "ok" {
		t.Fatalf("got %q", got)
	}
}

// More than 64 operations cross a bitset word: 70 sequential answers are still linearizable.
func TestStoreSearchCrossesBitsetWord(t *testing.T) {
	var ops []*StoreOp
	for i := 0; i < 70; i++ {
		ops = append(ops, smkOp("false", math.Inf(-1), 0, float64(i), float64(i)+0.5))
	}
	if got := StoreSearchLinearizable(ops, 0); got != "ok" {
		t.Fatalf("got %q", got)
	}
}

// A completed operation is never applied twice: the unknown U cannot take effect after B (which started after U returned), so
// the later FALSE C (needs the register >= 15) has no explanation.
func TestStoreSearchDoneOperationIsNotReapplied(t *testing.T) {
	ops := []*StoreOp{
		smkOp("unknown", 10, 20, 0, 2),
		smkOp("true", 17, 1, 3, 4),
		smkOp("false", 15, 0, 5, 6),
	}
	if got := StoreSearchLinearizable(ops, 0); got != "violation" {
		t.Fatalf("got %q", got)
	}
}

// A definite TRUE whose write is below its threshold is legal on its own; only FALSE answers need an explaining write.
func TestStoreFastCheckTrueWithSmallWrite(t *testing.T) {
	ok, known := StoreFastCheck([]*StoreOp{smkOp("true", 10, 5, 0, 1)})
	if !ok || !known {
		t.Fatalf("ok=%v known=%v", ok, known)
	}
}

// A passing key carries no counterexample.
func TestStoreCheckKeyOkHasNoCounterexample(t *testing.T) {
	r := StoreCheckKey([]*StoreOp{smkOp("true", 10, 5, 0, 1)}, StoreCheckOptions{})
	if r.Verdict != "ok" || r.Counterexample != nil || r.Minimized {
		t.Fatalf("%+v", r)
	}
}

func smkFalses(n int) []*StoreOp {
	var ops []*StoreOp
	for i := 0; i < n; i++ {
		ops = append(ops, smkOp("false", 0, 0, float64(i), float64(i)+0.5))
	}
	return ops
}

// The default minimize limit is 200 kept operations: 200 are minimized, 201 are reported as kept.
func TestStoreCheckKeyDefaultMinimizeLimit(t *testing.T) {
	r := StoreCheckKey(smkFalses(200), StoreCheckOptions{})
	if r.Verdict != "violation" || !r.Minimized || len(r.Counterexample) != 1 {
		t.Fatalf("200: verdict %q minimized %v len %d", r.Verdict, r.Minimized, len(r.Counterexample))
	}
	r = StoreCheckKey(smkFalses(201), StoreCheckOptions{})
	if r.Verdict != "violation" || r.Minimized || len(r.Counterexample) != 201 {
		t.Fatalf("201: verdict %q minimized %v len %d", r.Verdict, r.Minimized, len(r.Counterexample))
	}
}
