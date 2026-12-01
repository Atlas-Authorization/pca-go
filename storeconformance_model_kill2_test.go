package pca

import (
	"math"
	"testing"
)

// 127 sequential answers need three bitset words (indexes 0..126): a word size other than 64 runs out of words.
func TestP5xStoreSearchThreeBitsetWords(t *testing.T) {
	var ops []*StoreOp
	for i := 0; i < 127; i++ {
		ops = append(ops, smkOp("false", math.Inf(-1), 0, float64(i), float64(i)+0.5))
	}
	if got := StoreSearchLinearizable(ops, 0); got != "ok" {
		t.Fatalf("got %q", got)
	}
}

// Two TRUEs with the same threshold keep their input order, so the first one's write is judged against the second's threshold.
func TestP5xStoreFastCheckEqualThresholdsKeepInputOrder(t *testing.T) {
	x := smkOp("true", 5, 10, 0, 100)
	y := smkOp("true", 5, 2, 0, 100)
	ok, known := StoreFastCheck([]*StoreOp{x, y})
	if ok || !known {
		t.Fatalf("ok=%v known=%v", ok, known)
	}
}

func TestP5xStoreFastCheckUnknownIsNotDecided(t *testing.T) {
	ok, known := StoreFastCheck([]*StoreOp{smkOp("true", 1, 1, 0, 1), smkOp("unknown", 1, 1, 2, math.Inf(1))})
	if ok || known {
		t.Fatalf("ok=%v known=%v", ok, known)
	}
}
