package pca

import (
	"math/big"
	"testing"
)

func TestIntentStatsKillBinomialCdfEdges(t *testing.T) {
	if got := IntentBinomialCdf(-1, 5, 0); got != 0 {
		t.Fatalf("k below zero is impossible whatever p is: %v", got)
	}
	if got := IntentBinomialCdf(5, 5, 0.3); got != 1 {
		t.Fatalf("k at n is certain: %v", got)
	}
	if got := IntentBinomialCdf(2, 5, 0); got != 1 {
		t.Fatalf("p = 0 never exceeds k: %v", got)
	}
	if got := IntentBinomialCdf(2, 5, 1); got != 0 {
		t.Fatalf("p = 1 always exceeds k < n: %v", got)
	}
}

func TestIntentStatsKillDoubleToDyadic(t *testing.T) {
	d, err := IntentDoubleToDyadic(0.375)
	if err != nil || d.Num.Cmp(big.NewInt(3)) != 0 || d.Exp != 3 {
		t.Fatalf("0.375 = 3 / 2^3: %v %v", d, err)
	}
	d, err = IntentDoubleToDyadic(0.5)
	if err != nil || d.Num.Cmp(big.NewInt(1)) != 0 || d.Exp != 1 {
		t.Fatalf("0.5 = 1 / 2^1: %v %v", d, err)
	}
	for _, x := range []float64{0, 1, -0.5, 1.5} {
		if _, err := IntentDoubleToDyadic(x); err == nil {
			t.Fatalf("%v is outside (0, 1)", x)
		}
	}
}

func TestIntentStatsKillCdfRecNumeratorRefusals(t *testing.T) {
	a := big.NewInt(1)
	for _, c := range [][2]int{{-1, 1}, {1, -1}, {-1, -1}} {
		n, err := IntentCdfRecNumerator(c[0], c[1], a)
		if err == nil || n != nil {
			t.Fatalf("n=%d k=%d must be refused: %v %v", c[0], c[1], n, err)
		}
	}
	if _, err := IntentCdfRecNumerator(1, 1, big.NewInt(-1)); err == nil {
		t.Fatal("a below zero is refused")
	}
}

func TestIntentStatsKillClopperArguments(t *testing.T) {
	const alphaMsg = "clopperPearsonUpper: alpha must be in (0, 1)"
	for _, al := range []float64{0, 1, 1.5, -0.5} {
		if _, err := IntentClopperPearsonCertified(1, 10, al); err == nil || err.Error() != alphaMsg {
			t.Fatalf("alpha %v: %v", al, err)
		}
	}
	const shapeMsg = "clopperPearsonUpper: need integers 0 <= k <= n"
	for _, c := range [][2]float64{{0, 1e6}, {-1, 10}, {11, 10}, {1.5, 10}, {1, 10.5}} {
		if _, err := IntentClopperPearsonCertified(c[0], c[1], 0.05); err == nil || err.Error() != shapeMsg {
			t.Fatalf("k=%v n=%v: %v", c[0], c[1], err)
		}
	}
	cert, err := IntentClopperPearsonCertified(0, 0, 0.05)
	if err != nil || cert.Upper != 1 {
		t.Fatalf("n = 0 gives the trivial bound: %v %v", cert, err)
	}
}
