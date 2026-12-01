package pca

import (
	"math"
	"reflect"
	"testing"
)

func TestWalletK8xSignAnswerRefusesABadSeed(t *testing.T) {
	out, err := WalletSignIntentAnswer(walletKillAnswer(), make([]byte, 31))
	if err == nil || out != nil {
		t.Fatalf("a 31-byte seed must be refused: %v %v", out, err)
	}
}

func TestWalletK8xResolveCoordsNonStringVerbIsNotAnEmptyName(t *testing.T) {
	om := &WalletOmega{Verbs: []WalletVerb{{Verb: "", Weight: 1, Dims: []WalletDim{{Kind: "cat", Path: "ch", Values: []WalletOmegaValue{{"exact", "a"}}}}}}}
	res, err := WalletResolveCoords(om, 5.0, map[string]any{"ch": []any{"a"}})
	if err != nil || res.OK || res.VS != nil {
		t.Fatalf("a numeric verb names no verb: %+v %v", res, err)
	}
}

func TestWalletK8xCanaryExcludedYesIsNotAPoolMember(t *testing.T) {
	yes := []WalletCellRef{{Verb: "n", Idx: []int{2}}}
	ctx := walletKillCanaryCtx([]float64{0, 0.9, 0}, yes)
	ctx.Exclude = map[string]bool{WalletCellKey("n", []int{2}): true}
	c, err := WalletPickCanary(ctx)
	if err != nil || c == nil || c.Expected != 0 || c.Source != "ceiling" || !reflect.DeepEqual(c.Idx, []int{1}) {
		t.Fatalf("%+v %v", c, err)
	}
}

// k8xBetacf is WalletBetacf with the iteration cap and the early exit as parameters.
func k8xBetacf(a, b, x float64, maxIter int, early bool) float64 {
	const tiny = 1e-300
	qab, qap, qam := a+b, a+1, a-1
	c := 1.0
	d := 1 - (qab*x)/qap
	if math.Abs(d) < tiny {
		d = tiny
	}
	d = 1 / d
	h := d
	for m := 1; m <= maxIter; m++ {
		mf := float64(m)
		m2 := 2 * mf
		aa := (mf * (b - mf) * x) / ((qam + m2) * (a + m2))
		d = 1 + float64(aa*d)
		if math.Abs(d) < tiny {
			d = tiny
		}
		c = 1 + aa/c
		if math.Abs(c) < tiny {
			c = tiny
		}
		d = 1 / d
		h *= d * c
		aa = (-(a + mf) * (qab + mf) * x) / ((a + m2) * (qap + m2))
		d = 1 + float64(aa*d)
		if math.Abs(d) < tiny {
			d = tiny
		}
		c = 1 + aa/c
		if math.Abs(c) < tiny {
			c = tiny
		}
		d = 1 / d
		dl := d * c
		h *= dl
		if early && math.Abs(dl-1) < 1e-15 {
			break
		}
	}
	return h
}

func TestWalletK8xBetacfRunsExactlyThreeHundredIterations(t *testing.T) {
	a, b, x := 1e6, 1e6, 0.5
	want := k8xBetacf(a, b, x, 300, true)
	short := k8xBetacf(a, b, x, 299, true)
	if math.Abs(want-short) <= 1e-13*math.Abs(want) {
		t.Fatalf("precondition: the 300th iteration must matter: %v %v", want, short)
	}
	if got := WalletBetacf(a, b, x); math.Abs(got-want) > 1e-14*math.Abs(want) {
		t.Fatalf("got %v want %v", got, want)
	}
}

func TestWalletK8xBetacfStopsOnceConverged(t *testing.T) {
	for _, c := range [][3]float64{{2, 3, 0.3}, {0.5, 0.5, 0.5}, {10, 20, 0.4}, {1.5, 7, 0.2}} {
		want := k8xBetacf(c[0], c[1], c[2], 300, true)
		if got := WalletBetacf(c[0], c[1], c[2]); got != want {
			t.Fatalf("%v: got %v want %v", c, got, want)
		}
	}
}
