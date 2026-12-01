package pca

import (
	"bytes"
	"math/big"
	"testing"
)

// A byte after 0xED that is just past the surrogate range (0xC0) is not a surrogate encoding.
func TestK2xVdfUtf8SurrogateRangeUpperEdge(t *testing.T) {
	fffd := "\xEF\xBF\xBD"
	if got := vdfUtf8("\xED\xC0\x80"); !bytes.Equal(got, []byte(fffd+fffd+fffd)) {
		t.Errorf("got %q", got)
	}
}

// The plain evaluation leaves y unfolded where the canonical one folds it to the smaller of y and N-y.
func TestK2xVdfEvalDoesNotFold(t *testing.T) {
	n, _ := new(big.Int).SetString("1000036000099", 10)
	half := new(big.Int).Rsh(n, 1)
	unfolded := false
	for x := int64(2); x < 60; x++ {
		y, _, err := VdfEval(big.NewInt(x), 200, n)
		if err != nil {
			t.Fatal(err)
		}
		c, _, err := VdfEvalCanonical(big.NewInt(x), 200, n)
		if err != nil {
			t.Fatal(err)
		}
		if y.Cmp(half) > 0 {
			unfolded = true
			if y.Cmp(c) == 0 {
				t.Fatalf("x=%d: the plain y was folded", x)
			}
		}
	}
	if !unfolded {
		t.Fatal("no plain y above N/2 among the sampled inputs")
	}
}

// A modulus that passes the screen reports no reason.
func TestK2xVdfProductionModulusAcceptedHasNoReason(t *testing.T) {
	if ok, why := VdfCheckProductionModulus(VdfRSA2048ChallengeModulus); !ok || why != "" {
		t.Fatalf("%v %q", ok, why)
	}
}

func TestK2xVdfVerifyTimelockEachGuard(t *testing.T) {
	n, _ := new(big.Int).SetString("1000036000099", 10)
	action := map[string]any{"verb": "v"}
	beacon := []byte("beacon")
	p, err := VdfProveTimelockElapsed(action, 10, n, beacon, true)
	if err != nil {
		t.Fatal(err)
	}
	if !VdfVerifyTimelock(action, p, 10, n, beacon, true) {
		t.Fatal("a genuine proof verifies")
	}
	if VdfVerifyTimelock(action, nil, 10, n, beacon, true) {
		t.Error("nil proof")
	}
	if VdfVerifyTimelock(action, &VdfTimelockProof{Y: nil, Pi: p.Pi, Steps: p.Steps}, 10, n, beacon, true) {
		t.Error("nil y")
	}
	if VdfVerifyTimelock(action, &VdfTimelockProof{Y: p.Y, Pi: nil, Steps: p.Steps}, 10, n, beacon, true) {
		t.Error("nil pi")
	}
	if VdfVerifyTimelock(action, &VdfTimelockProof{Y: p.Y, Pi: p.Pi, Steps: p.Steps + 1}, 10, n, beacon, true) {
		t.Error("steps differ from the required count")
	}
	if VdfVerifyTimelock(action, p, 10, n, beacon, false) {
		t.Error("a modulus that fails the production screen")
	}
}
