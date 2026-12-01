package pca

import (
	"crypto/sha256"
	"math/big"
	"testing"
)

func TestN4yVdfStepsErrorReturnsZero(t *testing.T) {
	for _, f := range []float64{-1, 1.5} {
		if v, err := vdfSteps(f); err == nil || v != 0 {
			t.Errorf("vdfSteps(%v) = %d, %v", f, v, err)
		}
	}
	if v, err := vdfSteps(7); err != nil || v != 7 {
		t.Errorf("vdfSteps(7) = %d, %v", v, err)
	}
}

// x is sha256(domain || len-prefixed digest || len-prefixed beacon) mod N, lifted past 1 by adding 2.
func TestN4yVdfDeriveInputExactValue(t *testing.T) {
	n := big.NewInt(5)
	lifted := 0
	for i := 0; i < 64; i++ {
		beacon := []byte{byte(i)}
		msg := append([]byte(vdfXDerivationDomain), vdfLenPrefixed([]byte("digest"))...)
		msg = append(msg, vdfLenPrefixed(beacon)...)
		h := sha256.Sum256(msg)
		want := new(big.Int).Mod(new(big.Int).SetBytes(h[:]), n)
		if want.Cmp(big.NewInt(1)) <= 0 {
			want.Add(want, big.NewInt(2))
			lifted++
		}
		got, err := VdfDeriveTimelockInput("digest", n, beacon)
		if err != nil || got.Cmp(want) != 0 {
			t.Fatalf("beacon %d: %v, %v; want %v", i, got, err, want)
		}
	}
	if lifted == 0 {
		t.Fatal("no beacon exercised the lift")
	}
}

func TestN4yVdfVerifyNilInputsAreMalformedBeforeTheModulusCheck(t *testing.T) {
	one := big.NewInt(1)
	even := big.NewInt(4) // a bad modulus: only a nil check ahead of it can report malformed-input
	for name, a := range map[string][3]*big.Int{"x": {nil, one, one}, "y": {one, nil, one}, "pi": {one, one, nil}} {
		if v := vdfVerify(a[0], a[1], a[2], 1, even, false); v.Reason != "malformed-input" {
			t.Errorf("nil %s: %+v", name, v)
		}
	}
	if v := vdfVerify(one, one, one, 1, nil, false); v.Reason != "malformed-input" {
		t.Errorf("nil n: %+v", v)
	}
	if v := vdfVerify(one, one, one, 1, even, false); v.Reason != "bad-modulus" {
		t.Errorf("control: %+v", v)
	}
}

func TestN4yVdfCanonicalEvalFoldsYAndPi(t *testing.T) {
	n, _ := new(big.Int).SetString("1000036000099", 10)
	half := new(big.Int).Rsh(n, 1)
	for x := int64(2); x < 60; x++ {
		y, pi, err := VdfEvalCanonical(big.NewInt(x), 200, n)
		if err != nil {
			t.Fatalf("x=%d: %v", x, err)
		}
		if y.Cmp(half) > 0 || pi.Cmp(half) > 0 {
			t.Fatalf("x=%d: y=%v pi=%v not folded to the smaller of v and N-v", x, y, pi)
		}
	}
}
