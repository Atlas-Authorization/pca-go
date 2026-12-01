package pca

import (
	"math/big"
	"testing"
)

func TestK4KillJSBigIntStrings(t *testing.T) {
	ok := map[string]int64{
		"0": 0, " 12 ": 12, "-12": -12, "+7": 7, "0123": 123, "": 0,
		"0x1f": 31, "0X1F": 31, "0o17": 15, "0O17": 15, "0b101": 5, "0B101": 5,
	}
	for in, want := range ok {
		got, good := k4JSBigInt(in)
		if !good || got.Cmp(big.NewInt(want)) != 0 {
			t.Fatalf("k4JSBigInt(%q) = %v %v, want %d", in, got, good, want)
		}
	}
	for _, in := range []string{"0x", "0x+1", "0x-1", "0x_1", "0b2", "a", "1_000", "1.5", "12x"} {
		if got, good := k4JSBigInt(in); good {
			t.Fatalf("k4JSBigInt(%q) = %v, want refusal", in, got)
		}
	}
}

func TestK4KillJSBigIntNumbers(t *testing.T) {
	for _, c := range []struct {
		in   any
		want int64
		ok   bool
	}{
		{float64(5), 5, true}, {float64(-5), -5, true}, {float64(9007199254740991), 9007199254740991, true},
		{float64(9007199254740992), 0, false}, {float64(1.5), 0, false}, {true, 1, true}, {false, 0, true}, {nil, 0, false},
	} {
		got, ok := k4JSBigInt(c.in)
		if ok != c.ok || (ok && got.Cmp(big.NewInt(c.want)) != 0) {
			t.Fatalf("k4JSBigInt(%v) = %v %v", c.in, got, ok)
		}
	}
}
