package pca

import (
	"math/big"
	"testing"
)

// k4.go k4JSBigInt: a prefixed literal with a single digit (three characters) is still a prefixed literal.
func TestN1xK4JSBigIntShortestPrefixed(t *testing.T) {
	for in, want := range map[string]int64{"0x1": 1, "0xf": 15, "0o7": 7, "0b1": 1, "0X1": 1, "0O7": 7, "0B1": 1} {
		got, ok := k4JSBigInt(in)
		if !ok || got.Cmp(big.NewInt(want)) != 0 {
			t.Errorf("%q: %v %v", in, got, ok)
		}
	}
}
