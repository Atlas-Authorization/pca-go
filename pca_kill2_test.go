package pca

import (
	"math"
	"testing"
)

func TestKillCanonicalizeFloatRefusalReasons(t *testing.T) {
	for _, c := range []struct {
		v    float64
		want string
	}{
		{math.Inf(1), "canonicalize: non-finite number"},
		{math.Inf(-1), "canonicalize: non-finite number"},
		{math.NaN(), "canonicalize: non-finite number"},
		{1e20, "canonicalize: integer outside the safe range (|n| > 2^53-1)"},
		{-1e20, "canonicalize: integer outside the safe range (|n| > 2^53-1)"},
	} {
		if _, err := Canonicalize(c.v); err == nil || err.Error() != c.want {
			t.Fatalf("%v: %v", c.v, err)
		}
	}
}
