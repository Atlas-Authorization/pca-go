package pca

import (
	"math"
	"testing"
)

func TestP4xCanonicalizeFloatErrorsAreSpecific(t *testing.T) {
	for _, c := range []struct {
		v    float64
		want string
	}{
		{math.Inf(1), "canonicalize: non-finite number"},
		{math.Inf(-1), "canonicalize: non-finite number"},
		{math.NaN(), "canonicalize: non-finite number"},
		{9007199254740992, "canonicalize: integer outside the safe range (|n| > 2^53-1)"},
		{-9007199254740992, "canonicalize: integer outside the safe range (|n| > 2^53-1)"},
		{1e300, "canonicalize: integer outside the safe range (|n| > 2^53-1)"},
	} {
		got, err := Canonicalize(c.v)
		if err == nil || err.Error() != c.want {
			t.Fatalf("%v: got %q, %v; want error %q", c.v, got, err, c.want)
		}
	}
}
