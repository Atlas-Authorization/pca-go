package pca

import "testing"

func TestM4xCanonicalizeFloatAtSafeIntegerBoundary(t *testing.T) {
	for _, c := range []struct {
		v    float64
		want string
	}{
		{9007199254740991, "9007199254740991"},
		{-9007199254740991, "-9007199254740991"},
	} {
		got, err := Canonicalize(c.v)
		if err != nil || got != c.want {
			t.Fatalf("%v: got %q, %v; want %q", c.v, got, err, c.want)
		}
	}
}
