package pca

import (
	"math"
	"testing"
)

func TestN5xValidateWindowNonFiniteInputs(t *testing.T) {
	p := DefaultChallengeWindowPolicy
	nan, inf := math.NaN(), math.Inf(1)
	for _, now := range []float64{nan, inf, math.Inf(-1)} {
		if got := ValidateWindow(1000, 60000, now, p); got != "server time is not finite" {
			t.Fatalf("serverNow %v: %q", now, got)
		}
	}
	for _, c := range [][2]float64{{nan, 60000}, {inf, 60000}, {math.Inf(-1), 60000}, {1000, nan}, {1000, inf}, {1000, math.Inf(-1)}} {
		if got := ValidateWindow(c[0], c[1], 1000, p); got != "malformed challenge window" {
			t.Fatalf("issuedAt %v window %v: %q", c[0], c[1], got)
		}
	}
}
