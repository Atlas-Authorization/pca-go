package pca

import (
	"math"
	"testing"
)

func TestN1zResolveWindowRefusesNonFiniteServerNow(t *testing.T) {
	for _, now := range []float64{math.NaN(), math.Inf(1), math.Inf(-1)} {
		at, win, err := ResolveWindow(DefaultChallengeWindowPolicy, now, nil, 60000)
		if err == nil || err.Error() != "resolveWindow: serverNow must be finite" || at != 0 || win != 0 {
			t.Errorf("serverNow %v: %v %v %v", now, at, win, err)
		}
	}
}

func TestN1zResolveWindowRequestedAndClamps(t *testing.T) {
	p := ChallengeWindowPolicy{MinWindowMs: 1000, MaxWindowMs: 86_400_000, MaxSkewMs: 5000}
	f := func(v float64) *float64 { return &v }
	for _, c := range []struct {
		name string
		req  *float64
		pol  ChallengeWindowPolicy
		want float64
	}{
		{"nil takes the default", nil, p, 60000},
		{"a request is used", f(120000), p, 120000},
		{"NaN takes the default", f(math.NaN()), p, 60000},
		{"+Inf takes the default", f(math.Inf(1)), p, 60000},
		{"-Inf takes the default", f(math.Inf(-1)), p, 60000},
		{"below the library floor", f(10), p, 30000},
		{"below the policy minimum", f(10), ChallengeWindowPolicy{MinWindowMs: 40000, MaxWindowMs: 86_400_000}, 40000},
		{"above the maximum", f(1e12), p, 86_400_000},
	} {
		at, win, err := ResolveWindow(c.pol, 5000, c.req, 60000)
		if err != nil || at != 5000 || win != c.want {
			t.Errorf("%s: issued %v window %v err %v, want window %v", c.name, at, win, err, c.want)
		}
	}
}
