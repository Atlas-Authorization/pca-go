package pca

import (
	"math"
	"testing"
)

func TestKill2PriceCoverageNonFiniteExposureCountsAsZero(t *testing.T) {
	score := 0.9
	for _, e := range []float64{math.NaN(), math.Inf(1), math.Inf(-1), -5} {
		p := PriceCoverage(&score, e, nil)
		if p["declined"] != false || jsF(p["coverage"]) != 0 || jsF(p["premium"]) != 0 {
			t.Errorf("exposure %v: %v", e, p)
		}
	}
	if p := PriceCoverage(&score, 1000, nil); jsF(p["coverage"]) != 1000 {
		t.Errorf("finite exposure: %v", p)
	}
}

func TestKill2IssueCoverageQuoteRefusals(t *testing.T) {
	uw, err := NewKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	rep := func(score any) map[string]any { return map[string]any{"subject": "s", "score": score} }
	bad := []struct {
		name     string
		rep      map[string]any
		exposure float64
		now, ttl float64
		msg      string
	}{
		{"exposure NaN", rep(0.9), math.NaN(), 1, 1, "issueCoverageQuote: exposure must be finite and >= 0"},
		{"exposure Inf", rep(0.9), math.Inf(1), 1, 1, "issueCoverageQuote: exposure must be finite and >= 0"},
		{"exposure negative", rep(0.9), -1, 1, 1, "issueCoverageQuote: exposure must be finite and >= 0"},
		{"now NaN", rep(0.9), 1, math.NaN(), 1, "issueCoverageQuote: now and ttlMs must be finite, ttlMs > 0"},
		{"now Inf", rep(0.9), 1, math.Inf(1), 1, "issueCoverageQuote: now and ttlMs must be finite, ttlMs > 0"},
		{"ttl zero", rep(0.9), 1, 1, 0, "issueCoverageQuote: now and ttlMs must be finite, ttlMs > 0"},
		{"ttl Inf", rep(0.9), 1, 1, math.Inf(1), "issueCoverageQuote: now and ttlMs must be finite, ttlMs > 0"},
		{"score text", rep("x"), 1, 1, 1, "issueCoverageQuote: invalid reputation score"},
		{"score NaN", rep(math.NaN()), 1, 1, 1, "issueCoverageQuote: invalid reputation score"},
		{"score Inf", rep(math.Inf(1)), 1, 1, 1, "issueCoverageQuote: invalid reputation score"},
		{"score negative", rep(-0.5), 1, 1, 1, "issueCoverageQuote: invalid reputation score"},
		{"score above one", rep(1.5), 1, 1, 1, "issueCoverageQuote: invalid reputation score"},
		{"unsignable subject", map[string]any{"subject": math.NaN(), "score": 0.9}, 1, 1, 1, "canonicalize: non-finite number"},
	}
	for _, c := range bad {
		q, err := IssueCoverageQuote(c.rep, c.exposure, uw, c.now, c.ttl, nil)
		if err == nil || q != nil || err.Error() != c.msg {
			t.Errorf("%s: %v %v", c.name, q, err)
		}
	}
	// the smallest legal exposure, clock and ttl are accepted
	for _, c := range []struct{ exposure, now, ttl float64 }{{0, 0, 0.5}, {0.5, 0, 0.5}} {
		q, err := IssueCoverageQuote(rep(0.9), c.exposure, uw, c.now, c.ttl, nil)
		if err != nil || q == nil || q["sig"] == nil {
			t.Errorf("%+v: %v %v", c, q, err)
		}
	}
}
