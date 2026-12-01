package pca

import (
	"math"
	"testing"
)

// PcactnCheapClaims refuses each kind of unsafe verifier clock separately.
func TestP6xCheapClaimsUnsafeClocks(t *testing.T) {
	p := map[string]any{"aud": "rs", "iat": 1000.0, "exp": 2000.0}
	for name, now := range map[string]float64{"fractional": 1500.5, "+inf": math.Inf(1), "-inf": math.Inf(-1), "nan": math.NaN(), "huge": 1e300, "past 2^53": 9007199254740994.0} {
		c, r := PcactnCheapClaims(p, "rs", now)
		if c != "validity" || r != "the verifier clock is not a safe integer epoch-ms" {
			t.Errorf("%s: %q %q", name, c, r)
		}
	}
	if c, r := PcactnCheapClaims(p, "rs", 1500); c != "" || r != "" {
		t.Errorf("control: %q %q", c, r)
	}
}

// CollectObligations: a rule without an obligations member is refused as empty, and a non-list rule set is refused.
func TestP6xCollectObligationsMissingAndNonList(t *testing.T) {
	rule := []any{map[string]any{"id": "r", "when": map[string]any{"all_of": []any{}}}}
	if got := collectReason(rule); got != "obligation rule 'r': obligations must not be empty" {
		t.Fatalf("missing: %q", got)
	}
	if got := collectReason("x"); got != "obligation rules must be an array" {
		t.Fatalf("non-list: %q", got)
	}
}
