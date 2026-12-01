package pca

import (
	"math"
	"testing"
)

// research_budget_forecast.go RecommendPolicy: a negative-infinite count or risk is refused, like a positive-infinite one.
func TestN1xRecommendPolicyRefusesNegativeInfinity(t *testing.T) {
	for name, c := range map[string][2]float64{
		"count +inf": {math.Inf(1), 0.5}, "count -inf": {math.Inf(-1), 0.5},
		"risk +inf": {10, math.Inf(1)}, "risk -inf": {10, math.Inf(-1)},
	} {
		if _, err := RecommendPolicy(c[0], c[1], nil); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
}
