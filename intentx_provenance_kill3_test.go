package pca

import (
	"math"
	"testing"
)

func p6xUtil(o any) float64 { return o.(float64) }
func p6xAll(any) bool        { return true }

// An option of utility -Inf is never the best one: a chosen -Inf option has no regret (not NaN).
func TestP6xRegretNegativeInfinityOption(t *testing.T) {
	c := IntentRegretCase{Feasible: []any{1.0}, Chosen: 1.0, Admits: p6xAll, Utility: func(any) float64 { return math.Inf(-1) }}
	r, adm := ixWithinGrantRegret(c)
	if !adm || r != 0 {
		t.Fatalf("%v %v", r, adm)
	}
}

// A positive scale below 1 is used as given.
func TestP6xRegretReportFractionalScale(t *testing.T) {
	c := IntentRegretCase{Feasible: []any{1.0, 2.0}, Chosen: 1.0, Admits: p6xAll, Utility: p6xUtil}
	out := IntentRegretReport([]IntentRegretCase{c}, 0.5)
	if out["regret_est_ppm"] != 2000000.0 {
		t.Fatalf("%v", out["regret_est_ppm"])
	}
}
