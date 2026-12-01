package pca

import (
	"math"
	"testing"
)

func TestL6RtQuantizeUpKeepsAnOverflowingValue(t *testing.T) {
	// 1e305 * 1e6 overflows to +Inf: the value must come back unchanged rather than as Inf
	if got := ixRtQuantizeUp(1e305); got != 1e305 {
		t.Fatalf("got %v", got)
	}
}

func TestL6RtPiecewiseRejectsANegativeMarginalRate(t *testing.T) {
	policy := map[string]any{"floor": 0.0, "k": 1.0, "curve": map[string]any{"kind": "piecewise",
		"tiers": []any{map[string]any{"upTo": 10.0, "marginalK": -1.0}}}}
	_, err := IntentBondAmount(policy, 5)
	if err == nil || err.Error() != "bondAmount: piecewise `marginalK` must be a finite number >= 0" {
		t.Fatalf("err %v", err)
	}
	policy["curve"] = map[string]any{"kind": "piecewise", "tiers": []any{map[string]any{"upTo": 10.0, "marginalK": math.Inf(1)}}}
	if _, err := IntentBondAmount(policy, 5); err == nil || err.Error() != "bondAmount: piecewise `marginalK` must be a finite number >= 0" {
		t.Fatalf("inf err %v", err)
	}
}

func TestL6RtPiecewiseNegativeExposureAddsNothing(t *testing.T) {
	curve := map[string]any{"kind": "piecewise", "tiers": []any{map[string]any{"upTo": 10.0, "marginalK": 2.0}}}
	if got := ixRtCurve(curve, 1.0, -5.0); got != 0 {
		t.Fatalf("got %v", got)
	}
	if got := ixRtCurve(curve, 1.0, 4.0); got != 8 {
		t.Fatalf("got %v", got)
	}
}

func TestL6RtDefaultBondPolicy(t *testing.T) {
	for _, c := range []struct{ exposure, want float64 }{{0.5, 1}, {3, 3}, {0, 1}} {
		if got := ixRtBond(ixRtDefaultBond, c.exposure); got != c.want {
			t.Fatalf("exposure %v: got %v want %v", c.exposure, got, c.want)
		}
	}
}
