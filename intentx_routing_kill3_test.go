package pca

import (
	"math"
	"testing"
)

func TestM6xRtQuantizeUpLeavesNonPositiveAndRoundsSmallValuesUp(t *testing.T) {
	if got := ixRtQuantizeUp(-1.5e-7); got != -1.5e-7 {
		t.Fatalf("a negative value is returned unchanged: %v", got)
	}
	if got := ixRtQuantizeUp(math.Inf(-1)); !math.IsInf(got, -1) {
		t.Fatalf("negative infinity: %v", got)
	}
	if got := ixRtQuantizeUp(math.NaN()); !math.IsNaN(got) {
		t.Fatalf("NaN: %v", got)
	}
	// a positive value below one rounds up to the next microunit
	if got := ixRtQuantizeUp(1.5e-7); got != 1e-6 {
		t.Fatalf("1.5e-7 rounds up to 1e-6, got %v", got)
	}
}

func TestM6xRtPowerCurveRefusesEveryBadGamma(t *testing.T) {
	const msg = "bondAmount: power curve requires finite gamma >= 1"
	for name, g := range map[string]any{"missing": nil, "string": "2", "nan": math.NaN(), "inf": math.Inf(1), "below one": 0.5} {
		curve := map[string]any{"kind": "power"}
		if g != nil {
			curve["gamma"] = g
		}
		policy := map[string]any{"floor": 0.0, "k": 1.0, "curve": curve}
		if _, err := IntentBondAmount(policy, 5); err == nil || err.Error() != msg {
			t.Errorf("%s: err %v", name, err)
		}
	}
	policy := map[string]any{"floor": 0.0, "k": 1.0, "curve": map[string]any{"kind": "power", "gamma": 1.0}}
	if _, err := IntentBondAmount(policy, 5); err != nil {
		t.Errorf("gamma 1 is the lowest allowed: %v", err)
	}
}
