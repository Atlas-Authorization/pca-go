package pca

import "testing"

// An action needing the standard proof (t=2) is still metered: an empty budget escalates it, only the strong tier skips the meter.
func TestHarnessStepMetersStandardTierActions(t *testing.T) {
	pol := DefaultRiskPolicy()
	pol["theta1"] = 0.0
	pol["theta2"] = 1.0
	o := hkOpts([]map[string]any{hkNode("n")}, 0)
	o.Now = func() float64 { return 1000 }
	o.Policy = pol
	h, err := NewHarness(o)
	if err != nil {
		t.Fatal(err)
	}
	out := hkStep(h, "n")
	if out["ok"] != false || out["reason"] != "over_budget" {
		t.Errorf("standard tier on an empty budget: %v", out)
	}
}
