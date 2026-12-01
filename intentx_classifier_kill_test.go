package pca

import "testing"

func TestN4xCalibrateConfusionDeltaBounds(t *testing.T) {
	labels := []any{"a", "b"}
	if got := n4xIxPanicMsg(func() { ixCalibrateConfusion(nil, labels, 1) }); got != "calibrateConfusion: delta must be in (0, 1)" {
		t.Fatalf("delta 1: %q", got)
	}
	if got := n4xIxPanicMsg(func() { ixCalibrateConfusion(nil, labels, 0) }); got != "calibrateConfusion: delta must be in (0, 1)" {
		t.Fatalf("delta 0: %q", got)
	}
	samples := []any{map[string]any{"truth": "a", "predicted": "a"}}
	out := ixCalibrateConfusion(samples, labels, 0.9)
	if out["delta_ppm"] != float64(900000) {
		t.Fatalf("delta_ppm = %v", out["delta_ppm"])
	}
}
