package pca

import "testing"

func TestM2xCalibrateConfusionRefusesAnOversizedRow(t *testing.T) {
	s := map[string]any{"truth": "a", "predicted": "a"}
	samples := make([]any, 1000000)
	for i := range samples {
		samples[i] = s
	}
	_, err := ixTry(func() any { return ixCalibrateConfusion(samples, []any{"a"}, 0.5) })
	if err == nil {
		t.Fatal("a row of a million samples exceeds the bound and must be refused")
	}
}
