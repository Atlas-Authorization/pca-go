package pca

import "testing"

func TestL4BlastNegativeClampsToZero(t *testing.T) {
	for name, r := range map[string]map[string]any{"of": ActionBlastOfFloat(-5.0), "exact": ActionBlastExactOfFloat(-5.0)} {
		if r["ppm"] != jsNumber(0) || r["radius"] != "one" {
			t.Fatalf("%s: negative blast is ppm 0, radius one, got %v", name, r)
		}
	}
}
