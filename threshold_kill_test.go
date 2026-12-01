package pca

import "testing"

func TestKillThresholdTRefusalReturnsZero(t *testing.T) {
	for _, v := range []any{"2", nil, 0, 4, 1.5, true} {
		got, ok := thresholdT(v)
		if ok || got != 0 {
			t.Fatalf("%v: got %d %v", v, got, ok)
		}
	}
	if got, ok := thresholdT(2); !ok || got != 2 {
		t.Fatalf("2: %d %v", got, ok)
	}
}
