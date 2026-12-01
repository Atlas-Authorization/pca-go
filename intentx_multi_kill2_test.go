package pca

import "testing"

// A threshold of zero is always met; a threshold of exactly 2^24 is the largest accepted (and cannot be met with no principals).
func TestN5xJointAcceptanceThresholdEdges(t *testing.T) {
	zero := map[string]any{"threshold": 0.0, "weights": []any{}, "veto": []any{}}
	got, err := ixTry(func() any { return ixJointAcceptance(zero, []any{}) })
	if err != nil || got != 1.0 {
		t.Fatalf("threshold 0: %v %v", got, err)
	}
	top := map[string]any{"threshold": float64(1 << 24), "weights": []any{}, "veto": []any{}}
	got, err = ixTry(func() any { return ixJointAcceptance(top, []any{}) })
	if err != nil || got != 0.0 {
		t.Fatalf("threshold 2^24: %v %v", got, err)
	}
}
