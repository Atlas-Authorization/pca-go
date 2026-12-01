package pca

import "testing"

// Two distinct byte strings with the same UTF-16 reading keep their input order (a comparison of 0 is not "less").
func TestGoalModelSetDigestKeepsEqualUnitsInInputOrder(t *testing.T) {
	got := goalModelSetDigest([]any{"\xff", "\xfe"})
	want := goalDigestOf(map[string]any{"d": "atlas-pca/goal-model-set/v1", "models": []any{"\xff", "\xfe"}})
	if got != want {
		t.Fatalf("equal-unit ids were reordered: %s != %s", got, want)
	}
}
