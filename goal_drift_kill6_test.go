package pca

import "testing"

func TestP8xGoalDriftNodeHexNeedsAString(t *testing.T) {
	_, err := anlTry(func() any { return goalDriftNodeHex(5) })
	if err == nil || err.Error() != "the first argument must be a string" {
		t.Fatalf("got %v", err)
	}
}

// Seeing a parameter again never re-records the first-seen order.
func TestP8xGoalDriftSeenOrderUnchangedByRepeat(t *testing.T) {
	m := goalNewDriftMonitor(map[string]any{}, nil)
	m.observe(kill3DriftAct(map[string]any{"b": n6xDriftQ(1)}), goalNum(0))
	m.observe(kill3DriftAct(map[string]any{"a": n6xDriftQ(1)}), goalNum(1))
	m.observe(kill3DriftAct(map[string]any{"b": n6xDriftQ(2)}), goalNum(2))
	keys := jsKeys(m.st["seen"].(map[string]any))
	if len(keys) != 2 || keys[0] != "b" || keys[1] != "a" {
		t.Fatalf("keys: %v", keys)
	}
}
