package pca

import "testing"

func n6xDriftQ(n int64) map[string]any {
	return map[string]any{"k": "q", "q": map[string]any{"n": goalNum(n)}}
}

// An action whose params are not an object is the reference's TypeError, not a silent pass.
func TestN6xGoalDriftObserveNeedsParams(t *testing.T) {
	m := goalNewDriftMonitor(map[string]any{}, nil)
	_, err := anlTry(func() any { return m.observe(map[string]any{"verb": "v", "res": "r"}, goalNum(0)) })
	if err == nil || err.Error() != "params.items is not a function" {
		t.Fatalf("got %v", err)
	}
}

// A non-quantity param is skipped without stopping the scan of the params after it.
func TestN6xGoalDriftNonQuantityParamDoesNotStopTheScan(t *testing.T) {
	m := goalNewDriftMonitor(map[string]any{}, nil)
	m.observe(kill3DriftAct(map[string]any{"a": map[string]any{"k": "s"}, "b": n6xDriftQ(1)}), goalNum(0))
	seen := m.st["seen"].(map[string]any)
	if _, has := seen["b"]; !has {
		t.Fatalf("seen: %v", seen)
	}
	if _, has := seen["a"]; has {
		t.Fatalf("seen: %v", seen)
	}
}

// The seen map remembers the order its parameters first appeared in.
func TestN6xGoalDriftSeenKeepsFirstSeenOrder(t *testing.T) {
	m := goalNewDriftMonitor(map[string]any{}, nil)
	m.observe(kill3DriftAct(map[string]any{"b": n6xDriftQ(1)}), goalNum(0))
	m.observe(kill3DriftAct(map[string]any{"a": n6xDriftQ(1)}), goalNum(1))
	keys := jsKeys(m.st["seen"].(map[string]any))
	if len(keys) != 2 || keys[0] != "b" || keys[1] != "a" {
		t.Fatalf("keys: %v", keys)
	}
}
