package pca

import "testing"

// An action without an "at" member is ordered at start + index, so it has a usable time.
func TestM6xSimulateUntimedActionHasFiniteTime(t *testing.T) {
	p := &CompiledPolicy{RiskPolicy: map[string]any{"bMax": 10.0, "lambda": 0.0, "kappa": 1.0, "theta1": 0.3, "theta2": 0.6}}
	out := SimulatePolicy(p, []map[string]any{{"verb": "kv.a", "resource": "r"}}, nil, 0)
	res := out["results"].([]any)
	if len(res) != 1 {
		t.Fatalf("one action gives one result: %v", res)
	}
	if m := res[0].(map[string]any); m["reason"] == "action has no finite time" {
		t.Fatalf("an untimed action must get start+index as its time: %v", m)
	}
}
