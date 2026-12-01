package pca

import "testing"

// agent_native.go rate caveat: a context without a recentActionTimes list, or a caveat without a numeric max or window, is
// refused rather than treated as an empty history.
func TestK11xRateCaveatMalformedInputsRefused(t *testing.T) {
	ctx := map[string]any{"now": 100000.0, "recentActionTimes": []any{}}
	if !AgentNativeCaveatEvaluator(map[string]any{"type": CaveatRate, "max": 5.0, "per_secs": 10.0}, ctx) {
		t.Fatal("a well-formed rate caveat over an empty history holds")
	}
	if AgentNativeCaveatEvaluator(map[string]any{"type": CaveatRate, "max": 5.0, "per_secs": 10.0}, map[string]any{"now": 100000.0}) {
		t.Fatal("a missing history is refused")
	}
	if AgentNativeCaveatEvaluator(map[string]any{"type": CaveatRate, "max": 5.0, "per_secs": "x"}, ctx) {
		t.Fatal("a non-numeric window is refused")
	}
	if AgentNativeCaveatEvaluator(map[string]any{"type": CaveatRate, "per_secs": 10.0}, ctx) {
		t.Fatal("a missing max is refused")
	}
}
