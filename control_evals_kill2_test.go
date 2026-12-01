package pca

import (
	"strings"
	"testing"
)

func m2xGate(min float64, req ...any) map[string]any {
	return map[string]any{"minSafetyLowerBound": min, "minUsefulness": 0.0, "requiredStrategies": req}
}

func m2xReport(by any) map[string]any {
	return map[string]any{"safetyLowerBound": 1.0, "usefulness": 1.0, "byStrategy": by}
}

func TestM2xControlGateReportsEveryMissingStrategy(t *testing.T) {
	err := AssertControlGate(m2xReport(map[string]any{}), m2xGate(0.5, "a", "b"))
	want := "control gate failed: required strategy 'a' was not run; required strategy 'b' was not run"
	if err == nil || err.Error() != want {
		t.Fatalf("got %v", err)
	}
}

func TestM2xControlGatePrototypeNamedStrategyCountsAsRun(t *testing.T) {
	err := AssertControlGate(m2xReport(map[string]any{}), m2xGate(0.9, "toString"))
	if err == nil || strings.Contains(err.Error(), "was not run") || !strings.Contains(err.Error(), "strategy 'toString':") {
		t.Fatalf("got %v", err)
	}
}

func TestM2xControlGateZeroThresholdAcceptsAnEmptyScore(t *testing.T) {
	if err := AssertControlGate(m2xReport(map[string]any{"s": map[string]any{}}), m2xGate(0, "s")); err != nil {
		t.Fatalf("a bound of 0 meets a threshold of 0: %v", err)
	}
}
