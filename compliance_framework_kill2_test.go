package pca

import (
	"math"
	"testing"
)

func TestN7xEuAiActOversightNeedsReviewOrABound(t *testing.T) {
	status := func(human int) any {
		cs := cmpFwControls("eu-ai-act", map[string]any{}, cmpFwSummary{humanOverseen: human, autonomousBound: math.NaN()})
		return cs[1].(map[string]any)["status"]
	}
	if got := status(0); got != "warn" {
		t.Fatalf("no human review and no bound: %v", got)
	}
	if got := status(1); got != "pass" {
		t.Fatalf("one human review: %v", got)
	}
}
