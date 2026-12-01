package pca

import (
	"strings"
	"testing"
)

func killTRTriggerCases(t *testing.T, vetoVerb string) int {
	t.Helper()
	policy := map[string]any{
		"predicates": []any{map[string]any{"verb": "a"}},
		"vetoes":     []any{map[string]any{"id": "vv", "when": map[string]any{"verb": vetoVerb}}},
	}
	doc := anlGenerateBoundaryTests(policy, nil)
	n := 0
	for _, c := range doc["cases"].([]any) {
		if strings.HasSuffix(c.(map[string]any)["name"].(string), ": trigger") {
			n++
		}
	}
	return n
}

// A prohibition no permit-admitted action can reach yields no trigger case (and must not index an empty hit list).
func TestKillAnalyzerBoundaryTestsTriggerOnlyWhenReachable(t *testing.T) {
	if got := killTRTriggerCases(t, "b"); got != 0 {
		t.Fatalf("unreachable veto produced %d trigger cases", got)
	}
	if got := killTRTriggerCases(t, "a"); got != 1 {
		t.Fatalf("reachable veto produced %d trigger cases, want 1", got)
	}
}
