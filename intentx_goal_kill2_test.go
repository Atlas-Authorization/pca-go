package pca

import "testing"

func TestP7xParseIntentGoalRefusals(t *testing.T) {
	for _, bad := range []string{"", "ref", "pca-intent:v2:ref", intentGoalPrefix, intentGoalPrefix + ":d", intentGoalPrefix + "r:d:x"} {
		if r, d, ok := ParseIntentGoal(bad); ok || r != "" || d != "" {
			t.Errorf("%q: %q %q %v", bad, r, d, ok)
		}
	}
	if r, d, ok := ParseIntentGoal(intentGoalPrefix + "r:d"); !ok || r != "r" || d != "d" {
		t.Errorf("ref+digest: %q %q %v", r, d, ok)
	}
	if r, d, ok := ParseIntentGoal(intentGoalPrefix + "r"); !ok || r != "r" || d != "" {
		t.Errorf("ref only: %q %q %v", r, d, ok)
	}
}
