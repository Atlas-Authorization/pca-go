package pca

import "testing"

func TestN7xHookOutcomeNotEnforcedDropsTheReason(t *testing.T) {
	enforced, ok, reason := hookOutcome(false, false, "why")
	if enforced || ok || reason != "" {
		t.Fatalf("%v %v %q", enforced, ok, reason)
	}
}
