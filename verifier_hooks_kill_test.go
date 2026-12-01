package pca

import "testing"

func TestRunZkHookNilEnforcesNothing(t *testing.T) {
	enforced, ok, reason := runZkHook(nil, map[string]any{})
	if enforced || ok || reason != "" {
		t.Fatalf("nil hook: %v %v %q", enforced, ok, reason)
	}
}
