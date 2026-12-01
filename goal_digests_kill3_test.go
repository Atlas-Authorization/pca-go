package pca

import "testing"

func TestP5xGoalDigestWrappersReturnTheError(t *testing.T) {
	bad := map[string]any{"x": 1.5} // a float has no strict canonical form
	if s, err := GoalApprovalDigest(bad); err == nil || s != "" {
		t.Fatalf("got %q, %v", s, err)
	}
	if s, err := GoalDigest(bad); err == nil || s != "" {
		t.Fatalf("got %q, %v", s, err)
	}
	if s, err := GoalNlDigest("hello"); err != nil || s == "" {
		t.Fatalf("got %q, %v", s, err)
	}
}
