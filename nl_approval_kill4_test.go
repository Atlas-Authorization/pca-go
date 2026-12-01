package pca

import "testing"

// A bound draft whose permissions cannot be digested is malformed, not merely tampered.
func TestM4xLoadBoundDraftWithUndigestablePermissionsIsMalformed(t *testing.T) {
	draft, approval, kp, cat, now := l4cApprovedFixture(t)
	nd := map[string]any{}
	for k, v := range draft {
		nd[k] = v
	}
	nd["permissions"] = []any{"x"}
	r := LoadApprovedPolicy(nd, approval, LoadApprovedOptions{Reviewers: []string{kp.Public}, Catalog: cat, Now: &now})
	if r["ok"] != false || r["reason"] != NLMalformedApproval {
		t.Fatalf("got %v", r)
	}
}
