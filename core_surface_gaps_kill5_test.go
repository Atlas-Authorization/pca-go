package pca

import "testing"

// A panic inside the per-hop shape check is reported as a malformed chain with zero PQ hops, never propagated.
func TestP8xVerifyChainCheapRecoversAPanickingHop(t *testing.T) {
	old := chainCheapWellTyped
	chainCheapWellTyped = func(any) (map[string]any, bool) { panic("boom") }
	defer func() { chainCheapWellTyped = old }()
	pq, reason := VerifyChainCheap([]any{map[string]any{}}, "", false, nil)
	if pq != 0 {
		t.Fatalf("pqHops = %d", pq)
	}
	if reason != "malformed capability chain: boom" {
		t.Fatalf("reason = %q", reason)
	}
}
