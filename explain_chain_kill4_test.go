package pca

import "testing"

// A cap without a caveats list introduces nothing, so the hop that introduces a leaf caveat is the leaf itself.
func TestP8xBudgetNodesSkipsCapWithoutCaveatList(t *testing.T) {
	cv := map[string]any{"type": "budget_alloc", "limit": float64(5)}
	nodes, err := ExplainBudgetAllocNodes([]any{
		map[string]any{"id": "root", "holder": "h"},
		map[string]any{"id": "leaf", "holder": "h2", "caveats": []any{cv}},
	})
	if err != nil || len(nodes) != 1 {
		t.Fatalf("%v %v", nodes, err)
	}
	node := nodes[0].(map[string]any)
	if node["capId"] != "leaf" {
		t.Fatalf("introduced by %v", node["capId"])
	}
}

// A delegated hop adds only the caveats beyond its parent's.
func TestP8xExplainChainHopAddsCaveatsBeyondParent(t *testing.T) {
	a := map[string]any{"type": "alpha"}
	b := map[string]any{"type": "beta"}
	e, err := ExplainChain([]any{
		map[string]any{"id": "c0", "issuer": "iss", "holder": "h0", "caveats": []any{a}},
		map[string]any{"id": "c1", "issuer": "h0", "holder": "h1", "caveats": []any{a, b}},
	}, map[string]any{})
	if err != nil {
		t.Fatal(err)
	}
	hops := e["hops"].([]any)
	if len(hops) != 2 {
		t.Fatalf("hops: %v", hops)
	}
	h1 := hops[1].(map[string]any)
	added := h1["addedCaveats"].([]any)
	types := h1["addedCaveatTypes"].([]any)
	if len(added) != 1 || len(types) != 1 {
		t.Fatalf("added: %v %v", added, types)
	}
}
