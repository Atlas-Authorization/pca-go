package pca

import "testing"

func TestN7xBudgetNodesIntroducingCapWithoutIdThrows(t *testing.T) {
	cv := map[string]any{"type": "budget_alloc", "limit": float64(5)}
	_, err := ExplainBudgetAllocNodes([]any{map[string]any{"holder": "h", "caveats": []any{cv}}})
	if err == nil || err.Error() != "canonicalize: undefined member" {
		t.Fatalf("a budget caveat on a cap without an id: %v", err)
	}
	nodes, err := ExplainBudgetAllocNodes([]any{map[string]any{"id": "c", "holder": "h", "caveats": []any{cv}}})
	if err != nil || len(nodes) != 1 {
		t.Fatalf("with an id: %v %v", nodes, err)
	}
}
