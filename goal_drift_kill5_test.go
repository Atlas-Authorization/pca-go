package pca

import "testing"

func TestM2xGoalDriftKnownResourcesDedupes(t *testing.T) {
	ex := func(id string) map[string]any {
		return map[string]any{"res": map[string]any{"k": "exact", "id": id}}
	}
	g := map[string]any{"grants": []any{ex("a"), ex("a"), ex("b")}}
	got := goalDriftKnownResources(g)
	if len(got) != 2 || got[0] != "a" || got[1] != "b" {
		t.Fatalf("known resources: %v", got)
	}
}
