package pca

import "testing"

func TestLane8RagEnvOnlyWhenPrincipalHasEnv(t *testing.T) {
	pol := []any{map[string]any{"verb": "can_view", "resource": "document:*",
		"where": []any{map[string]any{"field": "env", "op": "exists"}}}}
	docs := []any{map[string]any{"id": "d", "acl": map[string]any{"relation": "can_view", "object": "document:d"}}}
	out, _, err := RagFilterDocuments(map[string]any{"id": "user:a", "env": map[string]any{"x": "y"}}, docs, pol, nil)
	if err != nil || len(out) != 1 {
		t.Fatalf("a principal with env satisfies the exists condition: %v %v", out, err)
	}
	out, _, err = RagFilterDocuments(map[string]any{"id": "user:a"}, docs, pol, nil)
	if err != nil || len(out) != 0 {
		t.Fatalf("a principal without env must not have an env member in the context: %v %v", out, err)
	}
}
