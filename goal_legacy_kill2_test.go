package pca

import "testing"

func TestL4LegacyExactResourceIsNotWildcard(t *testing.T) {
	cat := NewCatalog([]CatalogAction{{Connector: "c", Action: "a", Verb: "c.a", Reversibility: "reversible", Resource: "doc:1"}})
	r := goalLiftLegacy(map[string]any{"permissions": map[string]any{"c": []any{"a"}}, "principal": "p"}, cat)
	g := r["goal"].(map[string]any)
	res := g["grants"].([]any)[0].(map[string]any)["res"].(map[string]any)
	if res["k"] != "exact" || res["id"] != "doc:1" {
		t.Fatalf("got %v", res)
	}
	if len(g["wildcardAck"].([]any)) != 0 {
		t.Fatal("an exact resource is no wildcard")
	}
}
