package pca

import "testing"

func n5xLegacyErr(t *testing.T, cat *Catalog, in map[string]any) string {
	t.Helper()
	_, err := GoalLiftLegacy(in, cat)
	if err == nil {
		t.Fatal("expected a refusal")
	}
	return err.Error()
}

func TestN5xLegacyRefusesPatternResources(t *testing.T) {
	for _, res := range []string{"doc:*", "doc:?", "re:doc"} {
		cat := NewCatalog([]CatalogAction{{Connector: "c", Action: "a", Verb: "c.a", Reversibility: "reversible", Resource: res}})
		got := n5xLegacyErr(t, cat, map[string]any{"permissions": map[string]any{"c": []any{"a"}}, "principal": "p"})
		want := "liftLegacy: resource pattern '" + res + "' of c.a is not expressible; name exact resources or acknowledge a wildcard"
		if got != want {
			t.Fatalf("%s: got %q", res, got)
		}
	}
}

func TestN5xLegacyRefusesNonStringLimit(t *testing.T) {
	cat := NewCatalog([]CatalogAction{{Connector: "c", Action: "a", Verb: "c.a", Reversibility: "reversible"}})
	got := n5xLegacyErr(t, cat, map[string]any{"permissions": map[string]any{"c": []any{"a"}}, "principal": "p", "limits": map[string]any{"c.a": 5.0}})
	if got != "liftLegacy: limit for c.a must be a string" {
		t.Fatalf("got %q", got)
	}
}
