package pca

import "testing"

func TestP4xLegacyInputRefusals(t *testing.T) {
	perms := map[string]any{"c": []any{"a"}}
	for _, c := range []struct {
		name string
		in   any
		want string
	}{
		{"not an object", "nope", "liftLegacy: input must be an object"},
		{"no permissions", map[string]any{"principal": "p"}, "liftLegacy: permissions is required"},
		{"no principal", map[string]any{"permissions": perms}, "liftLegacy: principal is required"},
	} {
		_, err := GoalLiftLegacy(c.in, nil)
		if err == nil || err.Error() != c.want {
			t.Errorf("%s: %v", c.name, err)
		}
	}
}

// A permission map the policy compiler refuses is refused with that compiler's own message.
func TestP4xLegacyRelaysThePolicyCompilerError(t *testing.T) {
	bad := "not a permission map"
	_, want := CompilePolicy(PolicyOptions{Permissions: bad})
	if want == nil {
		t.Fatal("precondition: the compiler must refuse a string permission map")
	}
	_, err := GoalLiftLegacy(map[string]any{"permissions": bad, "principal": "p"}, nil)
	if err == nil || err.Error() != want.Error() {
		t.Fatalf("got %v want %v", err, want)
	}
}

// The error-returning form returns the lifted goal and ontology on success.
func TestP4xGoalLiftLegacyReturnsTheLift(t *testing.T) {
	cat := NewCatalog([]CatalogAction{{Connector: "c", Action: "a", Verb: "c.a", Reversibility: "reversible"}})
	r, err := GoalLiftLegacy(map[string]any{"permissions": map[string]any{"c": []any{"a"}}, "principal": "p"}, cat)
	if err != nil || r == nil || r["goal"] == nil || r["ontology"] == nil {
		t.Fatalf("%v %v", r, err)
	}
	if r["goal"].(map[string]any)["principal"] != "p" {
		t.Fatalf("%v", r["goal"])
	}
	// no resource in the catalog: a wildcard grant that is acknowledged
	if got := r["goal"].(map[string]any)["wildcardAck"].([]any); len(got) != 1 || got[0] != "g:c.a" {
		t.Fatalf("wildcardAck %v", got)
	}
}
