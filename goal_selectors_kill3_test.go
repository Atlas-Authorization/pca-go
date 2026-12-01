package pca

import "testing"

// A role path the verb does not declare resolves to nothing.
func TestK5xSelResolveRoleUndeclaredPath(t *testing.T) {
	cat := l2cSelCat()
	cat["verbs"].([]any)[0].(map[string]any)["roles"] = map[string]any{"recipient": []any{"nowhere"}}
	if r := goalResolveRole(l2cSelOnt(), cat, "v1", "recipient"); r != nil {
		t.Fatalf("got %v", r)
	}
}

func TestK5xSelExportedWrappersReturnTheirResult(t *testing.T) {
	r, err := GoalResolveRole(l2cSelOnt(), l2cSelCat(), "v1", "recipient")
	if err != nil || r == nil || r["path"] != "to" || r["ty"] != "str" {
		t.Fatalf("GoalResolveRole: %v %v", r, err)
	}
	reg := Registry{"x.t": TraitDef{ID: "x.t", Implies: []string{"x.u"}}, "x.u": TraitDef{ID: "x.u"}}
	cl, err := GoalTraitClosure([]any{"x.t"}, reg)
	if err != nil || len(cl) != 2 || cl[0] != "x.t" || cl[1] != "x.u" {
		t.Fatalf("GoalTraitClosure: %v %v", cl, err)
	}
}

// Only a string selector element is looked up in the registry for its card; any other value is shown as itself.
func TestK5xSelTextOfANonStringElementIgnoresTheRegistry(t *testing.T) {
	reg := Registry{"": TraitDef{ID: "", Card: "WRONG"}}
	got := goalSelectorsText([]any{5.0}, []any{}, reg)
	if want := "every action that " + anlJS(5.0); got != want {
		t.Fatalf("got %q want %q", got, want)
	}
}
