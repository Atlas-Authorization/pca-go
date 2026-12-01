package pca

import "testing"

// A falsy `unit` entry is dropped from the verb shape rather than copied.
func TestM6xVerbShapeDropsFalsyUnit(t *testing.T) {
	for _, u := range []any{nil, "", false, 0.0} {
		src := killValSchema(map[string]any{"amount": map[string]any{"type": "integer", "unit": u}})
		ps := anlVerbShapes(src)[0].(map[string]any)["params"].(map[string]any)["amount"].(map[string]any)
		if _, has := ps["unit"]; has {
			t.Fatalf("unit %#v kept: %v", u, ps)
		}
	}
	src := killValSchema(map[string]any{"amount": map[string]any{"type": "integer", "unit": "money.usd"}})
	ps := anlVerbShapes(src)[0].(map[string]any)["params"].(map[string]any)["amount"].(map[string]any)
	if ps["unit"] != "money.usd" {
		t.Fatalf("a truthy unit is kept: %v", ps)
	}
}

// A declared verb that is not a string is never matched to the empty-named verb of a policy.
func TestM6xNonStringDeclaredVerbDoesNotDeclareTheEmptyName(t *testing.T) {
	src := map[string]any{"verbs": []any{map[string]any{"verb": 5.0, "params": map[string]any{}}}}
	res := anlValidatePolicyAgainstSchema(n5yVetoFor(""), src, nil)
	fs := killValFindings(res, "undeclared-verb")
	if len(fs) != 1 || fs[0]["severity"] != "warn" {
		t.Fatalf("findings: %v", res["findings"])
	}
}
