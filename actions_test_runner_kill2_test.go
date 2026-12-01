package pca

import (
	"encoding/json"
	"reflect"
	"testing"
)

// actions_test_runner.go trGrantOf: the where conditions only match declared params, and only well-formed conditions.
func TestN1yTrGrantOfWhereShapes(t *testing.T) {
	d := killTrPay(t)
	flat := map[string]any{"customer": "cus_12345678", "amount": json.Number("3"), "zz": "x", "name": "x"}
	sel := func(where map[string]any) trSel { return trSel{hasVerb: true, verb: "acme.pay.send", where: where} }
	if _, ok := trGrantOf(sel(map[string]any{"zz": []any{"x"}}), d, flat, nil); ok {
		t.Fatal("a where key the def does not declare matches nothing, even when the call carries it")
	}
	if cav, ok := trGrantOf(sel(map[string]any{"amount": map[string]any{"max": json.Number("5")}}), d, flat, nil); !ok || !reflect.DeepEqual(cav, []string{"amount_cap"}) {
		t.Fatalf("a numeric bound on the amount: %v %v", cav, ok)
	}
	strFlat := map[string]any{"customer": "cus_12345678", "amount": "x"}
	if _, ok := trGrantOf(sel(map[string]any{"amount": map[string]any{"max": json.Number("5")}}), d, strFlat, nil); ok {
		t.Fatal("a numeric bound does not match a string value")
	}
	if _, ok := trGrantOf(sel(map[string]any{"customer": "cus_12345678"}), d, flat, nil); ok {
		t.Fatal("a condition that is neither a list nor a bound matches nothing")
	}
}

// actions_test_runner.go trGrantOf: contact params and the payee party stand for a recipient_scope caveat.
func TestN1yTrGrantOfRecipientRoles(t *testing.T) {
	d := map[string]any{"verb": "v.v", "params": map[string]any{
		"to":    map[string]any{"role": "contact.email"},
		"payee": map[string]any{"role": "party.payee"},
	}}
	flat := map[string]any{"to": "a", "payee": "p"}
	for _, name := range []string{"to", "payee"} {
		sel := trSel{hasVerb: true, verb: "v.v", where: map[string]any{name: []any{flat[name]}}}
		if cav, ok := trGrantOf(sel, d, flat, nil); !ok || !reflect.DeepEqual(cav, []string{"recipient_scope"}) {
			t.Fatalf("%s: %v %v", name, cav, ok)
		}
	}
}

// actions_test_runner.go ActionDecideExample: a violation with no path (an undeclared verb) has no parenthesised path.
func TestN1yDecideExampleViolationWithoutPath(t *testing.T) {
	pay := killTrPay(t)
	other := map[string]any{"verb": "a.nope"}
	r := ActionDecideExample(other, map[string]any{"params": map[string]any{}}, coreRegistry, []any{pay})
	if r["got"] != "deny" || r["why"] != "schema_violation unknown_verb" {
		t.Fatalf("%v", r)
	}
}

// actions_test_runner.go trMutations: the below-min mutation is one under the declared minimum.
func TestN1yTrMutationsBelowMinValue(t *testing.T) {
	dm := map[string]any{"params": map[string]any{"n": map[string]any{"type": "integer", "min": jsNumber(5), "max": jsNumber(9)}}}
	var below, above any
	for _, m := range trMutations(dm, map[string]any{"n": jsNumber(7)}) {
		switch m.name {
		case "below min n":
			below = m.params["n"]
		case "above max n":
			above = m.params["n"]
		}
	}
	if below != jsNumber(4) || above != jsNumber(10) {
		t.Fatalf("below %v above %v", below, above)
	}
}
