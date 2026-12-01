package pca

import (
	"fmt"
	"reflect"
	"strings"
	"testing"
)

func n2zMoneyDef(verb, ccy string, exp any) map[string]any {
	u := map[string]any{"kind": "money", "ccy": ccy}
	if exp != nil {
		u["exp"] = exp
	}
	return adkDef(map[string]any{"amt": map[string]any{"type": "integer", "role": "money.amount", "unit": u}}, map[string]any{"verb": verb})
}

func TestN2zActionUnitIDWithoutAUnit(t *testing.T) {
	for _, p := range []map[string]any{{}, {"unit": "money"}} {
		if id, ok := adUnitID(p); id != "" || ok {
			t.Fatalf("%v: got %q %v", p, id, ok)
		}
	}
}

func TestN2zActionSchemaDocUnitConflicts(t *testing.T) {
	meta := map[string]any{"site": "s", "aud": "a", "version": jsNumber(1)}
	conflict := func(a, b map[string]any) {
		t.Helper()
		_, err := ActionToSchemaDoc([]any{a, b}, coreRegistry, meta, nil)
		ce, ok := err.(*CodedError)
		if !ok || ce.Code != "unit_conflict" || ce.Msg != "unit 'money.usd' is declared with two different definitions" {
			t.Fatalf("got %v", err)
		}
	}
	// the same money unit id with a different exponent, then with a different currency spelling
	conflict(n2zMoneyDef("v.a", "usd", 2), n2zMoneyDef("v.b", "usd", 3))
	conflict(n2zMoneyDef("v.a", "usd", 2), n2zMoneyDef("v.b", "USD", 2))
	conflict(n2zMoneyDef("v.a", "usd", 2), n2zMoneyDef("v.b", "usd", nil))
	if _, err := ActionToSchemaDoc([]any{n2zMoneyDef("v.a", "usd", 2), n2zMoneyDef("v.b", "usd", 2)}, coreRegistry, meta, nil); err != nil {
		t.Fatalf("identical declarations agree: %v", err)
	}
}

// Custom traits are carried in UTF-16 order; ten of them make an unsorted map walk equal the sorted one with probability 1/10! per call.
func TestN2zActionSchemaDocSortsCustomTraits(t *testing.T) {
	meta := map[string]any{"site": "s", "aud": "a", "version": jsNumber(1)}
	reg := Registry{}
	var want []any
	for i := 0; i < 10; i++ {
		id := fmt.Sprintf("x.c%d", i)
		reg[id] = TraitDef{ID: id, Card: "c"}
		want = append(want, reg[id].raw())
	}
	for i := 0; i < 100; i++ {
		doc, err := ActionToSchemaDoc([]any{}, reg, meta, nil)
		if err != nil {
			t.Fatal(err)
		}
		if !reflect.DeepEqual(doc["trait_defs"], want) {
			t.Fatalf("run %d: %v", i, doc["trait_defs"])
		}
	}
}

func TestN2zActionOperationOfExactResource(t *testing.T) {
	d := adkDef(map[string]any{}, map[string]any{"resource": map[string]any{"type": "rt", "id": map[string]any{"exact": "acct-1"}, "scope": "one"}})
	out := ActionOperationOf(d, map[string]any{})
	op, _ := out["op"].(map[string]any)
	if out["ok"] != true || op["resource"] != "rt:acct-1" {
		t.Fatalf("got %v", out)
	}
}

func TestN2zActionRiskRefusesAnUnknownTrait(t *testing.T) {
	bad := adkDef(map[string]any{}, map[string]any{"traits": []any{"nope.x"}})
	if out, err := ActionRiskOf(bad, nil, nil, nil, nil); err == nil || out != nil {
		t.Fatalf("got %v %v", out, err)
	}
	if out, err := ActionToOntology([]any{bad}, coreRegistry, nil); err == nil || out != nil {
		t.Fatalf("ontology: %v %v", out, err)
	}
}

func TestN2zActionRiskKappaMustBePositive(t *testing.T) {
	d := n2zMoneyDef("v.x", "usd", nil)
	for _, c := range []struct{ amount, kappa float64 }{{0, 0}, {5, 0}, {0, -1}} {
		out, err := ActionRiskOf(d, nil, map[string]any{"amt": c.amount}, c.kappa, nil)
		if err != nil {
			t.Fatal(err)
		}
		if got := fmt.Sprint(out["blastRadius"]); got != "1" {
			t.Fatalf("amount %v kappa %v: blast %s want 1", c.amount, c.kappa, got)
		}
	}
}

func TestN2zActionPredicatesMaxAmountBound(t *testing.T) {
	d := n2zMoneyDef("v.x", "usd", nil)
	out, err := ActionPredicatesOf(d, 9007199254740991.0)
	if err != nil || len(out["where"].([]any)) != 2 {
		t.Fatalf("the largest safe integer is accepted: %v %v", out, err)
	}
	for _, v := range []any{9007199254740992.0, -1.0, 1.5} {
		_, err := ActionPredicatesOf(d, v)
		if ce, ok := err.(*CodedError); !ok || ce.Code != "bad_limit" {
			t.Fatalf("%v: got %v", v, err)
		}
	}
}

func TestN2zActionOntParamKinds(t *testing.T) {
	d := adkDef(map[string]any{
		"cur":  map[string]any{"type": "string", "values": []any{"usd", "eur", "gbp"}},
		"flat": map[string]any{"type": "string"},
	}, nil)
	cases := []struct {
		label string
		p     map[string]any
		want  map[string]any
	}{
		{"fixed currency", map[string]any{"unit": map[string]any{"kind": "money", "ccy": "usd"}}, map[string]any{"kind": "money", "ccys": []any{"usd"}}},
		{"currency from a parameter, sorted", map[string]any{"unit": map[string]any{"kind": "money", "ccy": map[string]any{"from": "cur"}}},
			map[string]any{"kind": "money", "ccys": []any{"eur", "gbp", "usd"}}},
		{"currency from a parameter without values", map[string]any{"unit": map[string]any{"kind": "money", "ccy": map[string]any{"from": "flat"}}},
			map[string]any{"kind": "money", "ccys": []any{}}},
		{"currency from a missing parameter", map[string]any{"unit": map[string]any{"kind": "money", "ccy": map[string]any{"from": "zzz"}}},
			map[string]any{"kind": "money", "ccys": []any{}}},
		{"bytes", map[string]any{"unit": map[string]any{"kind": "bytes"}}, map[string]any{"kind": "bytes"}},
		{"ratio", map[string]any{"unit": map[string]any{"kind": "ratio"}}, map[string]any{"kind": "ratio"}},
		{"duration unit", map[string]any{"unit": map[string]any{"kind": "duration"}}, map[string]any{"kind": "duration"}},
		{"other unit", map[string]any{"unit": map[string]any{"kind": "pages"}}, map[string]any{"kind": "count"}},
		{"id role", map[string]any{"role": "id.acct"}, map[string]any{"kind": "id", "of": "acct"}},
		{"id format", map[string]any{"format": "id:acct"}, map[string]any{"kind": "id", "of": "acct"}},
		{"duration type", map[string]any{"type": "duration"}, map[string]any{"kind": "duration"}},
	}
	for _, c := range cases {
		if got := adOntParam(d, c.p); !reflect.DeepEqual(got, c.want) {
			t.Fatalf("%s: got %v want %v", c.label, got, c.want)
		}
	}
}

// A parameter named like what a missing currency source stringifies to must not be picked up.
func TestN2zActionOntParamCurrencyWithoutSource(t *testing.T) {
	d := adkDef(map[string]any{
		"null":      map[string]any{"type": "string", "values": []any{"z"}},
		"undefined": map[string]any{"type": "string", "values": []any{"z"}},
	}, nil)
	for _, ccy := range []any{nil, 5.0} {
		u := map[string]any{"kind": "money"}
		if ccy != nil {
			u["ccy"] = ccy
		}
		got := adOntParam(d, map[string]any{"unit": u})
		if !reflect.DeepEqual(got, map[string]any{"kind": "money", "ccys": []any{}}) {
			t.Fatalf("ccy %v: got %v", ccy, got)
		}
	}
}

func TestN2zActionCardTiesInEitherOrder(t *testing.T) {
	reg := Registry{}
	for k, v := range coreRegistry {
		reg[k] = v
	}
	hi, lo := "a￿", "a\U00010000"
	reg[hi] = TraitDef{ID: hi, Floor: Profile{Risk: 1, Rev: "reversible"}, Card: "does one"}
	reg[lo] = TraitDef{ID: lo, Floor: Profile{Risk: 1, Rev: "reversible"}, Card: "does two"}
	for _, traits := range [][]any{{hi, lo}, {lo, hi}} {
		d := adkDef(map[string]any{}, map[string]any{"traits": traits})
		card, err := ActionCardOf(d, func(map[string]any) bool { return true }, reg)
		if err != nil {
			t.Fatal(err)
		}
		text := card["text"].(string)
		i, j := strings.Index(text, "does two"), strings.Index(text, "does one")
		if i < 0 || j < 0 || i > j {
			t.Fatalf("%v: equal risk orders by UTF-16 id: %q", traits, text)
		}
	}
}
