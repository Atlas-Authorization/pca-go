package pca

import (
	"fmt"
	"reflect"
	"strings"
	"testing"
)

func adkDef(params map[string]any, extra map[string]any) map[string]any {
	d := map[string]any{"v": 1, "kind": "pca-action-def", "verb": "v.x", "title": "t", "effects": []any{"read"},
		"resource": map[string]any{"type": "rt", "id": "*", "scope": "one"}, "params": params}
	for k, v := range extra {
		d[k] = v
	}
	return d
}

func TestKillActionDeriveFlattenEmptyKey(t *testing.T) {
	got := ActionFlattenParams(map[string]any{"": map[string]any{"a": 1}, "x": map[string]any{"b": 2}, "s": 3})
	want := map[string]any{"a": 1, "x.b": 2, "s": 3}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v", got)
	}
}

func TestKillActionDeriveParamByRoleAmbiguous(t *testing.T) {
	d := adkDef(map[string]any{"p1": map[string]any{"role": "r"}, "p2": map[string]any{"role": "r"}}, nil)
	name, err := ActionParamByRole(d, "r")
	ce, ok := err.(*CodedError)
	if name != "" || !ok || ce.Code != "ambiguous_param" || ce.Msg != "'v.x' has several parameters with role r" {
		t.Fatalf("got %q %v", name, err)
	}
}

func TestKillActionDeriveUnitIDFallthrough(t *testing.T) {
	for _, u := range []map[string]any{
		{"kind": "money", "ccy": map[string]any{"from": "c"}},
		{"kind": "money"},
	} {
		if id, ok := adUnitID(map[string]any{"unit": u}); id != "" || ok {
			t.Fatalf("%v: got %q %v", u, id, ok)
		}
	}
	if id, ok := adUnitID(map[string]any{"unit": map[string]any{"kind": "duration"}}); id != "duration" || !ok {
		t.Fatalf("got %q %v", id, ok)
	}
}

func TestKillActionDeriveSentence(t *testing.T) {
	for in, want := range map[string]string{"": ".", "Hi": "Hi.", "Hi.": "Hi.", "Hi!": "Hi!", "Hi?": "Hi?", "Hi,": "Hi,."} {
		if got := adSentence(in); got != want {
			t.Fatalf("%q: got %q want %q", in, got, want)
		}
	}
}

func TestKillActionDeriveErrorsFromEffective(t *testing.T) {
	bad := adkDef(map[string]any{}, map[string]any{"traits": []any{"nope.x"}})
	if v, u, err := ActionToSchemaVerb(bad, coreRegistry, nil); err == nil || v != nil || u != nil {
		t.Fatalf("schema verb: %v", err)
	}
	if _, err := ActionEscalationOf(bad, nil); err == nil {
		t.Fatal("escalation must fail on an unknown trait")
	}
	if _, err := ActionMcpAnnotationsOf(bad, nil); err == nil {
		t.Fatal("mcp annotations must fail on an unknown trait")
	}
	if _, err := ActionExplainDef(bad, coreRegistry, nil); err == nil {
		t.Fatal("explain must fail on an unknown trait")
	}
	lone := adkDef(map[string]any{}, map[string]any{"title": "\xed\xa0\x80"})
	if _, _, err := ActionToSchemaVerb(lone, coreRegistry, nil); err == nil {
		t.Fatal("a def that cannot be digested must fail")
	}
}

func TestKillActionDeriveSchemaDocTraitsDigestAndCustomDefs(t *testing.T) {
	meta := map[string]any{"site": "s", "aud": "a", "version": jsNumber(1)}
	if _, err := ActionToSchemaDoc([]any{}, Registry{"\xed\xa0\x80": TraitDef{ID: "\xed\xa0\x80"}}, meta, nil); err == nil {
		t.Fatal("an undigestable registry must fail")
	}
	doc, err := ActionToSchemaDoc([]any{}, Registry{"x.custom": TraitDef{ID: "x.custom", Card: "c"}}, meta, nil)
	if err != nil {
		t.Fatal(err)
	}
	if td, ok := doc["trait_defs"].([]any); !ok || len(td) != 1 {
		t.Fatalf("one custom trait is carried: %v", doc["trait_defs"])
	}
	doc, err = ActionToSchemaDoc([]any{}, Registry{"pca.only": TraitDef{ID: "pca.only", Card: "c"}}, meta, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, has := doc["trait_defs"]; has {
		t.Fatal("core traits are not carried")
	}
}

func TestKillActionDeriveSchemaVerbMembers(t *testing.T) {
	d := adkDef(map[string]any{"mode": map[string]any{"type": "string", "values": []any{"x"}}}, map[string]any{
		"reversibility": map[string]any{"by": "mode", "map": map[string]any{"x": "reversible"}, "default": "irreversible"},
		"bindings":      map[string]any{"mcp": map[string]any{"tool": "t1"}, "openapi": map[string]any{"operationId": "op1"}},
		"review":        map[string]any{"state": "s", "attestation": map[string]any{"sig": "z"}},
	})
	v, _, err := ActionToSchemaVerb(d, coreRegistry, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(v["reversibility_by"], map[string]any{"param": "action.params.mode", "map": map[string]any{"x": "reversible"}, "default": "irreversible"}) {
		t.Fatalf("reversibility_by: %v", v["reversibility_by"])
	}
	if !reflect.DeepEqual(v["openapi"], map[string]any{"operationId": "op1"}) || !reflect.DeepEqual(v["mcp"], map[string]any{"tool": "t1"}) {
		t.Fatalf("bindings: %v %v", v["openapi"], v["mcp"])
	}
	if _, has := v["confirmation"]; has {
		t.Fatal("an unconfirmed def carries no confirmation")
	}
	v, _, err = ActionToSchemaVerb(d, coreRegistry, func(map[string]any) bool { return true })
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(v["confirmation"], map[string]any{"sig": "z"}) {
		t.Fatalf("confirmation: %v", v["confirmation"])
	}
	delete(d["reversibility"].(map[string]any), "default")
	v, _, _ = ActionToSchemaVerb(d, coreRegistry, nil)
	if !reflect.DeepEqual(v["reversibility_by"], map[string]any{"param": "action.params.mode", "map": map[string]any{"x": "reversible"}}) {
		t.Fatalf("no default: %v", v["reversibility_by"])
	}
}

func TestKillActionDeriveRiskBoundaries(t *testing.T) {
	d := adkDef(map[string]any{"amt": map[string]any{"type": "integer", "role": "money.amount", "unit": map[string]any{"kind": "money", "ccy": "usd"}}},
		map[string]any{"effects": []any{"write"}})
	for _, c := range []struct {
		amount, kappa float64
		want          string
	}{{0, 10, "0"}, {0.5, 1, "0.5"}, {20, 10, "1"}} {
		out, err := ActionRiskOf(d, nil, map[string]any{"amt": c.amount}, c.kappa, nil)
		if err != nil {
			t.Fatal(err)
		}
		if got := fmt.Sprint(out["blastRadius"]); got != c.want {
			t.Fatalf("amount %v kappa %v: blast %s want %s", c.amount, c.kappa, got, c.want)
		}
	}
}

func TestKillActionDeriveOntologyUnits(t *testing.T) {
	money := func(u map[string]any) map[string]any {
		o, err := ActionToOntology([]any{adkDef(map[string]any{"p": map[string]any{"type": "integer", "unit": u}}, nil)}, coreRegistry, nil)
		if err != nil {
			t.Fatal(err)
		}
		return o["units"].(map[string]any)
	}
	if got := money(map[string]any{"kind": "money", "ccy": "usd"}); !reflect.DeepEqual(got, map[string]any{"usd": map[string]any{"kind": "money"}}) {
		t.Fatalf("no exponent: %v", got)
	}
	if got := money(map[string]any{"kind": "money", "ccy": "usd", "exp": 2}); !reflect.DeepEqual(got, map[string]any{"usd": map[string]any{"kind": "money", "exponent": 2}}) {
		t.Fatalf("exponent: %v", got)
	}
	if got := money(map[string]any{"kind": "money", "ccy": map[string]any{"from": "cur"}}); len(got) != 0 {
		t.Fatalf("a currency taken from a parameter declares no unit: %v", got)
	}
	if got := money(map[string]any{"kind": "duration"}); !reflect.DeepEqual(got, map[string]any{"duration": map[string]any{"kind": "duration"}}) {
		t.Fatalf("duration: %v", got)
	}
}

func TestKillActionDeriveCardOrdersTiesByUTF16(t *testing.T) {
	reg := Registry{}
	for k, v := range coreRegistry {
		reg[k] = v
	}
	hi, lo := "a￿", "a\U00010000"
	reg[hi] = TraitDef{ID: hi, Floor: Profile{Risk: 1, Rev: "reversible"}, Card: "does one"}
	reg[lo] = TraitDef{ID: lo, Floor: Profile{Risk: 1, Rev: "reversible"}, Card: "does two"}
	d := adkDef(map[string]any{}, map[string]any{"traits": []any{hi, lo}})
	card, err := ActionCardOf(d, func(map[string]any) bool { return true }, reg)
	if err != nil {
		t.Fatal(err)
	}
	text := card["text"].(string)
	i, j := strings.Index(text, "does two"), strings.Index(text, "does one")
	if i < 0 || j < 0 || i > j {
		t.Fatalf("U+10000 sorts before U+FFFF in UTF-16 order: %q", text)
	}
}
