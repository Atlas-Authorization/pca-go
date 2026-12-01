package pca

import (
	"math"
	"reflect"
	"strings"
	"testing"
)

func TestP7xActionToSchemaVerbConfirmationNeedsASignature(t *testing.T) {
	yes := func(map[string]any) bool { return true }
	unsigned := adkDef(map[string]any{}, map[string]any{"review": map[string]any{"attestation": map[string]any{"by": "r"}}})
	v, _, err := ActionToSchemaVerb(unsigned, coreRegistry, yes)
	if err != nil {
		t.Fatal(err)
	}
	if c, has := v["confirmation"]; has {
		t.Fatalf("an attestation without a signature is not carried: %v", c)
	}
	att := map[string]any{"by": "r", "sig": "s"}
	signed := adkDef(map[string]any{}, map[string]any{"review": map[string]any{"attestation": att}})
	v, _, err = ActionToSchemaVerb(signed, coreRegistry, yes)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(v["confirmation"], att) {
		t.Fatalf("a signed attestation is carried: %v", v["confirmation"])
	}
}

func TestP7xActionToSchemaDocRefusesAnUndigestableRegistry(t *testing.T) {
	meta := map[string]any{"site": "s", "aud": "a", "version": jsNumber(1)}
	reg := Registry{"x.c": TraitDef{ID: "x.c", Card: "\xed\xa0\x80"}}
	doc, err := ActionToSchemaDoc([]any{}, reg, meta, nil)
	if err == nil || doc != nil {
		t.Fatalf("got %v %v", doc, err)
	}
}

func TestP7xActionOperationOfIgnoresAnUnnamedParameterForAnIDlessResource(t *testing.T) {
	d := adkDef(map[string]any{"": map[string]any{"type": "string"}}, map[string]any{"resource": map[string]any{"type": "rt", "id": "*", "scope": "many"}})
	out := ActionOperationOf(d, map[string]any{"": "abc"})
	op, _ := out["op"].(map[string]any)
	if out["ok"] != true || op["resource"] != "rt:*" {
		t.Fatalf("got %v", out)
	}
}

func TestP7xActionRiskOfTaintMustBeFinite(t *testing.T) {
	d := n2zMoneyDef("v.x", "usd", nil)
	for _, taint := range []float64{math.Inf(-1), math.Inf(1), math.NaN()} {
		out, err := ActionRiskOf(d, nil, nil, 5.0, taint)
		if err != nil {
			t.Fatal(err)
		}
		if _, has := out["taint"]; has {
			t.Errorf("taint %v must be dropped: %v", taint, out)
		}
	}
	out, err := ActionRiskOf(d, nil, nil, 5.0, 0.5)
	if err != nil || out["taint"] == nil {
		t.Fatalf("a finite taint is kept: %v %v", out, err)
	}
}

func TestP7xActionOntParamStringWithNullValues(t *testing.T) {
	d := adkDef(map[string]any{}, nil)
	if got := adOntParam(d, map[string]any{"type": "string", "values": nil}); !reflect.DeepEqual(got, map[string]any{"kind": "text"}) {
		t.Fatalf("null values: %v", got)
	}
	if got := adOntParam(d, map[string]any{"type": "string", "values": []any{"b", "a"}}); !reflect.DeepEqual(got, map[string]any{"kind": "enum", "values": []any{"a", "b"}}) {
		t.Fatalf("values: %v", got)
	}
}

func TestP7xActionCardOfRefusesAnUnknownTrait(t *testing.T) {
	bad := adkDef(map[string]any{}, map[string]any{"traits": []any{"nope.x"}})
	card, err := ActionCardOf(bad, nil, coreRegistry)
	if err == nil || card != nil {
		t.Fatalf("got %v %v", card, err)
	}
	s, err := ActionExplainDef(bad, coreRegistry, nil)
	if err == nil || s != "" {
		t.Fatalf("explain: %q %v", s, err)
	}
}

func TestP7xActionCardOfSaysASharedPhraseOnce(t *testing.T) {
	reg := Registry{}
	for k, v := range coreRegistry {
		reg[k] = v
	}
	reg["x.a"] = TraitDef{ID: "x.a", Floor: Profile{Risk: 1, Rev: "reversible"}, Card: "does the same"}
	reg["x.b"] = TraitDef{ID: "x.b", Floor: Profile{Risk: 1, Rev: "reversible"}, Card: "does the same"}
	d := adkDef(map[string]any{}, map[string]any{"traits": []any{"x.a", "x.b"}})
	card, err := ActionCardOf(d, func(map[string]any) bool { return true }, reg)
	if err != nil {
		t.Fatal(err)
	}
	if n := strings.Count(card["text"].(string), "does the same"); n != 1 {
		t.Fatalf("the phrase appears %d times: %v", n, card["text"])
	}
}
