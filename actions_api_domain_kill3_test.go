package pca

import (
	"reflect"
	"strings"
	"testing"
)

func p3xDomainDef(t *testing.T, verb string) map[string]any {
	t.Helper()
	d, err := actionDomainDefOf(ActionCorePackDefs(), verb)
	if err != nil {
		t.Fatal(err)
	}
	return d
}

func TestP3xActionDomainVerbsOfRefusals(t *testing.T) {
	if r, err := ActionDomainVerbsOf("no_such_domain", nil); r != nil || err == nil || err.Error() != "unknown domain 'no_such_domain'" {
		t.Fatalf("unknown domain: %v %v", r, err)
	}
	r, err := ActionDomainVerbsOf("payments", Registry{})
	if r != nil || err == nil || strings.HasPrefix(err.Error(), "domain binding") {
		t.Fatalf("an ontology failure is returned as it is: %v %v", r, err)
	}
	rb := ActionDomainVerbs["payments"][0]
	defer delete(ActionDomainVerbs, "p3x")

	ActionDomainVerbs["p3x"] = []ActionDomainVerb{{ID: "a", Verb: "no.such.verb"}}
	if r, err := ActionDomainVerbsOf("p3x", nil); r != nil || err == nil || err.Error() != "domain binding names unknown def 'no.such.verb'" {
		t.Fatalf("unknown def: %v %v", r, err)
	}
	ActionDomainVerbs["p3x"] = []ActionDomainVerb{{ID: "zz_not_an_alias", Verb: rb.Verb}}
	if r, err := ActionDomainVerbsOf("p3x", nil); r != nil || err == nil ||
		err.Error() != "domain binding 'zz_not_an_alias' is not an alias of '"+rb.Verb+"'" {
		t.Fatalf("not an alias: %v %v", r, err)
	}
	ActionDomainVerbs["p3x"] = []ActionDomainVerb{{ID: rb.ID, Verb: rb.Verb, Params: map[string]string{"x": "nope"}}}
	if r, err := ActionDomainVerbsOf("p3x", nil); r != nil || err == nil ||
		err.Error() != "domain binding '"+rb.ID+"' surfaces unknown parameter 'nope'" {
		t.Fatalf("unknown parameter: %v %v", r, err)
	}
	ActionDomainVerbs["p3x"] = []ActionDomainVerb{{ID: "a", Verb: "no.such.verb"}}
	if r, err := ActionDomainRoles("p3x"); r != nil || err == nil || err.Error() != "domain binding names unknown def 'no.such.verb'" {
		t.Fatalf("roles of an unknown def: %v %v", r, err)
	}
}

func TestP3xActionDomainVerbsOfEveryDomain(t *testing.T) {
	for _, name := range ActionDomainNames {
		got, err := ActionDomainVerbsOf(name, nil)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		bindings := ActionDomainVerbs[name]
		verbs, _ := got["verbs"].([]any)
		aliases, _ := got["aliases"].(map[string]any)
		if len(verbs) != len(bindings) {
			t.Fatalf("%s: %d verbs for %d bindings", name, len(verbs), len(bindings))
		}
		wantAliases := map[string]any{}
		defs := make([]any, len(bindings))
		for i, b := range bindings {
			defs[i] = p3xDomainDef(t, b.Verb)
		}
		onto, err := ActionToOntology(defs, coreRegistry, func(map[string]any) bool { return false })
		if err != nil {
			t.Fatal(err)
		}
		ontoParams := map[any]map[string]any{}
		for _, x := range onto["verbs"].([]any) {
			ov := x.(map[string]any)
			ontoParams[ov["id"]], _ = ov["params"].(map[string]any)
		}
		for i, b := range bindings {
			d := p3xDomainDef(t, b.Verb)
			v := verbs[i].(map[string]any)
			if v["id"] != b.ID || v["resource_type"] != b.ResourceType || v["effect"] != ActionEffectClass(d) {
				t.Errorf("%s/%s: %v", name, b.ID, v)
			}
			params, _ := v["params"].(map[string]any)
			if len(params) != len(b.Params) {
				t.Errorf("%s/%s: params %v want %d", name, b.ID, params, len(b.Params))
			}
			for nl, dp := range b.Params {
				want, _ := ontoParams[b.Verb][dp].(map[string]any)
				if want["kind"] == "money" && b.Ccys != nil {
					want = map[string]any{"kind": "money", "ccys": anyStrs(b.Ccys)}
				}
				if want == nil || !reflect.DeepEqual(params[nl], want) {
					t.Errorf("%s/%s: surfaced parameter %s is %v, want %v", name, b.ID, nl, params[nl], want)
				}
			}
			al, _ := strsOf(d["aliases"])
			for _, a := range al {
				if a != b.ID {
					wantAliases[a] = b.ID
				}
			}
		}
		if !reflect.DeepEqual(aliases, wantAliases) {
			t.Errorf("%s: aliases %v want %v", name, aliases, wantAliases)
		}
	}
	pay, err := ActionDomainVerbsOf("payments", nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, x := range pay["verbs"].([]any) {
		v := x.(map[string]any)
		if v["id"] != "refund" {
			continue
		}
		want := map[string]any{"kind": "money", "ccys": []any{"USD", "EUR", "GBP", "JPY"}}
		if got := v["params"].(map[string]any)["amount"]; !reflect.DeepEqual(got, want) {
			t.Errorf("refund amount %v want %v", got, want)
		}
	}
}

func TestP3xActionDomainRolesCarryTheNLParameterNames(t *testing.T) {
	total := 0
	for _, name := range ActionDomainNames {
		got, err := ActionDomainRoles(name)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if len(got) != len(ActionDomainVerbs[name]) {
			t.Fatalf("%s: roles for %d verbs, want %d", name, len(got), len(ActionDomainVerbs[name]))
		}
		for _, b := range ActionDomainVerbs[name] {
			pm, _ := p3xDomainDef(t, b.Verb)["params"].(map[string]any)
			want := map[string][]string{}
			for _, nl := range sortedKeysStd(anyMapOfStrings(b.Params)) {
				if pd, ok := pm[b.Params[nl]].(map[string]any); ok {
					if r, ok := pd["role"].(string); ok {
						want[r] = append(want[r], nl)
						total++
					}
				}
			}
			if !reflect.DeepEqual(got[b.ID], want) {
				t.Errorf("%s/%s: roles %v want %v", name, b.ID, got[b.ID], want)
			}
		}
	}
	if total == 0 {
		t.Fatal("no domain binding surfaces a parameter with a role")
	}
}
