package pca

import (
	"fmt"
	"reflect"
	"testing"
)

// actions_derive.go ActionParamByRole: no parameter with the role is a no_param error and an empty name.
func TestK6xActionParamByRoleNone(t *testing.T) {
	d := adkDef(map[string]any{"p1": map[string]any{"role": "other"}}, nil)
	name, err := ActionParamByRole(d, "r")
	ce, ok := err.(*CodedError)
	if name != "" || !ok || ce.Code != "no_param" || ce.Msg != "'v.x' has no parameter with role r" {
		t.Fatalf("got %q %v", name, err)
	}
}

// actions_derive.go ActionRiskOf: a zero amount against a positive kappa is a zero blast radius (only an unusable amount or kappa gives 1).
func TestK6xActionRiskZeroAmountPositiveKappa(t *testing.T) {
	d := n2zMoneyDef("v.x", "usd", nil)
	out, err := ActionRiskOf(d, nil, map[string]any{"amt": 0.0}, 5.0, nil)
	if err != nil {
		t.Fatal(err)
	}
	if got := fmt.Sprint(out["blastRadius"]); got != "0" {
		t.Fatalf("blast %s want 0", got)
	}
}

// actions_derive.go adOntParam: boolean and set parameters are enums over their values.
func TestK6xActionOntParamBooleanAndSet(t *testing.T) {
	d := adkDef(map[string]any{}, nil)
	if got := adOntParam(d, map[string]any{"type": "boolean"}); !reflect.DeepEqual(got, map[string]any{"kind": "enum", "values": []any{"false", "true"}}) {
		t.Fatalf("boolean: %v", got)
	}
	if got := adOntParam(d, map[string]any{"type": "set", "values": []any{"b", "a"}}); !reflect.DeepEqual(got, map[string]any{"kind": "enum", "values": []any{"a", "b"}}) {
		t.Fatalf("set: %v", got)
	}
}

// actions_derive.go ActionToOntology: a currency only counts for a money unit, and an unknown trait is refused.
func TestK6xActionOntologyUnitKindAndErrors(t *testing.T) {
	def := adkDef(map[string]any{"p": map[string]any{"type": "integer", "unit": map[string]any{"kind": "duration", "ccy": "usd"}}}, nil)
	o, err := ActionToOntology([]any{def}, coreRegistry, nil)
	if err != nil {
		t.Fatal(err)
	}
	if got := o["units"]; !reflect.DeepEqual(got, map[string]any{"duration": map[string]any{"kind": "duration"}}) {
		t.Fatalf("units: %v", got)
	}
	bad := adkDef(map[string]any{}, map[string]any{"traits": []any{"nope.x"}})
	if o, err := ActionToOntology([]any{bad}, coreRegistry, nil); err == nil || o != nil {
		t.Fatalf("ontology of an unknown trait: %v %v", o, err)
	}
	meta := map[string]any{"site": "s", "aud": "a", "version": jsNumber(1)}
	if doc, err := ActionToSchemaDoc([]any{bad}, coreRegistry, meta, nil); err == nil || doc != nil {
		t.Fatalf("schema doc of an unknown trait: %v %v", doc, err)
	}
}

// actions_derive.go adList: none is empty, one stands alone, more join with commas and "and".
func TestK6xAdList(t *testing.T) {
	for _, c := range []struct {
		in   []string
		want string
	}{{nil, ""}, {[]string{"a"}, "a"}, {[]string{"a", "b"}, "a and b"}, {[]string{"a", "b", "c"}, "a, b and c"}} {
		if got := adList(c.in); got != c.want {
			t.Fatalf("%v: %q want %q", c.in, got, c.want)
		}
	}
}
