package pca

import (
	"reflect"
	"strings"
	"testing"
)

func k16xDef(scope string, params map[string]any, extra map[string]any) map[string]any {
	d := map[string]any{"kind": "pca-action-def", "verb": "a.b", "title": "t", "effects": []any{"read"},
		"resource": map[string]any{"type": "t", "id": "*", "scope": scope}, "params": params}
	for k, v := range extra {
		d[k] = v
	}
	return d
}

func k16xReasons(t *testing.T, res map[string]any, err error) []string {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
	out := []string{}
	for _, r := range res["reasons"].([]any) {
		out = append(out, r.(string))
	}
	return out
}

func k16xHas(rs []string, want string) bool {
	for _, r := range rs {
		if r == want {
			return true
		}
	}
	return false
}

func TestK16xActionIDMatchesStarOneChar(t *testing.T) {
	if !ActionIDMatches("*", "a") {
		t.Fatal("a one-character id matches *")
	}
}

func TestK16xAdSameJSONNestedArrayShape(t *testing.T) {
	a := []any{[]any{"a", "b"}}
	b := []any{"a", []any{"b"}}
	if adSameJSON(a, true, b, true) {
		t.Fatal("[[a,b]] and [a,[b]] are different documents")
	}
	if !adSameJSON(a, true, []any{[]any{"a", "b"}}, true) {
		t.Fatal("equal nested arrays")
	}
}

func TestK16xDiffScopeTenantIsNarrowerThanGlobal(t *testing.T) {
	p := map[string]any{}
	res, err := ActionDiffDefs(k16xDef("tenant", p, nil), k16xDef("global", p, nil), coreRegistry, nil)
	if rs := k16xReasons(t, res, err); !k16xHas(rs, "resource.scope: widen") {
		t.Errorf("tenant to global widens: %v", rs)
	}
	res, err = ActionDiffDefs(k16xDef("global", p, nil), k16xDef("tenant", p, nil), coreRegistry, nil)
	if rs := k16xReasons(t, res, err); !k16xHas(rs, "resource.scope: narrow") {
		t.Errorf("global to tenant narrows: %v", rs)
	}
	au, err := ActionDiffDefsAuthoring(k16xDef("tenant", p, nil), k16xDef("global", p, nil), coreRegistry)
	if rs := k16xReasons(t, au, err); !k16xHas(rs, "widen: resource scope widened") {
		t.Errorf("authoring tenant to global: %v", rs)
	}
}

func TestK16xDiffBindingsChangeIsIncomparable(t *testing.T) {
	p := map[string]any{}
	res, err := ActionDiffDefs(k16xDef("one", p, nil), k16xDef("one", p, map[string]any{"bindings": map[string]any{"k": "v"}}), coreRegistry, nil)
	if rs := k16xReasons(t, res, err); !reflect.DeepEqual(rs, []string{"bindings: incomparable"}) {
		t.Errorf("bindings: %v", rs)
	}
	res, err = ActionDiffDefs(k16xDef("one", p, nil), k16xDef("one", p, nil), coreRegistry, nil)
	if rs := k16xReasons(t, res, err); len(rs) != 0 {
		t.Errorf("identical defs have no reasons: %v", rs)
	}
}

func TestK16xDiffUnknownPrevTraitIsAnError(t *testing.T) {
	p := map[string]any{}
	_, err := ActionDiffDefs(k16xDef("one", p, map[string]any{"traits": []any{"no.such.trait"}}), k16xDef("one", p, nil), coreRegistry, nil)
	if err == nil || !strings.Contains(err.Error(), "unknown_trait") {
		t.Errorf("an unknown trait on the old def: %v", err)
	}
}

func TestK16xAuthoringParamValuesRemovedAndAdded(t *testing.T) {
	pv := func(vs ...any) map[string]any {
		return map[string]any{"p": map[string]any{"type": "string", "values": vs}}
	}
	au, err := ActionDiffDefsAuthoring(k16xDef("one", pv("x", "y"), nil), k16xDef("one", pv("x"), nil), coreRegistry)
	if rs := k16xReasons(t, au, err); !reflect.DeepEqual(rs, []string{"narrow: param p: values removed (y)"}) {
		t.Errorf("one value removed: %v", rs)
	}
	au, err = ActionDiffDefsAuthoring(k16xDef("one", pv("x"), nil), k16xDef("one", pv("x", "y"), nil), coreRegistry)
	if rs := k16xReasons(t, au, err); !reflect.DeepEqual(rs, []string{"widen: param p: values added (y)"}) {
		t.Errorf("one value added: %v", rs)
	}
}

func TestK16xAuthoringRequiredAndProvenanceAndIdempotency(t *testing.T) {
	pr := func(m map[string]any) map[string]any {
		m["type"] = "string"
		return map[string]any{"p": m}
	}
	au, err := ActionDiffDefsAuthoring(k16xDef("one", pr(map[string]any{"required": true}), nil), k16xDef("one", pr(map[string]any{"required": false}), nil), coreRegistry)
	if rs := k16xReasons(t, au, err); !reflect.DeepEqual(rs, []string{"widen: param p: required to optional"}) {
		t.Errorf("required to optional: %v", rs)
	}
	au, err = ActionDiffDefsAuthoring(k16xDef("one", pr(map[string]any{"provenance_min": "bogus"}), nil), k16xDef("one", pr(map[string]any{"provenance_min": "first_party"}), nil), coreRegistry)
	if rs := k16xReasons(t, au, err); !reflect.DeepEqual(rs, []string{"widen: param p: provenance_min loosened"}) {
		t.Errorf("an unknown provenance_min ranks below every level: %v", rs)
	}
	p := map[string]any{}
	au, err = ActionDiffDefsAuthoring(k16xDef("one", p, nil), k16xDef("one", p, map[string]any{"idempotency": map[string]any{"mode": "natural"}}), coreRegistry)
	if rs := k16xReasons(t, au, err); !reflect.DeepEqual(rs, []string{"narrow: idempotency added"}) {
		t.Errorf("idempotency added: %v", rs)
	}
}
