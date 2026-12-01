package pca

import (
	"reflect"
	"testing"
)

func TestP6xWriteSetOfANullDeclarationIsEmpty(t *testing.T) {
	action := map[string]any{"verb": "v"}
	for name, writes := range map[string]map[string]any{"null": {"v": nil}, "absent": {}} {
		got := ixWriteSetOf(map[string]any{"writes": writes}, action)
		if got == nil || len(got) != 0 {
			t.Fatalf("%s: %v", name, got)
		}
	}
}

func TestP6xWriteSetOfAnUnusableParamFallsToTheDefaultNotTheEmptyKey(t *testing.T) {
	spec := map[string]any{"writes": map[string]any{"v": map[string]any{
		"param": "action.params.mode", "map": map[string]any{"": []any{"x"}, "a": []any{"y"}}, "default": []any{"d"}}}}
	if got := ixWriteSetOf(spec, map[string]any{"verb": "v", "params": map[string]any{}}); !reflect.DeepEqual(got, []string{"d"}) {
		t.Fatalf("missing param: %v", got)
	}
	if got := ixWriteSetOf(spec, map[string]any{"verb": "v", "params": map[string]any{"mode": nil}}); !reflect.DeepEqual(got, []string{"d"}) {
		t.Fatalf("null param: %v", got)
	}
	if got := ixWriteSetOf(spec, map[string]any{"verb": "v", "params": map[string]any{"mode": "a"}}); !reflect.DeepEqual(got, []string{"y"}) {
		t.Fatalf("string param: %v", got)
	}
}

func TestP6xCheckFrameReadsEnvFieldsInsideAllOf(t *testing.T) {
	spec := map[string]any{"state": []any{"n"}, "writes": map[string]any{"v": []any{"n"}},
		"post": []any{map[string]any{"id": "p1", "verb": "v", "deltas": []any{},
			"where": []any{map[string]any{"all_of": []any{map[string]any{"field": "env.effect.q", "op": "eq", "value": float64(1)}}}}}}}
	pre := map[string]any{"n": map[string]any{"digest": "d1"}}
	r := ixCheckFrame(spec, map[string]any{"verb": "v", "resource": "r"}, pre, pre, map[string]any{})
	if r["status"] != "pending" || !reflect.DeepEqual(r["missing"], []any{"p1:env.effect.q"}) || len(r["postViolated"].([]any)) != 0 {
		t.Fatalf("an env read under all_of that the effect lacks is pending, not violated: %v", r)
	}
}
