package pca

import "testing"

func aspkDef() map[string]any {
	return map[string]any{"verb": "svc.op", "title": "Op", "params": map[string]any{}, "traits": []any{}}
}

func aspkRules() map[string]any {
	return map[string]any{"v": jsNumber(1), "kind": "suggest-rules", "version": jsNumber(1),
		"rules": []any{map[string]any{"id": "r1", "match": map[string]any{}, "adds": []any{"pca.destructive"}}}}
}

func TestActionSuggestDefsRefusesBadRulesEvenWithoutDefs(t *testing.T) {
	if _, _, err := ActionSuggestDefs([]map[string]any{}, ActionSuggestOptions{Rules: "not an object"}); err == nil {
		t.Fatal("non-object rules were accepted")
	}
}

func TestActionSuggestDefsUsesTheGivenRegistry(t *testing.T) {
	has := func(o ActionSuggestOptions) bool {
		out, _, err := ActionSuggestDefs([]map[string]any{aspkDef()}, o)
		if err != nil || len(out) != 1 {
			t.Fatalf("suggest: %v %v", out, err)
		}
		return aisHas(aisStrList(out[0]["traits"]), "pca.destructive")
	}
	if !has(ActionSuggestOptions{Rules: aspkRules()}) {
		t.Fatal("the core registry did not accept the trait")
	}
	if has(ActionSuggestOptions{Rules: aspkRules(), Registry: Registry{}}) {
		t.Fatal("an empty registry still accepted the trait")
	}
}

func TestActionSuggestDefsModelStepOnlyInModelMode(t *testing.T) {
	d := aspkDef()
	d["effects"] = []any{"\xed\xa0\x80"} // a lone surrogate cannot be digested into the model request
	if _, _, err := ActionSuggestDefs([]map[string]any{d}, ActionSuggestOptions{Rules: aspkRules()}); err != nil {
		t.Fatalf("rules mode must not build a model request: %v", err)
	}
	if _, _, err := ActionSuggestDefs([]map[string]any{d}, ActionSuggestOptions{Mode: "model", Rules: aspkRules()}); err == nil {
		t.Fatal("a model request that cannot be digested did not fail")
	}
}
