package pca

import "testing"

func TestM4xDecideNativeBudgetAsOfIsNullUnlessTheInputHadOne(t *testing.T) {
	in := pvnInput(pvnGrant(nil, nil), pvnReadAction(map[string]any{}))
	out := DecideNative(in, nil)
	bud, _ := out["budget"].(map[string]any)
	if v, has := bud["asOf"]; !has || v != nil {
		t.Fatalf("a budget with no asOf reports asOf as null, got %#v", bud)
	}
	in["budget"] = map[string]any{"B": 3.0, "tau": 0.0, "asOf": 900.0}
	out = DecideNative(in, nil)
	bud, _ = out["budget"].(map[string]any)
	if v, has := bud["asOf"]; !has || v == nil {
		t.Fatalf("a budget with an asOf reports it, got %#v", bud)
	}
}
