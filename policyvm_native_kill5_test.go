package pca

import (
	"reflect"
	"testing"
)

// A present but null budget is an invalid one: the denial carries the zero budget, like an absent one.
func TestP3xDecideNativeNullBudgetDeniesWithTheZeroBudget(t *testing.T) {
	in := pvnInput(pvnGrant(nil, nil), pvnReadAction(map[string]any{}))
	in["budget"] = nil
	out := DecideNative(in, nil)
	if !reflect.DeepEqual(out["budget"], map[string]any{"B": jsNumber(0), "tau": jsNumber(0)}) || out["releaseGuardianShare"] != false {
		t.Fatalf("got %#v", out)
	}
}

// With several plan nodes of one id, the first one names the action's reversibility class.
func TestP3xDecideNativeFirstPlanNodeOfAnIdBindsTheClass(t *testing.T) {
	in := pvnInput(pvnGrant(nil, nil), map[string]any{"verb": "read", "resource": "r", "params": map[string]any{}})
	in["nodeId"] = "n1"
	in["plan"] = []any{
		map[string]any{"id": "n1", "reversibility_class": "reversible"},
		map[string]any{"id": "n1", "reversibility_class": "irreversible"},
	}
	out := DecideNative(in, nil)
	rt, _ := out["requiredThreshold"].(map[string]any)
	if rt["optimisticAllowed"] != true {
		t.Fatalf("the first node (reversible) makes the claim path eligible: %#v", out)
	}
	in["plan"] = []any{map[string]any{"id": "n1", "reversibility_class": "irreversible"}}
	out = DecideNative(in, nil)
	rt, _ = out["requiredThreshold"].(map[string]any)
	if rt["optimisticAllowed"] != false {
		t.Fatalf("an irreversible node is not eligible: %#v", out)
	}
}

// The delegation depth is the number of hops below the root, not the number of hops.
func TestP3xDecideNativeDelegationDepthCountsHopsBelowTheRoot(t *testing.T) {
	run := func(max float64) []string {
		grant := pvnGrant([]any{map[string]any{"type": "delegation_depth", "max": max}}, nil)
		in := pvnInput(grant, pvnReadAction(map[string]any{}))
		in["chain"] = []any{map[string]any{"caveats": []any{}}, map[string]any{"caveats": []any{}}}
		return pvnReasons(t, DecideNative(in, nil))
	}
	if rs := run(1); pvnHas(rs, "caveat(s) not satisfied") {
		t.Fatalf("a two-hop chain is at depth 1: %v", rs)
	}
	if rs := run(0); !pvnHas(rs, "caveat(s) not satisfied: delegation_depth") {
		t.Fatalf("a two-hop chain is deeper than 0: %v", rs)
	}
}

// A caveat-language caveat on the leaf hop of a chain runs the caveat language.
func TestP3xDecideNativeLeafHopCaveatLanguageRuns(t *testing.T) {
	grant := pvnGrant(nil, []any{map[string]any{"type": "max_uses", "id": "u1"}})
	in := pvnInput(grant, pvnReadAction(map[string]any{}))
	in["chain"] = []any{grant}
	out := DecideNative(in, nil)
	if _, has := out["k1Bound"]; !has {
		t.Fatalf("the leaf's max_uses caveat must run the caveat language: %#v", out)
	}
}
