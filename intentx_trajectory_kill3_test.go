package pca

import (
	"math"
	"testing"
)

func m6xTrajThrows(t *testing.T, name string, f func()) {
	t.Helper()
	defer func() {
		r := recover()
		th, ok := r.(ixThrow)
		if !ok || th.msg != "trajectoryHarmRange: bad arguments" {
			t.Errorf("%s: recovered %#v", name, r)
		}
	}()
	f()
}

func TestM6xTrajectoryHarmRangeRefusesEveryBadArgument(t *testing.T) {
	if got := ixTrajectoryHarmRange(3.0, 2.5); got != 7.5 {
		t.Fatalf("a good range: %v", got)
	}
	if got := ixTrajectoryHarmRange(0.0, 0.0); got != 0 {
		t.Fatalf("zero bounds: %v", got)
	}
	for name, c := range map[string][2]any{
		"length not a number": {"3", 1.0},
		"harm not a number":   {3.0, "1"},
		"fractional length":   {2.5, 1.0},
		"negative length":     {-1.0, 1.0},
		"length past safe":    {9007199254740992.0, 1.0},
		"negative harm":       {3.0, -0.5},
		"NaN harm":            {3.0, math.NaN()},
	} {
		c := c
		m6xTrajThrows(t, name, func() { ixTrajectoryHarmRange(c[0], c[1]) })
	}
}

func TestM6xAugmentOmegaDropsACutAtTheSafeIntegerLimit(t *testing.T) {
	psi := map[string]any{"monitors": []any{}, "accumulators": []any{map[string]any{"id": "a", "holder": map[string]any{"kind": "site_local"}, "domain_max": 9007199254740992.0}}}
	opts := map[string]any{"cuts": map[string]any{"a": []any{9007199254740992.0, 5.0}}}
	out := ixAugmentOmega(n6yAugOmega(), psi, opts)
	dims := ixL(ixM(ixL(out["verbs"])[0])["dims"])
	if len(dims) != 1 {
		t.Fatalf("dims %v", dims)
	}
	cuts := ixL(ixM(dims[0])["cuts"])
	if len(cuts) != 1 || cuts[0] != 5.0 {
		t.Fatalf("2^53 is not a safe integer, so it is no cut: %#v", cuts)
	}
}

func TestM6xLiftActionTakesTheFirstDeclarationOfTheVerb(t *testing.T) {
	path := "env.canon.flag"
	omega := map[string]any{"verbs": []any{map[string]any{"verb": "v", "dims": []any{map[string]any{"path": path}}}}}
	schema := map[string]any{"verbs": []any{
		map[string]any{"verb": "v", "params": map[string]any{"action.params.flag": map[string]any{"type": "boolean"}}},
		map[string]any{"verb": "v", "params": map[string]any{}},
	}}
	cand := map[string]any{"id": "e", "verb": "v", "resource": "r", "params": map[string]any{"flag": true}, "t": 1.0}
	lifted := ixLiftAction(omega, map[string]any{}, []any{}, cand, schema)
	if lifted == nil || ixM(lifted["values"])[path] != "true" {
		t.Fatalf("the first declaration of the verb is the one used: %#v", lifted)
	}
}

// Parameters whose verb and path concatenate to the same text keep the schema order.
func TestM6xDefaultAccumulatorsEqualSortKeysKeepSchemaOrder(t *testing.T) {
	p := func(k string) map[string]any {
		return map[string]any{k: map[string]any{"type": "integer", "semantic": "money.amount"}}
	}
	schema := map[string]any{"verbs": []any{
		map[string]any{"verb": "q", "params": p("action.params.action.params.z")},
		map[string]any{"verb": "qaction.params.", "params": p("action.params.z")},
	}}
	out := ixDefaultAccumulators(schema, map[string]any{"spendDomainMax": 100.0})
	if len(out) != 3 || ixM(out[0])["id"] != "spend_q_action_params_z" || ixM(out[1])["id"] != "spend_qaction_params__z" {
		t.Fatalf("out %v", out)
	}
}
