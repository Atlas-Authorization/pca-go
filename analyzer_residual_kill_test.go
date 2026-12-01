package pca

import "testing"

func kill5ResPolicy(where ...any) map[string]any {
	p := map[string]any{"verb": "a", "resource": "*"}
	if len(where) > 0 {
		p["where"] = where
	}
	return map[string]any{"predicates": []any{p}}
}

func kill5ResCond(field string, v any) map[string]any {
	return map[string]any{"field": field, "op": "eq", "value": v}
}

func kill5ResCtx(extra map[string]any) map[string]any {
	ctx := map[string]any{"action": map[string]any{"verb": "a", "resource": "x"}}
	for k, v := range extra {
		ctx[k] = v
	}
	return ctx
}

func TestKill5ResidualEvaluateNeverAndBoundContext(t *testing.T) {
	cond := func(p map[string]any) map[string]any { return map[string]any{"decision": "conditional", "policy": p} }
	if got := anlEvaluateResidual(map[string]any{"decision": "never", "policy": kill5ResPolicy()}, kill5ResCtx(nil)); got != "deny" {
		t.Fatalf("never residual: %q", got)
	}
	if got := anlEvaluateResidual(cond(kill5ResPolicy()), kill5ResCtx(nil)); got != "allow" {
		t.Fatalf("plain permit: %q", got)
	}
	subj := cond(kill5ResPolicy(kill5ResCond("subject.role", "admin")))
	if got := anlEvaluateResidual(subj, kill5ResCtx(map[string]any{"subject": map[string]any{"role": "admin"}})); got != "allow" {
		t.Fatalf("subject bound: %q", got)
	}
	if got := anlEvaluateResidual(subj, kill5ResCtx(nil)); got != "deny" {
		t.Fatalf("subject unbound: %q", got)
	}
	env := cond(kill5ResPolicy(kill5ResCond("env.zone", "eu")))
	if got := anlEvaluateResidual(env, kill5ResCtx(map[string]any{"env": map[string]any{"zone": "eu"}})); got != "allow" {
		t.Fatalf("env bound: %q", got)
	}
	if got := anlEvaluateResidual(env, kill5ResCtx(nil)); got != "deny" {
		t.Fatalf("env unbound: %q", got)
	}
}

// A falsy-but-defined class ("") is not bound as the action's reversibility class.
func TestKill5ResidualEvaluateFalsyReversibilityNotBound(t *testing.T) {
	r := map[string]any{"decision": "conditional", "policy": kill5ResPolicy(kill5ResCond("action.reversibility_class", ""))}
	ctx := kill5ResCtx(nil)
	ctx["action"].(map[string]any)["reversibility_class"] = ""
	if got := anlEvaluateResidual(r, ctx); got != "deny" {
		t.Fatalf("falsy class must stay unbound: %q", got)
	}
	r2 := map[string]any{"decision": "conditional", "policy": kill5ResPolicy(kill5ResCond("action.reversibility_class", "reversible"))}
	ctx["action"].(map[string]any)["reversibility_class"] = "reversible"
	if got := anlEvaluateResidual(r2, ctx); got != "allow" {
		t.Fatalf("truthy class must bind: %q", got)
	}
}

func TestKill5ResidualRangeLoDefaultsToNegativeInfinity(t *testing.T) {
	out := anlMergeRanges([]map[string]any{{"lo": 0.0, "hi": 1.0}, {"hi": 3.0}})
	if len(out) != 1 {
		t.Fatalf("out: %v", out)
	}
	if _, has := out[0]["lo"]; has {
		t.Fatalf("the unbounded-below range sorts first and keeps no lo: %v", out)
	}
	if out[0]["hi"] != 3.0 {
		t.Fatalf("hi: %v", out)
	}
	// a range with no lo precedes one with lo -5 (nil would read as 0 and sort after it)
	out = anlMergeRanges([]map[string]any{{"lo": -5.0, "hi": -4.0}, {"hi": -10.0}})
	if len(out) != 2 || out[0]["hi"] != -10.0 {
		t.Fatalf("order: %v", out)
	}
}

func TestKill5ResidualMergeInclusiveLoSortsFirst(t *testing.T) {
	out := anlMergeRanges([]map[string]any{{"lo": 1.0, "hi": 2.0}, {"lo": 1.0, "hi": 5.0, "loInclusive": true}})
	if len(out) != 1 || out[0]["hi"] != 5.0 || out[0]["loInclusive"] != true {
		t.Fatalf("inclusive-lo range leads the merge: %v", out)
	}
}

func TestKill5ResidualMergeTiesKeepInputOrder(t *testing.T) {
	out := anlMergeRanges([]map[string]any{{"lo": 1.0, "hi": 5.0, "x": "A"}, {"lo": 1.0, "hi": 5.0, "x": "B"}})
	if len(out) != 1 || out[0]["x"] != "A" {
		t.Fatalf("equal ranges keep the first: %v", out)
	}
}

func TestKill5ResidualMergeUnboundedHiDropsHi(t *testing.T) {
	out := anlMergeRanges([]map[string]any{{"lo": 0.0, "hi": 5.0}, {"lo": 3.0}})
	if len(out) != 1 {
		t.Fatalf("out: %v", out)
	}
	if _, has := out[0]["hi"]; has {
		t.Fatalf("an unbounded upper end must remove hi: %v", out)
	}
}

func TestKill5ResidualCellRangeLowerBoundIsLastThreshold(t *testing.T) {
	out := anlCellRange(10.0, []any{1.0, 2.0, 3.0})
	if out["lo"] != 3.0 {
		t.Fatalf("lo: %v", out)
	}
	if _, has := out["hi"]; has {
		t.Fatalf("hi: %v", out)
	}
}

func kill5ResVerbs() []any {
	return []any{map[string]any{"verb": "a", "params": map[string]any{}}}
}

func TestKill5ResidualWhatMayIDoNilOptionsAndKnown(t *testing.T) {
	policy := kill5ResPolicy()
	for name, o := range map[string]any{"nil": nil, "undefined": anlUndef} {
		res, err := anlTry(func() any { return anlWhatMayIDo(policy, kill5ResVerbs(), nil, o) })
		if err != nil {
			t.Fatalf("%s options: %v", name, err)
		}
		if len(res.([]any)) != 1 {
			t.Fatalf("%s options: %v", name, res)
		}
	}
}

func TestKill5ResidualWhatMayIDoShapeNeedsParamsObject(t *testing.T) {
	_, err := anlTry(func() any {
		return anlWhatMayIDo(kill5ResPolicy(), []any{map[string]any{"verb": "a"}}, nil, nil)
	})
	if err == nil {
		t.Fatal("a shape without a params object must throw")
	}
}

func TestKill5ResidualWhatMayIDoDefaultBoundApplies(t *testing.T) {
	params := map[string]any{}
	for _, n := range []string{"p1", "p2", "p3", "p4", "p5", "p6"} {
		vals := []any{}
		for _, s := range []string{"a", "b", "c", "d", "e", "f", "g", "h", "i"} {
			vals = append(vals, s)
		}
		params[n] = map[string]any{"values": vals}
	}
	res := anlWhatMayIDo(kill5ResPolicy(), []any{map[string]any{"verb": "a", "params": params}}, nil, nil)
	env := res[0].(map[string]any)
	if env["approximate"] != true || env["status"] != "needs-approval" {
		t.Fatalf("the default grid bound must apply: %v", env)
	}
}
