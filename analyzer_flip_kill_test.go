package pca

import "testing"

func kill5FlipRun(policy, action map[string]any, o map[string]any) map[string]any {
	opts := map[string]any{"holderAuthenticated": true}
	for k, v := range o {
		opts[k] = v
	}
	return anlMinimalFlip(policy, action, opts)
}

func kill5FlipRepairs(t *testing.T, res map[string]any) []map[string]any {
	t.Helper()
	out := []map[string]any{}
	for _, r := range res["repairs"].([]any) {
		out = append(out, r.(map[string]any))
	}
	return out
}

func kill5FlipKind(c map[string]any) any { return c["repair"].(map[string]any)["kind"] }

func kill5FlipPred(resource any, where ...any) map[string]any {
	p := map[string]any{"verb": "a", "resource": resource}
	if len(where) > 0 {
		p["where"] = where
	}
	return p
}

func kill5FlipCond(field, op string, v any) map[string]any {
	return map[string]any{"field": field, "op": op, "value": v}
}

func kill5FlipAction(resource string, params map[string]any) map[string]any {
	return map[string]any{"verb": "a", "resource": resource, "params": params}
}

func kill5StrList(ss ...string) []any {
	out := []any{}
	for _, s := range ss {
		out = append(out, s)
	}
	return out
}

// A numeric edit of a parameter the action does not carry costs the flat 2.5, not NaN.
func TestKill5FlipSetParamCostWhenCurrentIsNotANumber(t *testing.T) {
	policy := map[string]any{"predicates": []any{kill5FlipPred("*", kill5FlipCond("action.params.n", "lte", 5.0))}}
	res := kill5FlipRun(policy, kill5FlipAction("r", map[string]any{}), map[string]any{"changeable": []any{"n"}})
	reps := kill5FlipRepairs(t, res)
	if len(reps) == 0 || kill5FlipKind(reps[0]) != "set_param" {
		t.Fatalf("repairs: %v", res["repairs"])
	}
	if reps[0]["cost"] != 2.5 {
		t.Fatalf("cost: %v", reps[0]["cost"])
	}
}

func kill5FlipPairPolicy(last string) map[string]any {
	return map[string]any{"predicates": []any{kill5FlipPred("*",
		kill5FlipCond("action.params.a", "in", kill5StrList("s0", "s1", "s2", "s3", "s4", "s5", "s6")),
		kill5FlipCond("action.params.a", "eq", last),
		kill5FlipCond("action.params.b", "eq", "y"))}}
}

func TestKill5FlipPairParamValuesAreCappedAtSix(t *testing.T) {
	action := kill5FlipAction("r", map[string]any{"a": "x", "b": "z"})
	// only the seventh value of a works: the pair search never sees it
	res := kill5FlipRun(kill5FlipPairPolicy("s6"), action, nil)
	if len(kill5FlipRepairs(t, res)) != 0 || res["repairExists"] != false {
		t.Fatalf("seventh value must be cut: %v", res["repairs"])
	}
	// the sixth value works: found
	res = kill5FlipRun(kill5FlipPairPolicy("s5"), action, nil)
	reps := kill5FlipRepairs(t, res)
	if len(reps) != 1 || kill5FlipKind(reps[0]) != "combine" {
		t.Fatalf("sixth value must be kept: %v", res["repairs"])
	}
}

func kill5FlipResourcePolicy(gated string) map[string]any {
	preds := []any{}
	for _, r := range []string{"r0", "r1", "r2", "r3", "r4", "r5", "r6"} {
		if r == gated {
			preds = append(preds, kill5FlipPred(r, kill5FlipCond("action.params.a", "eq", "ok")))
		} else {
			preds = append(preds, kill5FlipPred(r, kill5FlipCond("action.params.c", "eq", "x")))
		}
	}
	return map[string]any{"predicates": preds}
}

func TestKill5FlipPairResourcesAreCappedAtSix(t *testing.T) {
	action := kill5FlipAction("zz", map[string]any{"a": "bad"})
	res := kill5FlipRun(kill5FlipResourcePolicy("r6"), action, nil)
	if len(kill5FlipRepairs(t, res)) != 0 {
		t.Fatalf("seventh resource must be cut: %v", res["repairs"])
	}
	res = kill5FlipRun(kill5FlipResourcePolicy("r5"), action, nil)
	reps := kill5FlipRepairs(t, res)
	if len(reps) != 1 || kill5FlipKind(reps[0]) != "combine" {
		t.Fatalf("sixth resource must be kept: %v", res["repairs"])
	}
}

// A closed caveat stops the search after the wait repair.
func TestKill5FlipClosedCaveatOffersOnlyWaiting(t *testing.T) {
	policy := map[string]any{
		"predicates": []any{kill5FlipPred("r1"), kill5FlipPred("r2")},
		"caveats":    []any{map[string]any{"type": "not_before", "at": 1000.0}},
	}
	res := kill5FlipRun(policy, kill5FlipAction("r1", map[string]any{}), map[string]any{"caveatContext": map[string]any{"now": 500.0}})
	reps := kill5FlipRepairs(t, res)
	if len(reps) != 1 || kill5FlipKind(reps[0]) != "wait_until" {
		t.Fatalf("repairs: %v", res["repairs"])
	}
}

func TestKill5FlipObtainFactSubjectAndEnv(t *testing.T) {
	for _, c := range []struct{ field, root, key string }{{"subject.role", "subject", "role"}, {"env.zone", "env", "zone"}} {
		policy := map[string]any{"predicates": []any{kill5FlipPred("*", kill5FlipCond(c.field, "eq", "v1"))}}
		res := kill5FlipRun(policy, kill5FlipAction("r", map[string]any{}), nil)
		reps := kill5FlipRepairs(t, res)
		if len(reps) != 1 || kill5FlipKind(reps[0]) != "obtain_fact" {
			t.Fatalf("%s: %v", c.field, res["repairs"])
		}
		rp := reps[0]["repair"].(map[string]any)
		if rp["path"] != c.field || rp["value"] != "v1" || reps[0]["cost"] != 4.0 {
			t.Fatalf("%s: %v", c.field, reps[0])
		}
		got := reps[0]["action"].(map[string]any)[c.root].(map[string]any)
		if got[c.key] != "v1" {
			t.Fatalf("%s action: %v", c.field, reps[0]["action"])
		}
	}
}

// Only subject.* and env.* facts can be obtained; another path that happens to alter the action is not offered.
func TestKill5FlipObtainFactIgnoresOtherRoots(t *testing.T) {
	policy := map[string]any{"predicates": []any{kill5FlipPred("*",
		kill5FlipCond("action.params.q", "eq", "ok"),
		map[string]any{"not": kill5FlipCond("params.q", "eq", "ok")})}}
	res := kill5FlipRun(policy, kill5FlipAction("r", map[string]any{"q": "bad"}), nil)
	for _, c := range kill5FlipRepairs(t, res) {
		if kill5FlipKind(c) == "obtain_fact" {
			t.Fatalf("unexpected obtain_fact: %v", c)
		}
	}
}

// An absent marker is never offered as the value of a missing fact.
func TestKill5FlipObtainFactSkipsAbsentMarker(t *testing.T) {
	policy := map[string]any{"predicates": []any{kill5FlipPred("*",
		map[string]any{"not": kill5FlipCond("subject.role", "prefix", "\x00")})}}
	action := kill5FlipAction("r", map[string]any{})
	action["subject"] = map[string]any{"role": "\x00zz"}
	res := kill5FlipRun(policy, action, nil)
	for _, c := range kill5FlipRepairs(t, res) {
		if kill5FlipKind(c) == "obtain_fact" {
			t.Fatalf("unexpected obtain_fact: %v", c)
		}
	}
}

func TestKill5FlipSplitCostCountsParts(t *testing.T) {
	policy := map[string]any{"predicates": []any{kill5FlipPred("*", kill5FlipCond("action.params.amt", "lte", 100.0))}}
	res := kill5FlipRun(policy, kill5FlipAction("r", map[string]any{"amt": 250.0}), map[string]any{"allowSplit": true})
	var split map[string]any
	for _, c := range kill5FlipRepairs(t, res) {
		if kill5FlipKind(c) == "split" {
			split = c
		}
	}
	if split == nil {
		t.Fatalf("no split repair: %v", res["repairs"])
	}
	parts := split["repair"].(map[string]any)["parts"].([]any)
	if len(parts) < 2 || split["cost"] != 3+float64(len(parts)) {
		t.Fatalf("cost %v for %d parts", split["cost"], len(parts))
	}
}

func kill5FlipManyResources() map[string]any {
	preds := []any{}
	for _, r := range []string{"r0", "r1", "r2", "r3", "r4", "r5", "r6", "r7", "r8", "r9"} {
		preds = append(preds, kill5FlipPred(r))
	}
	return map[string]any{"predicates": preds}
}

func TestKill5FlipMaxCandidatesDefaultAndFloor(t *testing.T) {
	action := kill5FlipAction("zz", map[string]any{})
	res := kill5FlipRun(kill5FlipManyResources(), action, nil)
	if n := len(kill5FlipRepairs(t, res)); n != 8 {
		t.Fatalf("default keeps 8 candidates, got %d", n)
	}
	res = kill5FlipRun(kill5FlipManyResources(), action, map[string]any{"maxCandidates": -3.0})
	if n := len(kill5FlipRepairs(t, res)); n != 0 || res["repairExists"] != false {
		t.Fatalf("a negative bound keeps none, got %d", n)
	}
}

// A tighten rule makes the current decision "escalate": the first allowing repair is the human-free one, and the ask is an approval.
func TestKill5FlipEscalateHumanFreeAndApproval(t *testing.T) {
	policy := map[string]any{
		"predicates": []any{kill5FlipPred("r0"), kill5FlipPred("r1"), kill5FlipPred("r2")},
		"tighten":    []any{map[string]any{"id": "t1", "signal": "escalate", "when": kill5FlipCond("action.resource", "eq", "r0")}},
	}
	res := kill5FlipRun(policy, kill5FlipAction("r0", map[string]any{}), nil)
	if res["current"] != "escalate" {
		t.Fatalf("current: %v", res["current"])
	}
	hf, ok := res["humanFree"].(map[string]any)
	if !ok || hf["repair"].(map[string]any)["to"] != "r1" {
		t.Fatalf("humanFree must be the first allowing repair: %v", res["humanFree"])
	}
	ask, ok := res["humanAsk"].(map[string]any)
	if !ok || ask["kind"] != "approval" || ask["verb"] != "a" || ask["resource"] != "r0" {
		t.Fatalf("humanAsk: %v", res["humanAsk"])
	}
}

func TestKill5FlipDeniedHasNoHumanFree(t *testing.T) {
	policy := map[string]any{"predicates": []any{kill5FlipPred("r1")}}
	res := kill5FlipRun(policy, kill5FlipAction("r0", map[string]any{}), nil)
	if _, has := res["humanFree"]; has {
		t.Fatalf("a denied action has no human-free repair: %v", res["humanFree"])
	}
	if len(kill5FlipRepairs(t, res)) != 1 {
		t.Fatalf("repairs: %v", res["repairs"])
	}
}
