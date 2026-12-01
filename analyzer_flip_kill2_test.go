package pca

import "testing"

func n5yFlipSchema(decl map[string]any) map[string]any {
	return map[string]any{"schema": []any{map[string]any{"verb": "a", "params": map[string]any{"n": decl}}}, "changeable": []any{"n"}}
}

func n5yFlipSetParam(t *testing.T, res map[string]any) map[string]any {
	t.Helper()
	for _, c := range kill5FlipRepairs(t, res) {
		if kill5FlipKind(c) == "set_param" {
			return c
		}
	}
	t.Fatalf("no set_param repair: %v", res["repairs"])
	return nil
}

// Two closed time caveats open at the later of the two times.
func TestN5yFlipWaitTimeTakesTheLatest(t *testing.T) {
	cs := []any{map[string]any{"type": "not_before", "at": 2000.0}, map[string]any{"type": "not_before", "at": 1500.0}}
	at, ok := anlWaitTime(cs, map[string]any{"now": 500.0})
	if !ok || at != 2000 {
		t.Fatalf("%v %v", at, ok)
	}
}

// Waiting is offered only when it would get the wanted decision.
func TestN5yFlipWaitNeedsTheWantedDecision(t *testing.T) {
	policy := map[string]any{
		"predicates": []any{kill5FlipPred("r1")},
		"caveats":    []any{map[string]any{"type": "not_before", "at": 1000.0}},
	}
	res := kill5FlipRun(policy, kill5FlipAction("r9", map[string]any{}), map[string]any{"caveatContext": map[string]any{"now": 500.0}})
	if len(kill5FlipRepairs(t, res)) != 0 || res["repairExists"] != false {
		t.Fatalf("repairs: %v", res["repairs"])
	}
}

// The schema's maximum is a candidate value for a parameter.
func TestN5yFlipSchemaMaxIsACandidate(t *testing.T) {
	policy := map[string]any{"predicates": []any{kill5FlipPred("*", kill5FlipCond("action.params.n", "gt", 5.0))}}
	res := kill5FlipRun(policy, kill5FlipAction("r", map[string]any{"n": 1.5}), n5yFlipSchema(map[string]any{"max": 10.0}))
	c := n5yFlipSetParam(t, res)
	if to := c["repair"].(map[string]any)["to"]; to != 10.0 || c["cost"] != 3.0 {
		t.Fatalf("%v", c)
	}
}

// The schema's minimum itself is an allowed value.
func TestN5yFlipSchemaMinIsInclusive(t *testing.T) {
	policy := map[string]any{"predicates": []any{kill5FlipPred("*", kill5FlipCond("action.params.n", "gte", 5.0))}}
	res := kill5FlipRun(policy, kill5FlipAction("r", map[string]any{"n": 1.5}), n5yFlipSchema(map[string]any{"min": 5.0}))
	if to := n5yFlipSetParam(t, res)["repair"].(map[string]any)["to"]; to != 5.0 {
		t.Fatalf("%v", to)
	}
}

// A boolean is never offered as a value; only numbers and plain strings are.
func TestN5yFlipBooleanValuesAreNotOffered(t *testing.T) {
	policy := map[string]any{"predicates": []any{kill5FlipPred("*", kill5FlipCond("action.params.flag", "eq", true))}}
	res := kill5FlipRun(policy, kill5FlipAction("r", map[string]any{"flag": false}), map[string]any{"changeable": []any{"flag"}})
	if len(kill5FlipRepairs(t, res)) != 0 {
		t.Fatalf("repairs: %v", res["repairs"])
	}
}

// A declared integer parameter gets the values one either side of each threshold, even when the current value is fractional.
func TestN5yFlipIntegerNeighboursOfThresholds(t *testing.T) {
	gt := map[string]any{"predicates": []any{kill5FlipPred("*", kill5FlipCond("action.params.n", "gt", 5.0))}}
	res := kill5FlipRun(gt, kill5FlipAction("r", map[string]any{"n": 3.5}), n5yFlipSchema(map[string]any{"type": "integer"}))
	if to := n5yFlipSetParam(t, res)["repair"].(map[string]any)["to"]; to != 6.0 {
		t.Fatalf("declared integer: %v", to)
	}
	res = kill5FlipRun(gt, kill5FlipAction("r", map[string]any{"n": 3.0}), map[string]any{"changeable": []any{"n"}})
	if to := n5yFlipSetParam(t, res)["repair"].(map[string]any)["to"]; to != 6.0 {
		t.Fatalf("gt: %v", to)
	}
	lt := map[string]any{"predicates": []any{kill5FlipPred("*", kill5FlipCond("action.params.n", "lt", 5.0))}}
	res = kill5FlipRun(lt, kill5FlipAction("r", map[string]any{"n": 10.0}), map[string]any{"changeable": []any{"n"}})
	if to := n5yFlipSetParam(t, res)["repair"].(map[string]any)["to"]; to != 4.0 {
		t.Fatalf("lt: %v", to)
	}
}

// With no current number the nearest candidate to zero comes first.
func TestN5yFlipNearestToZeroWhenParamAbsent(t *testing.T) {
	policy := map[string]any{"predicates": []any{kill5FlipPred("*", kill5FlipCond("action.params.n", "gt", 3.0))}}
	res := kill5FlipRun(policy, kill5FlipAction("r", map[string]any{}), n5yFlipSchema(map[string]any{"values": []any{10.0, 5.0}}))
	if to := n5yFlipSetParam(t, res)["repair"].(map[string]any)["to"]; to != 5.0 {
		t.Fatalf("%v", to)
	}
}

// A far-off value costs the full extra of 1, not more.
func TestN5yFlipSetParamCostIsCapped(t *testing.T) {
	policy := map[string]any{"predicates": []any{kill5FlipPred("*", kill5FlipCond("action.params.n", "gte", 10.0))}}
	res := kill5FlipRun(policy, kill5FlipAction("r", map[string]any{"n": 1.0}), map[string]any{"changeable": []any{"n"}})
	c := n5yFlipSetParam(t, res)
	if c["repair"].(map[string]any)["to"] != 10.0 || c["cost"] != 3.0 {
		t.Fatalf("%v", c)
	}
}

// A missing fact is found even when an earlier probed field is not a subject or env one.
func TestN5yFlipObtainFactAfterOtherFields(t *testing.T) {
	policy := map[string]any{"predicates": []any{kill5FlipPred("*",
		kill5FlipCond("action.params.q", "eq", "ok"),
		kill5FlipCond("subject.role", "eq", "admin"))}}
	res := kill5FlipRun(policy, kill5FlipAction("r", map[string]any{"q": "ok"}), nil)
	found := false
	for _, c := range kill5FlipRepairs(t, res) {
		if kill5FlipKind(c) == "obtain_fact" && c["repair"].(map[string]any)["path"] == "subject.role" {
			found = true
		}
	}
	if !found {
		t.Fatalf("repairs: %v", res["repairs"])
	}
}

// A placeholder resource is not offered as another resource to use.
func TestN5yFlipFreshResourceIsNotOffered(t *testing.T) {
	policy := map[string]any{"predicates": []any{kill5FlipPred("*", kill5FlipCond("action.resource", "ne", "r0"))}}
	res := kill5FlipRun(policy, kill5FlipAction("r0", map[string]any{}), nil)
	for _, c := range kill5FlipRepairs(t, res) {
		if to, _ := c["repair"].(map[string]any)["to"].(string); len(to) > 0 && to[0] == 0 {
			t.Fatalf("placeholder offered: %v", c)
		}
	}
}
