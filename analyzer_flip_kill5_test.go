package pca

import (
	"math"
	"reflect"
	"testing"
)

func p5xFlipSplits(t *testing.T, res map[string]any) []map[string]any {
	t.Helper()
	out := []map[string]any{}
	for _, c := range kill5FlipRepairs(t, res) {
		if kill5FlipKind(c) == "split" {
			out = append(out, c)
		}
	}
	return out
}

func p5xFlipParts(c map[string]any) []any { return c["repair"].(map[string]any)["parts"].([]any) }

func p5xFlipAmtPolicy(op string, limit float64) map[string]any {
	return map[string]any{"predicates": []any{kill5FlipPred("*", kill5FlipCond("action.params.amt", op, limit))}}
}

func p5xFlipSetParams(t *testing.T, res map[string]any) int {
	t.Helper()
	n := 0
	for _, c := range kill5FlipRepairs(t, res) {
		if kill5FlipKind(c) == "set_param" {
			n++
		}
	}
	return n
}

// A rate caveat opens when the oldest request still inside the window leaves it; a limit of zero has no such request.
func TestP5xFlipWaitTimeRateWindow(t *testing.T) {
	ctx := map[string]any{"now": 1000000.0, "recentActionTimes": []any{999000.0, 999500.0}}
	at, ok := anlWaitTime([]any{map[string]any{"type": "rate", "max": 2.0, "per_secs": 60.0}}, ctx)
	if !ok || at != 1059000.0 {
		t.Fatalf("%v %v", at, ok)
	}
	ctx = map[string]any{"now": 1000000.0, "recentActionTimes": []any{999000.0}}
	at, ok = anlWaitTime([]any{map[string]any{"type": "rate", "max": 0.0, "per_secs": 60.0}}, ctx)
	if !ok || !math.IsNaN(at) {
		t.Fatalf("a zero limit never opens: %v %v", at, ok)
	}
}

// A split is offered unless a caveat meters the total.
func TestP5xFlipSplitIsOfferedUnlessTheTotalIsMetered(t *testing.T) {
	act := kill5FlipAction("r", map[string]any{"amt": 250.0})
	for name, c := range map[string]struct {
		caveat map[string]any
		splits int
	}{
		"not_before":       {map[string]any{"type": "not_before", "at": 1.0}, 1},
		"rate":             {map[string]any{"type": "rate", "max": 10.0, "per_secs": 60.0}, 0},
		"max_blast_radius": {map[string]any{"type": "max_blast_radius", "max": 5.0}, 0},
	} {
		policy := p5xFlipAmtPolicy("lte", 100)
		policy["caveats"] = []any{c.caveat}
		res := kill5FlipRun(policy, act, map[string]any{"allowSplit": true})
		if n := len(p5xFlipSplits(t, res)); n != c.splits {
			t.Errorf("%s: %d splits, want %d: %v", name, n, c.splits, res["repairs"])
		}
	}
}

// A split carries each part's exact amount: whole parts, then the remainder.
func TestP5xFlipSplitPartsAreExact(t *testing.T) {
	res := kill5FlipRun(p5xFlipAmtPolicy("lte", 100), kill5FlipAction("r", map[string]any{"amt": 250.0}), map[string]any{"allowSplit": true})
	sp := p5xFlipSplits(t, res)
	want := []any{map[string]any{"amt": 100.0}, map[string]any{"amt": 100.0}, map[string]any{"amt": 50.0}}
	if len(sp) != 1 || !reflect.DeepEqual(p5xFlipParts(sp[0]), want) || sp[0]["cost"] != 6.0 {
		t.Fatalf("%v", res["repairs"])
	}
}

// Eight parts are allowed, nine are not; a part that is not positive offers no split.
func TestP5xFlipSplitPartCountAndSign(t *testing.T) {
	res := kill5FlipRun(p5xFlipAmtPolicy("lte", 1), kill5FlipAction("r", map[string]any{"amt": 8.0}), map[string]any{"allowSplit": true})
	sp := p5xFlipSplits(t, res)
	if len(sp) != 1 || len(p5xFlipParts(sp[0])) != 8 || sp[0]["cost"] != 11.0 {
		t.Fatalf("eight parts: %v", res["repairs"])
	}
	res = kill5FlipRun(p5xFlipAmtPolicy("lte", 1), kill5FlipAction("r", map[string]any{"amt": 9.0}), map[string]any{"allowSplit": true})
	if sp := p5xFlipSplits(t, res); len(sp) != 0 {
		t.Fatalf("nine parts: %v", res["repairs"])
	}
	res = kill5FlipRun(p5xFlipAmtPolicy("lt", 0), kill5FlipAction("r", map[string]any{"amt": 250.0}), map[string]any{"allowSplit": true})
	if p5xFlipSetParams(t, res) == 0 || len(p5xFlipSplits(t, res)) != 0 {
		t.Fatalf("a negative amount is no part: %v", res["repairs"])
	}
}

// Each parameter is split on its own candidate: a text parameter, one with no candidate and one needing too many parts are passed over.
func TestP5xFlipSplitSkipsOtherParameters(t *testing.T) {
	policy := map[string]any{"predicates": []any{
		kill5FlipPred("*", kill5FlipCond("action.params.amt", "lte", 100.0)),
		kill5FlipPred("*", kill5FlipCond("action.params.z", "lte", 5.0)),
		kill5FlipPred("*", kill5FlipCond("action.params.s", "lte", 5.0)),
	}}
	act := kill5FlipAction("r", map[string]any{"s": "x", "k": 7.0, "z": 50.0, "amt": 250.0})
	res := kill5FlipRun(policy, act, map[string]any{"allowSplit": true, "changeable": []any{"s", "k", "z", "amt"}})
	sp := p5xFlipSplits(t, res)
	want := []any{map[string]any{"amt": 100.0}, map[string]any{"amt": 100.0}, map[string]any{"amt": 50.0}}
	if len(sp) != 1 || sp[0]["repair"].(map[string]any)["param"] != "amt" || !reflect.DeepEqual(p5xFlipParts(sp[0]), want) {
		t.Fatalf("%v", res["repairs"])
	}
}

// Equal numbers, equal strings and a number and its text are told apart as the reference does; objects count by position.
func TestP5xFlipUniq(t *testing.T) {
	m := map[string]any{"a": 1.0}
	got := anlUniq([]any{1.0, 1.0, "a", "a", "1", 2.0, m, m})
	want := []any{1.0, "a", "1", 2.0, m, m}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("%v", got)
	}
}

// A wanted decision that is not a known one cannot be reached, but the holder is still told how to ask.
func TestP5xFlipUnknownDesiredDecision(t *testing.T) {
	policy := map[string]any{"predicates": []any{kill5FlipPred("r1")}}
	res := kill5FlipRun(policy, kill5FlipAction("r0", map[string]any{}), map[string]any{"desired": "bogus"})
	ask, ok := res["humanAsk"].(map[string]any)
	if !ok || ask["kind"] != "access-request" || len(kill5FlipRepairs(t, res)) != 0 {
		t.Fatalf("%v", res)
	}
}

func p5xFlipProbe(probe map[string]any) map[string]any {
	policy := map[string]any{"predicates": []any{kill5FlipPred("*", kill5FlipCond("action.params.n", "gt", 5.0))}}
	return kill5FlipRun(policy, kill5FlipAction("r", map[string]any{"n": 3.0}), map[string]any{"probe": probe})
}

// A history stamp or a window that is not finite refuses the probe; a stamp just outside the window no longer counts.
func TestP5xFlipProbeStampsAndWindow(t *testing.T) {
	hist := []any{1000.0, "bad"}
	res := p5xFlipProbe(map[string]any{"now": 2000.0, "history": hist, "windowSecs": 60.0, "limit": 5.0})
	if res["refused"] != "probe budget exhausted" || !reflect.DeepEqual(res["probe"], map[string]any{"history": hist}) {
		t.Errorf("a bad stamp: %v", res)
	}
	hist = []any{1000.0}
	res = p5xFlipProbe(map[string]any{"now": 2000.0, "history": hist, "windowSecs": "x", "limit": 5.0})
	if res["refused"] != "probe budget exhausted" || !reflect.DeepEqual(res["probe"], map[string]any{"history": hist}) {
		t.Errorf("a bad window: %v", res)
	}
	res = p5xFlipProbe(map[string]any{"now": 1000000.0, "history": []any{939970.0}, "windowSecs": 60.0, "limit": 1.0})
	if _, refused := res["refused"]; refused || !reflect.DeepEqual(res["probe"], map[string]any{"history": []any{1000000.0}}) {
		t.Errorf("a stamp 30 ms outside the window: %v", res)
	}
}

// The first schema entry for the verb is the one used.
func TestP5xFlipFirstSchemaEntryWins(t *testing.T) {
	policy := map[string]any{"predicates": []any{kill5FlipPred("*", kill5FlipCond("action.params.n", "gt", 5.0))}}
	entry := func(max float64) any {
		return map[string]any{"verb": "a", "params": map[string]any{"n": map[string]any{"max": max}}}
	}
	res := kill5FlipRun(policy, kill5FlipAction("r", map[string]any{"n": 1.5}), map[string]any{"schema": []any{entry(10), entry(20)}, "changeable": []any{"n"}})
	if to := n5yFlipSetParam(t, res)["repair"].(map[string]any)["to"]; to != 10.0 {
		t.Fatalf("%v", to)
	}
}

// A closed caveat that no wait can open offers nothing, and stops the search for other repairs.
func TestP5xFlipClosedCaveatWithoutAWayToWait(t *testing.T) {
	act := kill5FlipAction("r1", map[string]any{})
	expired := map[string]any{"predicates": []any{kill5FlipPred("r1")}, "caveats": []any{map[string]any{"type": "expires", "at": 1000.0}}}
	res := kill5FlipRun(expired, act, map[string]any{"caveatContext": map[string]any{"now": 5000.0}})
	if len(kill5FlipRepairs(t, res)) != 0 || res["repairExists"] != false {
		t.Errorf("an expired caveat never reopens: %v", res["repairs"])
	}
	both := map[string]any{"predicates": []any{kill5FlipPred("r1")}, "caveats": []any{map[string]any{"type": "not_before", "at": 1000.0}, map[string]any{"type": "max_blast_radius", "max": 1.0}}}
	res = kill5FlipRun(both, act, map[string]any{"caveatContext": map[string]any{"now": 500.0, "blastRadius": 5.0}})
	if len(kill5FlipRepairs(t, res)) != 0 {
		t.Errorf("waiting does not open a caveat that stays closed: %v", res["repairs"])
	}
	param := map[string]any{"predicates": []any{kill5FlipPred("*", kill5FlipCond("action.params.n", "gt", 5.0))}, "caveats": []any{map[string]any{"type": "not_before", "at": 1000.0}}}
	res = kill5FlipRun(param, kill5FlipAction("r", map[string]any{"n": 3.0}), map[string]any{"caveatContext": map[string]any{"now": 500.0}, "changeable": []any{"n"}})
	if len(kill5FlipRepairs(t, res)) != 0 {
		t.Errorf("no parameter repair while a caveat is closed: %v", res["repairs"])
	}
}

// A schema minimum is a candidate value; a value beyond the schema maximum is never offered.
func TestP5xFlipSchemaBoundsFilterAndSeed(t *testing.T) {
	lt := map[string]any{"predicates": []any{kill5FlipPred("*", kill5FlipCond("action.params.n", "lt", 5.0))}}
	res := kill5FlipRun(lt, kill5FlipAction("r", map[string]any{"n": 10.5}), n5yFlipSchema(map[string]any{"min": 2.0}))
	if to := n5yFlipSetParam(t, res)["repair"].(map[string]any)["to"]; to != 2.0 {
		t.Errorf("min: %v", to)
	}
	gt := map[string]any{"predicates": []any{kill5FlipPred("*", kill5FlipCond("action.params.n", "gt", 5.0))}}
	res = kill5FlipRun(gt, kill5FlipAction("r", map[string]any{"n": 3.0}), n5yFlipSchema(map[string]any{"max": 4.0}))
	if p5xFlipSetParams(t, res) != 0 {
		t.Errorf("max: %v", res["repairs"])
	}
}

// Only a number that is a whole number (or a declared integer) gets the neighbours of the thresholds.
func TestP5xFlipNeighboursNeedAnInteger(t *testing.T) {
	gt := map[string]any{"predicates": []any{kill5FlipPred("*", kill5FlipCond("action.params.n", "gt", 5.0))}}
	for name, cur := range map[string]any{"fraction": 3.5, "text": "3"} {
		res := kill5FlipRun(gt, kill5FlipAction("r", map[string]any{"n": cur}), map[string]any{"changeable": []any{"n"}})
		if p5xFlipSetParams(t, res) != 0 {
			t.Errorf("%s: %v", name, res["repairs"])
		}
	}
}

// A missing fact is offered once, with its first value.
func TestP5xFlipObtainFactOnce(t *testing.T) {
	policy := map[string]any{"predicates": []any{kill5FlipPred("*", kill5FlipCond("subject.role", "in", kill5StrList("v1", "v2")))}}
	res := kill5FlipRun(policy, kill5FlipAction("r", map[string]any{}), nil)
	n := 0
	for _, c := range kill5FlipRepairs(t, res) {
		if kill5FlipKind(c) == "obtain_fact" {
			n++
		}
	}
	if n != 1 {
		t.Fatalf("%d facts offered: %v", n, res["repairs"])
	}
}

// The action's own resource is not one of the other resources tried in a pair.
func TestP5xFlipPairResourcesExcludeTheOwn(t *testing.T) {
	base := kill5FlipResourcePolicy("r5")["predicates"].([]any)
	preds := append([]any{kill5FlipPred("a0", kill5FlipCond("action.params.c", "eq", "x"))}, base...)
	res := kill5FlipRun(map[string]any{"predicates": preds}, kill5FlipAction("a0", map[string]any{"a": "bad"}), nil)
	reps := kill5FlipRepairs(t, res)
	if len(reps) != 1 || kill5FlipKind(reps[0]) != "combine" {
		t.Fatalf("%v", res["repairs"])
	}
}
