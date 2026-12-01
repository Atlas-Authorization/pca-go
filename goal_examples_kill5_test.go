package pca

import (
	"reflect"
	"strings"
	"testing"
)

func TestP6xGoalWrappersSurfaceReferenceThrows(t *testing.T) {
	if r, err := GoalDecideCase(nil, nil, nil); err == nil || r != nil {
		t.Errorf("decide: %v %v", r, err)
	}
	if r, err := GoalReplay(nil, nil, "x", nil); err == nil || r != nil {
		t.Errorf("replay: %v %v", r, err)
	}
	if r, err := GoalBoundaryExamples(map[string]any{}, GoalExampleOpts{}); err == nil || r != nil {
		t.Errorf("examples: %v %v", r, err)
	}
	if d, err := GoalTestsDigest("x"); err == nil || d != "" {
		t.Errorf("digest: %q %v", d, err)
	}
	if r, err := GoalCheckPin(nil, nil, nil); err == nil || r != nil {
		t.Errorf("pin: %v %v", r, err)
	}
}

func TestP6xGoalReplayRecordsOnlyAllowedActions(t *testing.T) {
	g := l7xGoal([]any{l7xGrant("g1", "v", map[string]any{"k": "true"})}, []any{})
	g["escalateOn"] = []any{map[string]any{"k": "true"}}
	ont := map[string]any{"verbs": []any{}, "rels": []any{}}
	act := goalMkAct("v", "r", nil, map[string]any{"t": goalNum(5)})
	v := goalDecideCase(g, ont, map[string]any{"act": act, "hist": goalFreshHist(), "rels": []any{}})
	if v["decision"] != "escalate" || v["witness"] == nil {
		t.Fatalf("the precondition is an admitted but escalated action: %v", v)
	}
	h := goalReplay(g, ont, []any{act}, []any{})
	if len(h["adms"].([]any)) != 0 || h["last"] != goalNum(-1) {
		t.Fatalf("an escalated action is not an admitted one: %v", h)
	}
}

func p6xBound(bid, gid, agg string, cap map[string]any, value any) map[string]any {
	b := map[string]any{"bid": bid, "sel": map[string]any{"k": "gids", "gids": []any{gid}}, "scope": map[string]any{"k": "session"},
		"window": map[string]any{"k": "task"}, "agg": agg, "cap": cap, "onExceed": "deny", "key": "k"}
	if value != nil {
		b["value"] = value
	}
	return b
}

func p6xCapSequences(t *testing.T, g map[string]any) map[string]string {
	t.Helper()
	res := goalBoundaryExamples(g, GoalExampleOpts{Ont: map[string]any{"verbs": []any{}, "rels": []any{}}})
	out := map[string]string{}
	for _, x := range res["examples"].([]any) {
		e := x.(map[string]any)
		if e["kind"] != "cap_sequence" {
			continue
		}
		w := e["why"].(string)
		const pre = "reach the "
		rest := strings.TrimPrefix(w, pre)
		bid := rest[:strings.Index(rest, " ")]
		out[bid] = w
	}
	return out
}

func TestP6xGoalCapSequenceOfASumBound(t *testing.T) {
	inst := func(n int64) map[string]any {
		return map[string]any{"u": map[string]any{"k": "instant"}, "n": goalNum(n)}
	}
	instQ := func(n int64) map[string]any { return map[string]any{"k": "q", "q": inst(n)} }
	g := l7xGoal([]any{
		l7xGrant("gn", "vn", l7xCmp("lt", l7xParam("ts"), l7xLit(instQ(0)))),
		l7xGrant("gp", "vp", l7xCmp("gt", l7xParam("ts"), l7xLit(instQ(0)))),
	}, []any{
		p6xBound("bsn", "gn", "sum", inst(5), l7xParam("ts")),
		p6xBound("bsp", "gp", "sum", inst(5), l7xParam("ts")),
	})
	got := p6xCapSequences(t, g)
	if w, has := got["bsn"]; has {
		t.Fatalf("a sum whose per-action value is negative has no reviewable sequence: %q", w)
	}
	if got["bsp"] != "reach the bsp cap with 5 action(s), then one more" {
		t.Fatalf("a sum with a per-action value of exactly 1 reaches its cap in cap actions, and the loop goes on past a skipped bound: %v", got)
	}
}

func TestP6xGoalCapSequenceUsesTheFirstSelectedGrant(t *testing.T) {
	cnt := func(n int64) map[string]any { return map[string]any{"u": map[string]any{"k": "count"}, "n": goalNum(n)} }
	g := l7xGoal([]any{
		l7xGrant("ga", "va", l7xCmp("gt", l7xParam("amt"), l7xLit(map[string]any{"k": "q", "q": cnt(2)}))),
		l7xGrant("gb", "vb", l7xCmp("gt", l7xParam("amt"), l7xLit(map[string]any{"k": "q", "q": cnt(4)}))),
	}, []any{})
	b := p6xBound("bs", "ga", "sum", cnt(30), l7xParam("amt"))
	b["sel"] = map[string]any{"k": "gids", "gids": []any{"ga", "gb"}}
	g["bounds"] = []any{b}
	got := p6xCapSequences(t, g)
	if got["bs"] != "reach the bs cap with 10 action(s), then one more" {
		t.Fatalf("the witness of the first selected grant (per-action 3) sets the length: %v", got)
	}
}

func TestP6xGoalReviewSetPutsMemberBeforeBoundary(t *testing.T) {
	ex := func(id, kind string) any { return map[string]any{"id": id, "kind": kind, "decision": "deny"} }
	got := goalReviewSet([]any{ex("a", "boundary"), ex("b", "member")}, 10)
	if anlGet(got[0], "kind") != "member" || anlGet(got[1], "kind") != "boundary" {
		t.Fatalf("%v", got)
	}
}

func TestP6xGoalCheckGoalTestsReportsASingleRegression(t *testing.T) {
	seed := make([]byte, 32)
	seed[0] = 7
	pins := []any{goalSignerId(seed)}
	tests := []any{map[string]any{"id": "t1", "answer": "allow"}}
	st := goalSignGoalTests(map[string]any{"tests": tests, "tests_digest": goalTestsDigest(tests)}, seed)
	r := goalCheckGoalTests(st, pins, func(any) string { return "deny" })
	fl, _ := r["failures"].([]any)
	if r["ok"] != false || r["reason"] != "test_regression" || len(fl) != 1 {
		t.Fatalf("one regression refuses: %v", r)
	}
	want := map[string]any{"id": "t1", "expected": "allow", "got": "deny"}
	if !reflect.DeepEqual(fl[0], want) {
		t.Fatalf("%v", fl[0])
	}
	if r = goalCheckGoalTests(st, pins, func(any) string { return "allow" }); r["ok"] != true {
		t.Fatalf("%v", r)
	}
}

func TestP6xGoalExMagnitudeSumsAbsoluteQuantities(t *testing.T) {
	a := map[string]any{"params": map[string]any{"a": l7xCnt(3), "b": l7xCnt(-2), "c": map[string]any{"k": "s", "s": "x"}}}
	if got := goalExMagnitude(a); got != 5 {
		t.Fatalf("%v", got)
	}
}

func TestP6xAnlSet2KeepsAndExtendsMemberOrder(t *testing.T) {
	o := map[string]any{"b": goalNum(1), "c": goalNum(2)}
	if k := jsKeys(anlSet2(o, "a", goalNum(3))); !reflect.DeepEqual(k, []string{"b", "c", "a"}) {
		t.Fatalf("a new member goes last: %v", k)
	}
	if k := jsKeys(anlSet2(o, "b", goalNum(3))); !reflect.DeepEqual(k, []string{"b", "c"}) {
		t.Fatalf("an overwritten member keeps its place: %v", k)
	}
}
