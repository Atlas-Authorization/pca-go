package pca

import (
	"reflect"
	"strings"
	"testing"
)

func lane1NvAny() map[string]any { return map[string]any{"k": "any"} }

func lane1NvExact() map[string]any { return map[string]any{"k": "exact", "id": "r1"} }

func lane1NvGrant(gid, verb string, res any) any {
	return map[string]any{"gid": gid, "verb": verb, "res": res, "cond": map[string]any{"k": "true"}}
}

func lane1NvGoal(over map[string]any) map[string]any {
	g := map[string]any{
		"principal": "p", "ontDigest": "o", "nlDigest": "n",
		"grants": []any{}, "prohibits": []any{}, "bounds": []any{}, "holes": []any{}, "wildcardAck": []any{},
		"sources": []any{}, "escalateOn": []any{},
		"validity": map[string]any{"notBefore": 0.0, "notAfter": 100.0, "maxIdle": 0.0},
		"deleg":    map[string]any{"maxDepth": 3.0, "narrowOnly": true, "mayTouch": []any{}},
	}
	for k, v := range over {
		g[k] = v
	}
	return g
}

func lane1NvMeet(t *testing.T, goals ...any) map[string]any {
	t.Helper()
	r, err := GoalMeet(goals)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func TestLane1NvMeetRefusals(t *testing.T) {
	if _, err := GoalMeet([]any{}); err == nil || err.Error() != "meet: no goals" {
		t.Fatalf("empty: %v", err)
	}
	if r, err := GoalMeet([]any{"not an object"}); err == nil || err.Error() != "meet: a goal is not an object" || r != nil {
		t.Fatalf("non-object: %v %v", r, err)
	}
}

func TestLane1NvMeetRenamesCollidingProhibitIds(t *testing.T) {
	g0 := lane1NvGoal(map[string]any{"prohibits": []any{map[string]any{"pid": "x", "verb": "a"}}})
	g1 := lane1NvGoal(map[string]any{"prohibits": []any{map[string]any{"pid": "x", "verb": "b"}}})
	out := lane1NvMeet(t, g0, g1)
	var pids []any
	for _, p := range out["prohibits"].([]any) {
		pids = append(pids, p.(map[string]any)["pid"])
	}
	if !reflect.DeepEqual(pids, []any{"x", "x#1"}) {
		t.Fatalf("pids %v", pids)
	}
}

func lane1NvBound(bid, agg string, n float64, onExceed string) any {
	return map[string]any{"bid": bid, "sel": map[string]any{"k": "all"}, "agg": agg, "value": "v", "key": "k", "window": "w", "scope": "s",
		"cap": map[string]any{"n": n, "u": "c"}, "onExceed": onExceed}
}

func TestLane1NvMeetMergesDuplicateBoundsAndKeepsLaterOnes(t *testing.T) {
	g0 := lane1NvGoal(map[string]any{"bounds": []any{lane1NvBound("b1", "count", 5, "warn")}})
	g1 := lane1NvGoal(map[string]any{"bounds": []any{lane1NvBound("b1", "count", 3, "deny"), lane1NvBound("b2", "sum", 9, "warn")}})
	out := lane1NvMeet(t, g0, g1)
	bs := out["bounds"].([]any)
	if len(bs) != 2 {
		t.Fatalf("bounds %v", bs)
	}
	b1, b2 := bs[0].(map[string]any), bs[1].(map[string]any)
	if b1["bid"] != "b1" || b2["bid"] != "b2" {
		t.Fatalf("ids %v %v", b1["bid"], b2["bid"])
	}
	if n := b1["cap"].(map[string]any)["n"]; n != 3.0 || b1["onExceed"] != "deny" {
		t.Fatalf("merged bound %v", b1)
	}
}

func lane1NvAck(t *testing.T, g0, g1 map[string]any) []any {
	t.Helper()
	return lane1NvMeet(t, g0, g1)["wildcardAck"].([]any)
}

func TestLane1NvMeetWildcardAcknowledgement(t *testing.T) {
	anyA := []any{lane1NvGrant("a", "v", lane1NvAny())}
	acked := map[string]any{"grants": anyA, "wildcardAck": []any{"a"}}
	unacked := map[string]any{"grants": anyA}
	if got := lane1NvAck(t, lane1NvGoal(acked), lane1NvGoal(acked)); !reflect.DeepEqual(got, []any{"a&a"}) {
		t.Fatalf("both acknowledged: %v", got)
	}
	if got := lane1NvAck(t, lane1NvGoal(acked), lane1NvGoal(unacked)); len(got) != 0 {
		t.Fatalf("one side unacknowledged: %v", got)
	}
	// a second, narrower grant listed first must not stand in for the wildcard grant that the merged grant derives from
	other := lane1NvGoal(map[string]any{"grants": []any{lane1NvGrant("c", "w", lane1NvExact()), lane1NvGrant("a", "v", lane1NvAny())}})
	if got := lane1NvAck(t, lane1NvGoal(acked), other); len(got) != 0 {
		t.Fatalf("other grant ahead: %v", got)
	}
	// the first grant with the gid is the one consulted, when several share it
	dupAnyFirst := lane1NvGoal(map[string]any{"grants": []any{lane1NvGrant("a", "v", lane1NvAny()), lane1NvGrant("a", "v", lane1NvExact())}})
	if got := lane1NvAck(t, lane1NvGoal(acked), dupAnyFirst); len(got) != 0 {
		t.Fatalf("duplicate gid, wildcard first: %v", got)
	}
	dupExactFirst := lane1NvGoal(map[string]any{"grants": []any{lane1NvGrant("a", "v", lane1NvExact()), lane1NvGrant("a", "v", lane1NvAny())}})
	if got := lane1NvAck(t, lane1NvGoal(acked), dupExactFirst); !reflect.DeepEqual(got, []any{"a&a"}) {
		t.Fatalf("duplicate gid, narrow first: %v", got)
	}
}

func TestLane1NvMeetHoleGlobalSticks(t *testing.T) {
	hole := func(global bool) any {
		return map[string]any{"hid": "h", "q": "q", "domain": []any{}, "affects": []any{}, "global": global}
	}
	out := lane1NvMeet(t, lane1NvGoal(map[string]any{"holes": []any{hole(true)}}), lane1NvGoal(map[string]any{"holes": []any{hole(false)}}))
	hs := out["holes"].([]any)
	if len(hs) != 1 || hs[0].(map[string]any)["global"] != true {
		t.Fatalf("holes %v", hs)
	}
}

func TestLane1NvMeetKeepsFirstOfEqualValidityBounds(t *testing.T) {
	g0 := lane1NvGoal(map[string]any{"validity": map[string]any{"notBefore": 5.0, "notAfter": 10.0, "maxIdle": 0.0}})
	g1 := lane1NvGoal(map[string]any{"validity": map[string]any{"notBefore": 5, "notAfter": 10, "maxIdle": 0.0}})
	v := lane1NvMeet(t, g0, g1)["validity"].(map[string]any)
	if _, ok := v["notBefore"].(float64); !ok {
		t.Fatalf("notBefore %T", v["notBefore"])
	}
	if _, ok := v["notAfter"].(float64); !ok {
		t.Fatalf("notAfter %T", v["notAfter"])
	}
	g2 := lane1NvGoal(map[string]any{"validity": map[string]any{"notBefore": 7.0, "notAfter": 8.0, "maxIdle": 0.0}})
	w := lane1NvMeet(t, g0, g2)["validity"].(map[string]any)
	if w["notBefore"] != 7.0 || w["notAfter"] != 8.0 {
		t.Fatalf("narrowed %v", w)
	}
}

func TestLane1NvCheckPanelCountsDistinctFamilies(t *testing.T) {
	rs := []any{
		map[string]any{"deterministic": true},
		map[string]any{"family": "f"},
		map[string]any{"family": "f"},
	}
	got, err := GoalCheckPanel(rs)
	if err != nil || len(got) != 1 || got[0].(map[string]any)["code"] != "no_family_diversity" {
		t.Fatalf("panel %v %v", got, err)
	}
	if _, err := GoalCheckPanel("nope"); err == nil {
		t.Fatal("a non-list must be refused")
	}
}

func TestLane1NvWrappersReturnTheirResults(t *testing.T) {
	g := lane1NvGoal(map[string]any{"grants": []any{lane1NvGrant("a", "v", lane1NvAny())}})
	if r, err := GoalMeet([]any{g}); err != nil || r["principal"] != "p" {
		t.Fatalf("meet %v %v", r, err)
	}
	r, err := GoalMeetGrants([]any{lane1NvGrant("a", "v", lane1NvAny())}, []any{lane1NvGrant("b", "v", lane1NvExact())})
	if err != nil || len(r) != 1 || r[0].(map[string]any)["gid"] != "a&b" {
		t.Fatalf("meetGrants %v %v", r, err)
	}
	if _, err := GoalMeetGrants("x", []any{}); err == nil {
		t.Fatal("bad grants must be refused")
	}
	if _, err := GoalNVersion("x", GoalDisambOpts{}); err == nil {
		t.Fatal("bad readings must be refused")
	}
}

func TestLane1NvSplitHoleAsksTheTopQuestionEvenWhenItIsTheOnlyOne(t *testing.T) {
	goalKillQuestionsCase(t, func(readings, ont any, _ []any) {
		rs := anlReqList(readings)
		g0 := anlSpread(anlGet(rs[0], "goal"))
		verb := anlGet(anlReqList(g0["grants"])[0], "verb").(string)
		g0["grants"] = []any{lane1NvGrant("g", verb, lane1NvAny())}
		g0["bounds"], g0["prohibits"] = []any{}, []any{}
		g1 := anlSpread(g0)
		g1["grants"] = []any{}
		r0, r1 := anlSpread(rs[0]), anlSpread(rs[1])
		r0["goal"], r1["goal"] = g0, g1
		pair := []any{r0, r1}
		opts := GoalDisambOpts{Ont: ont}
		qs := goalQuestions(pair, opts)
		if len(qs) != 1 {
			t.Fatalf("fixture must yield exactly one question, got %d", len(qs))
		}
		res, err := GoalNVersion(pair, opts)
		if err != nil {
			t.Fatal(err)
		}
		hs := res["disagreementHoles"].([]any)
		last := hs[len(hs)-1].(map[string]any)
		if last["hid"] != "nv:split" || last["q"] != anlGet(qs[0], "text") || strings.HasPrefix(last["q"].(string), "The readings disagree") {
			t.Fatalf("split hole %v", last)
		}
	})
}
