package pca

import (
	"fmt"
	"math"
	"strings"
	"testing"
)

func l7xGoal(grants, bounds []any) map[string]any {
	return map[string]any{
		"v": goalNum(1), "principal": "p", "ontDigest": "B",
		"grants": grants, "prohibits": []any{}, "bounds": bounds,
		"validity":   map[string]any{"notBefore": goalNum(0), "notAfter": goalNum(100), "maxIdle": goalNum(0)},
		"deleg":      map[string]any{"maxDepth": goalNum(1), "narrowOnly": true, "mayTouch": []any{}},
		"escalateOn": []any{},
	}
}

func l7xGrant(gid, verb string, cond map[string]any) map[string]any {
	return map[string]any{"gid": gid, "verb": verb, "res": map[string]any{"k": "exact", "id": "r"}, "cond": cond}
}

func l7xCnt(n int64) map[string]any {
	return map[string]any{"k": "q", "q": map[string]any{"u": map[string]any{"k": "count"}, "n": goalNum(n)}}
}

func l7xParam(p string) map[string]any { return map[string]any{"k": "param", "path": p} }
func l7xLit(v any) map[string]any      { return map[string]any{"k": "lit", "v": v} }
func l7xCmp(op string, l, r any) map[string]any {
	return map[string]any{"k": "cmp", "op": op, "l": l, "r": r}
}

func l7xPanics(f func()) (p bool) {
	defer func() { p = recover() != nil }()
	f()
	return
}

func TestGoalExamplesKillCellCap(t *testing.T) {
	mk := func(nv, nr int) (*GoalSpace, []string) {
		sp := &GoalSpace{q: map[string][]goalQGroup{}, d: map[string][]string{}}
		for i := 0; i < nr; i++ {
			sp.resources = append(sp.resources, fmt.Sprintf("r%d", i))
		}
		vs := make([]string, nv)
		for i := range vs {
			vs[i] = fmt.Sprintf("v%d", i)
		}
		return sp, vs
	}
	sp, vs := mk(200, 199) // 200 * 200 = 40000 cells: exactly the cap
	if c := goalCells(sp, vs); c["complete"] != true {
		t.Fatal("a grid of exactly the cap must be complete")
	}
	sp, vs = mk(181, 220) // 181 * 221 = 40001 cells: one over
	if c := goalCells(sp, vs); c["complete"] != false {
		t.Fatal("a grid one over the cap must be incomplete")
	}
}

func TestGoalExamplesKillNumHashFail(t *testing.T) {
	if !l7xPanics(func() { goalExNum("x") }) {
		t.Fatal("a non-number was accepted")
	}
	if !l7xPanics(func() { goalExHash(map[string]any{"a": math.NaN()}) }) {
		t.Fatal("a value with no canonical form was hashed")
	}
	if goalExHasStr([]string{"a", "5"}, 5) {
		t.Fatal("a non-string is never a member")
	}
	if !goalExHasStr([]string{"a"}, "a") || goalExHasStr([]string{"a"}, "b") {
		t.Fatal("membership")
	}
}

func TestGoalExamplesKillMkAct(t *testing.T) {
	a := goalMkAct("v", "r", nil, nil)
	if p, ok := a["params"].(map[string]any); !ok || p == nil {
		t.Fatalf("params must default to an empty object: %#v", a["params"])
	}
	k := jsKeys(goalMkAct("v", "r", nil, map[string]any{"aaa": goalNum(1)}))
	if len(k) != 10 || k[0] != "verb" || k[9] != "aaa" {
		t.Fatalf("a new member goes last in member order: %v", k)
	}
	k = jsKeys(goalMkAct("v", "r", nil, map[string]any{"verb": "w"}))
	if len(k) != 9 || k[0] != "verb" || k[8] != "depth" {
		t.Fatalf("an overridden member keeps its place and is not repeated: %v", k)
	}
}

func TestGoalExamplesKillReplayLast(t *testing.T) {
	g := l7xGoal([]any{l7xGrant("g1", "v", map[string]any{"k": "true"})}, []any{})
	ont := map[string]any{"verbs": []any{}, "rels": []any{}}
	act := goalMkAct("v", "r", nil, map[string]any{"t": goalNum(5)})
	h := goalReplay(g, ont, []any{act}, []any{})
	if fmt.Sprint(h["last"]) != "5" {
		t.Fatalf("last = %v", h["last"])
	}
	if len(h["adms"].([]any)) != 1 {
		t.Fatalf("adms = %v", h["adms"])
	}
	refused := goalMkAct("zz", "r", nil, map[string]any{"t": goalNum(7)})
	h = goalReplay(g, ont, []any{refused}, []any{})
	if len(h["adms"].([]any)) != 0 || fmt.Sprint(h["last"]) != "-1" {
		t.Fatalf("a refused action is not recorded: %v", h)
	}
}

func TestGoalExamplesKillDKey(t *testing.T) {
	if k, ok := goalExDKey(map[string]any{"k": "q"}); ok || k != "" {
		t.Fatalf("only a string literal has a discrete key: %q %v", k, ok)
	}
	if k, ok := goalExDKey(map[string]any{"k": "s", "s": "x"}); !ok || k != "s:x" {
		t.Fatalf("%q %v", k, ok)
	}
}

func TestGoalExamplesKillWalkCond(t *testing.T) {
	usd := map[string]any{"k": "q", "q": map[string]any{"u": map[string]any{"k": "money", "ccy": "USD"}, "n": goalNum(5)}}
	cond := map[string]any{"k": "and",
		"a": l7xCmp("lt", l7xLit(usd), l7xParam("amt")), // literal on the left, parameter on the right
		"b": l7xCmp("eq", l7xParam("tag"), l7xLit(map[string]any{"k": "s", "s": "x"}))}
	g := l7xGoal([]any{map[string]any{"gid": "g", "verb": "v", "res": map[string]any{"k": "oneof", "ids": []any{"r2", "r1"}}, "cond": cond}}, []any{})
	sp := goalBuildSpace([]any{g}, nil)
	if len(sp.resources) != 2 || sp.resources[0] != "r1" || sp.resources[1] != "r2" {
		t.Fatalf("resources = %v", sp.resources)
	}
	gs := sp.q["amt"]
	if len(gs) != 1 || gs[0].key != "money:USD" || len(gs[0].vals) != 1 || gs[0].vals[0] != 5 {
		t.Fatalf("q = %v", sp.q)
	}
	if len(sp.d["tag"]) != 1 || sp.d["tag"][0] != "s:x" {
		t.Fatalf("d = %v", sp.d)
	}
	// none of these carries a (parameter, literal) pair
	lit := l7xLit(map[string]any{"k": "s", "s": "x"})
	odd := []any{
		l7xCmp("eq", lit, map[string]any{"k": "lit", "v": map[string]any{"k": "s", "s": "y"}, "path": "amt"}),
		l7xCmp("eq", l7xParam("a"), l7xParam("b")),
		l7xCmp("eq", lit, lit),
		l7xCmp("eq", map[string]any{"k": "param", "path": goalNum(5)}, lit),
	}
	for i, c := range odd {
		g := l7xGoal([]any{map[string]any{"gid": "g", "verb": "v", "res": map[string]any{"k": "exact", "id": "r"}, "cond": c}}, []any{})
		sp := goalBuildSpace([]any{g}, nil)
		if len(sp.q) != 0 || len(sp.d) != 0 {
			t.Fatalf("case %d: q=%v d=%v", i, sp.q, sp.d)
		}
	}
}

func TestGoalExamplesKillRelBit(t *testing.T) {
	c := map[string]any{"act": map[string]any{"res": "r"}, "rels": []any{map[string]any{"rel": "a", "anchor": "x", "members": []any{"r"}}}}
	if goalExRelBit(c, "a", "x") != 1 {
		t.Fatal("member")
	}
	if goalExRelBit(c, "other", "x") != 0 || goalExRelBit(c, "a", "z") != 0 {
		t.Fatal("a different relation or anchor is not the relation")
	}
}

func TestGoalExamplesKillParamOptions(t *testing.T) {
	sp := &GoalSpace{q: map[string][]goalQGroup{"p": {{key: "count", vals: []float64{5, 6}}}}, d: map[string][]string{}}
	if o := goalExParamOptions(sp, "p"); len(o) != 5 { // absent, 4, 5, 6, 7 (each once)
		t.Fatalf("options = %d", len(o))
	}
	sp = &GoalSpace{q: map[string][]goalQGroup{"p": {{key: "count", vals: []float64{0}}}}, d: map[string][]string{}}
	if o := goalExParamOptions(sp, "p"); len(o) != 3 { // absent, 0, 1 (-1 is not a count)
		t.Fatalf("options = %d", len(o))
	}
	sp = &GoalSpace{q: map[string][]goalQGroup{"p": {{key: "instant", vals: []float64{0}}}}, d: map[string][]string{}}
	if o := goalExParamOptions(sp, "p"); len(o) != 4 { // an instant may be negative
		t.Fatalf("options = %d", len(o))
	}
}

func TestGoalExamplesKillCellsOrder(t *testing.T) {
	a, b := "\U0001F600", "～" // UTF-16 order puts the first before the second; byte order does not
	sp := &GoalSpace{q: map[string][]goalQGroup{}, d: map[string][]string{a: {"s:x"}, b: {"s:x"}}}
	found := false
	for _, x := range goalCells(sp, []string{"v"})["cases"].([]any) {
		pm := anlGet(anlGet(x, "act"), "params").(map[string]any)
		if len(pm) == 2 {
			found = true
			if k := jsKeys(pm); k[0] != a || k[1] != b {
				t.Fatalf("parameter member order: %q", k)
			}
		}
	}
	if !found {
		t.Fatal("no case carries both parameters")
	}
	sp = &GoalSpace{q: map[string][]goalQGroup{}, d: map[string][]string{}, rels: []goalRelAnchor{{"a", "x"}, {"b", "y"}}}
	if n := len(goalCells(sp, []string{"v"})["cases"].([]any)); n != 4 {
		t.Fatalf("2 relations give 4 cells, got %d", n)
	}
}

func TestGoalExamplesKillBoundaryExamples(t *testing.T) {
	never := map[string]any{"k": "and",
		"a": l7xCmp("lt", l7xParam("amt"), l7xLit(l7xCnt(5))),
		"b": l7xCmp("gt", l7xParam("amt"), l7xLit(l7xCnt(5)))}
	tr := map[string]any{"k": "true"}
	bound := func(bid, gid, agg string, n int64) map[string]any {
		return map[string]any{"bid": bid, "sel": map[string]any{"k": "gids", "gids": []any{gid}}, "scope": map[string]any{"k": "session"},
			"window": map[string]any{"k": "task"}, "agg": agg, "cap": map[string]any{"u": map[string]any{"k": "count"}, "n": goalNum(n)},
			"onExceed": "deny", "key": "k"}
	}
	inst := func(n int64) map[string]any {
		return map[string]any{"k": "q", "q": map[string]any{"u": map[string]any{"k": "instant"}, "n": goalNum(n)}}
	}
	bm := bound("bm", "g6", "max", 5)
	bm["cap"] = inst(5)["q"]
	bm["value"] = l7xParam("ts")
	g := l7xGoal([]any{
		l7xGrant("g1", "v1", never),
		l7xGrant("g2", "v2", tr),
		l7xGrant("g3", "v3", tr),
		l7xGrant("g4", "v4", tr),
		l7xGrant("g5", "v5", l7xCmp("eq", l7xParam("k"), l7xLit(map[string]any{"k": "s", "s": "x"}))),
		l7xGrant("g6", "v6", l7xCmp("lt", l7xParam("ts"), l7xLit(inst(0)))),
	}, []any{bound("b60", "g2", "count", 60), bound("b61", "g3", "count", 61), bound("b1", "g4", "count", 1), bound("bd", "g5", "distinct", 2), bm})
	res := goalBoundaryExamples(g, GoalExampleOpts{Ont: map[string]any{"verbs": []any{}, "rels": []any{}}})
	whys := map[string]map[string]any{}
	probes := 0
	for _, x := range res["examples"].([]any) {
		e := x.(map[string]any)
		switch e["kind"] {
		case "cap_sequence":
			w := e["why"].(string)
			for _, b := range []string{"b60", "b61", "b1", "bd", "bm"} {
				if strings.HasPrefix(w, "reach the "+b+" cap with ") {
					whys[b] = e
				}
			}
		case "probe":
			probes++
		}
	}
	if probes == 0 {
		t.Fatal("a grant after one with an empty Allow set still gets probes")
	}
	if e := whys["b60"]; e == nil || !strings.Contains(e["why"].(string), "with 60 action(s)") {
		t.Fatalf("a 60-action sequence is reviewable: %v", e)
	}
	if whys["b61"] != nil {
		t.Fatal("a 61-action sequence is too long to review")
	}
	if e := whys["b1"]; e == nil || len(e["hist"].(map[string]any)["adms"].([]any)) != 1 {
		t.Fatalf("a cap of 1 is reached with one action: %v", e)
	}
	if whys["bd"] != nil {
		t.Fatal("an unbounded sequence is too long to review")
	}
	if e := whys["bm"]; e == nil || len(e["hist"].(map[string]any)["adms"].([]any)) != 0 {
		t.Fatalf("a negative per-action value gives an empty prefix: %v", e)
	}
}

func TestGoalExamplesKillReviewSetKindOrder(t *testing.T) {
	ex := func(id, kind string) any {
		return map[string]any{"id": id, "kind": kind, "decision": "deny"}
	}
	got := goalReviewSet([]any{ex("a", "member"), ex("b", "prohibit_trigger"), ex("c", "allow_witness"), ex("d", "cap_sequence")}, 10)
	want := []string{"cap_sequence", "allow_witness", "prohibit_trigger", "member"}
	for i, w := range want {
		if anlGet(got[i], "kind") != w {
			t.Fatalf("position %d: %v want %s", i, anlGet(got[i], "kind"), w)
		}
	}
}

func TestGoalExamplesKillCheckSigned(t *testing.T) {
	seed := make([]byte, 32)
	seed[0] = 7
	pins := []any{goalSignerId(seed)}
	tests := []any{map[string]any{"id": "t1", "answer": "allow"}}
	st := goalSignGoalTests(map[string]any{"tests": tests, "tests_digest": "stale"}, seed)
	r := goalCheckGoalTests(st, pins, func(any) string { return "allow" })
	if r["ok"] != false || r["reason"] != "tests_digest" {
		t.Fatalf("a stale digest must be refused: %v", r)
	}

	g := l7xGoal([]any{}, []any{})
	td := goalTestsDigest(tests)
	pin := goalSignPin(map[string]any{"goal_digest": goalGoalDigest(g), "policy_digest": "pd", "tests_digest": td, "ontology_digest": "A"}, seed)
	cur := map[string]any{"goal": g, "policy_digest": "pd", "tests": map[string]any{"tests": tests, "tests_digest": td}}
	r = goalCheckPin(pin, pins, cur)
	if r["ok"] != false || r["reason"] != "ontology changed under the pin" {
		t.Fatalf("a changed ontology must be refused: %v", r)
	}
}
