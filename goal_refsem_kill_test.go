package pca

import "testing"

func killGrSet(items ...any) map[string]any { return map[string]any{"k": "set", "items": items} }
func killGrS(s string) map[string]any      { return map[string]any{"k": "s", "s": s} }

func killGrQ(unit string, n float64) map[string]any {
	return map[string]any{"k": "q", "q": map[string]any{"u": map[string]any{"k": unit}, "n": n}}
}

func TestKillGoalRefSameUnit(t *testing.T) {
	if !goalRefSameUnit(anlUndef, anlUndef) {
		t.Fatal("two undefined units are the same")
	}
	if goalRefSameUnit(anlUndef, nil) || goalRefSameUnit(nil, anlUndef) {
		t.Fatal("undefined is not null")
	}
	if goalRefSameUnit("x", map[string]any{}) || goalRefSameUnit(map[string]any{}, "x") {
		t.Fatal("a string is not an empty unit")
	}
	if goalRefSameUnit(map[string]any{"z": 1.0}, map[string]any{"z": 2.0}) {
		t.Fatal("units with unknown members compare by their JSON")
	}
	if !goalRefSameUnit(map[string]any{"z": 1.0}, map[string]any{"z": 1.0}) {
		t.Fatal("equal unknown-member units are the same")
	}
	u1 := map[string]any{"k": "n", "ccy": "usd"}
	u2 := map[string]any{"ccy": "usd", "k": "n"}
	if !goalRefSameUnit(u1, u2) {
		t.Fatal("member order must not matter")
	}
	if goalRefSameUnit(u1, map[string]any{"k": "n", "ccy": "eur"}) || goalRefSameUnit(u1, map[string]any{"k": "n"}) {
		t.Fatal("a different or missing currency differs")
	}
}

func TestKillGoalRefHasNonStringKey(t *testing.T) {
	if goalRefHas(map[string]any{"": 1.0}, 5.0) {
		t.Fatal("a non-string key is never a member")
	}
	if goalRefHas("x", "a") || !goalRefHas(map[string]any{"a": nil}, "a") {
		t.Fatal("has")
	}
}

func TestKillGoalRefValBoundAggregate(t *testing.T) {
	h := map[string]any{"aggs": map[string]any{"b1": 5.0}}
	v := goalRefVal(map[string]any{"k": "bound", "bid": "b1"}, map[string]any{}, h)
	m, ok := v.(map[string]any)
	if !ok || m["k"] != "q" || m["q"] != 5.0 {
		t.Fatalf("got %v", v)
	}
	if v := goalRefVal(map[string]any{"k": "bound", "bid": "zz"}, map[string]any{}, h); !anlIsUndef(v) {
		t.Fatalf("a missing aggregate is undefined, got %v", v)
	}
}

func TestKillGoalRefEqDifferentUnitsUnknown(t *testing.T) {
	if got := goalRefEq(killGrQ("a", 1), killGrQ("b", 1)); got != 1 {
		t.Fatalf("units differ: want 1 got %d", got)
	}
	if goalRefEq(killGrQ("a", 1), killGrQ("a", 1)) != 2 || goalRefEq(killGrQ("a", 1), killGrQ("a", 2)) != 0 {
		t.Fatal("same unit compares the numbers")
	}
}

func TestKillGoalRefNotIn(t *testing.T) {
	x := killGrS("a")
	if got := goalRefCmp("notin", x, killGrSet(killGrS("a"))); got != 0 {
		t.Fatalf("member: want 0 got %d", got)
	}
	if got := goalRefCmp("notin", x, killGrSet(killGrS("b"))); got != 2 {
		t.Fatalf("non-member: want 2 got %d", got)
	}
	if got := goalRefCmp("notin", x, killGrS("a")); got != 1 {
		t.Fatalf("not a set: want 1 got %d", got)
	}
}

func TestKillGoalRefUnknownConditionThrows(t *testing.T) {
	_, err := anlTry(func() any { return goalRefEvalC(map[string]any{"k": "zzz"}, map[string]any{}, map[string]any{}) })
	if err == nil || err.Error() != "unknown condition" {
		t.Fatalf("got %v", err)
	}
}

func TestKillGoalRefResOkRelatedWithoutMembersAndUnknownKind(t *testing.T) {
	ont := map[string]any{"rels": []any{map[string]any{"rel": "r", "anchor": "x"}}}
	s := map[string]any{"k": "related", "rel": "r", "anchor": "x"}
	if goalRefResOk(s, ont, "res") {
		t.Fatal("a relation without members contains nothing")
	}
	ont2 := map[string]any{"rels": []any{map[string]any{"rel": "r", "anchor": "x", "members": nil}}}
	if goalRefResOk(s, ont2, "res") {
		t.Fatal("null members contain nothing")
	}
	ont3 := map[string]any{"rels": []any{map[string]any{"rel": "r", "anchor": "x", "members": []any{"res"}}}}
	if !goalRefResOk(s, ont3, "res") {
		t.Fatal("a listed member is ok")
	}
	if goalRefResOk(map[string]any{"k": "zzz"}, ont, "res") {
		t.Fatal("an unknown selector kind matches nothing")
	}
}

func TestKillGoalRefInScopeUnknownKind(t *testing.T) {
	a := map[string]any{"sess": "s"}
	if goalRefInScope(map[string]any{"k": "zzz"}, a, a) {
		t.Fatal("an unknown scope kind contains nothing")
	}
}

func TestKillGoalRefInWinPeriod(t *testing.T) {
	win := func(ms float64) map[string]any { return map[string]any{"k": "period", "ms": ms, "t0": 0.0} }
	at := func(t float64) map[string]any { return map[string]any{"t": t} }
	if goalRefInWin(win(0), at(10), at(20)) {
		t.Fatal("a zero-length period contains nothing")
	}
	if !goalRefInWin(win(10), at(12), at(15)) {
		t.Fatal("same bucket")
	}
	if goalRefInWin(win(10), at(12), at(25)) {
		t.Fatal("different buckets")
	}
	if goalRefInWin(win(0.5), at(3), at(12)) {
		t.Fatal("0.5ms buckets 6 and 24 differ")
	}
	if goalRefInWin(map[string]any{"k": "zzz"}, at(1), at(1)) {
		t.Fatal("an unknown window kind contains nothing")
	}
}

func killGrGoal(maxIdle float64) map[string]any {
	return map[string]any{
		"validity":   map[string]any{"notBefore": 0.0, "notAfter": 1000.0, "maxIdle": maxIdle},
		"deleg":      map[string]any{"maxDepth": 5.0},
		"prohibits":  []any{},
		"escalateOn": []any{},
		"bounds":     []any{},
		"grants":     []any{map[string]any{"gid": "g1", "verb": "v", "res": map[string]any{"k": "any"}, "cond": map[string]any{"k": "true"}}},
	}
}

func TestKillGoalRefMaxIdleDenies(t *testing.T) {
	a := map[string]any{"t": 100.0, "depth": 0.0, "verb": "v", "res": "r1", "params": map[string]any{}}
	ont := map[string]any{"verbs": []any{}, "rels": []any{}}
	g := killGrGoal(10)
	if d := goalRefDecide(g, ont, a, map[string]any{"last": 95.0}); d != 2 {
		t.Fatalf("recent activity: want 2 got %d", d)
	}
	r := goalRefExplain(g, ont, a, map[string]any{"last": 50.0})
	if r["d"] != 0 || r["witness"] != nil {
		t.Fatalf("idle too long: %v", r)
	}
}

func TestKillGoalRefBoundSelectorKinds(t *testing.T) {
	ont := map[string]any{"verbs": []any{map[string]any{"verb": "zzz"}}}
	a := map[string]any{"verb": "zzz", "t": 1.0}
	gr := map[string]any{"gid": "g1"}
	b := map[string]any{"sel": map[string]any{"k": "gids", "gids": []any{"other"}}}
	if got := goalRefBound(b, gr, a, map[string]any{"adms": []any{}}, ont); got != -1 {
		t.Fatalf("a gids selector never selects by verb: got %d", got)
	}
}

func TestKillGoalRefPublicWrappers(t *testing.T) {
	a := map[string]any{"t": 100.0, "depth": 0.0, "verb": "v", "res": "r1", "params": map[string]any{}}
	ont := map[string]any{"verbs": []any{}, "rels": []any{}}
	h := map[string]any{}
	d, err := GoalRefDecide(killGrGoal(10), ont, a, h)
	if err != nil || d != 2 {
		t.Fatalf("decide: %d %v", d, err)
	}
	d, err = GoalRefDecide(nil, ont, a, h)
	if err == nil {
		t.Fatalf("a nil goal must error, got %d", d)
	}
	r, err := GoalRefExplain(killGrGoal(10), ont, a, h)
	if err != nil || r["d"] != 2 || r["witness"] != "g1" {
		t.Fatalf("explain: %v %v", r, err)
	}
	if _, err = GoalRefExplain(nil, ont, a, h); err == nil {
		t.Fatal("a nil goal must error")
	}
}
