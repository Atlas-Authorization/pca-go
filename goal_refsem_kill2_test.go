package pca

import "testing"

func TestN6yGoalRefCmpLtAndTrue(t *testing.T) {
	if got := goalRefCmp("lt", killGrQ("a", 1), killGrQ("a", 2)); got != 2 {
		t.Fatalf("1 < 2: want 2 got %d", got)
	}
	if got := goalRefCmp("lt", killGrQ("a", 2), killGrQ("a", 1)); got != 0 {
		t.Fatalf("2 < 1: want 0 got %d", got)
	}
	if got := goalRefEvalC(map[string]any{"k": "true"}, map[string]any{}, map[string]any{}); got != 2 {
		t.Fatalf("true condition: want 2 got %d", got)
	}
}

// The first relation entry that matches the selector decides the members; a later duplicate does not override it.
func TestN6yGoalRefResOkRelatedFirstMatchWins(t *testing.T) {
	ont := map[string]any{"rels": []any{
		map[string]any{"rel": "r", "anchor": "x", "members": []any{"res"}},
		map[string]any{"rel": "r", "anchor": "x", "members": []any{}},
	}}
	s := map[string]any{"k": "related", "rel": "r", "anchor": "x"}
	if !goalRefResOk(s, ont, "res") {
		t.Fatal("the first matching relation lists res")
	}
}

func TestN6yGoalRefInScopeFleet(t *testing.T) {
	sc := map[string]any{"k": "fleet", "agents": []any{"a1", "a2"}}
	ag := func(s string) map[string]any { return map[string]any{"agent": s} }
	if !goalRefInScope(sc, ag("a1"), ag("a2")) {
		t.Fatal("both agents in the fleet")
	}
	if goalRefInScope(sc, ag("zz"), ag("a2")) || goalRefInScope(sc, ag("a1"), ag("zz")) {
		t.Fatal("an agent outside the fleet is out of scope")
	}
}

// A period of exactly 1 ms is a real period (only <= 0 is refused).
func TestN6yGoalRefInWinPeriodOneMs(t *testing.T) {
	win := map[string]any{"k": "period", "ms": 1.0, "t0": 0.0}
	at := func(t float64) map[string]any { return map[string]any{"t": t} }
	if !goalRefInWin(win, at(3.2), at(3.7)) {
		t.Fatal("same 1 ms bucket")
	}
	if goalRefInWin(win, at(3.2), at(4.1)) {
		t.Fatal("different 1 ms buckets")
	}
}

// A maxIdle of exactly 1 is active: a longer idle gap denies.
func TestN6yGoalRefMaxIdleOfOne(t *testing.T) {
	a := map[string]any{"t": 100.0, "depth": 0.0, "verb": "v", "res": "r1", "params": map[string]any{}}
	ont := map[string]any{"verbs": []any{}, "rels": []any{}}
	if d := goalRefDecide(killGrGoal(1), ont, a, map[string]any{"last": 50.0}); d != 0 {
		t.Fatalf("idle 50 > maxIdle 1: want 0 got %d", d)
	}
}

// A distinct-count bound over an action without the keyed parameter is unknown, so it escalates.
func TestN6yGoalRefBoundDistinctMissingKeyEscalates(t *testing.T) {
	b := map[string]any{
		"sel": map[string]any{"k": "gids", "gids": []any{"g1"}}, "scope": map[string]any{"k": "session"},
		"window": map[string]any{"k": "task"}, "agg": "distinct", "key": "k1", "cap": map[string]any{"n": 5.0},
	}
	a := map[string]any{"verb": "v", "t": 1.0, "params": map[string]any{}}
	got := goalRefBound(b, map[string]any{"gid": "g1"}, a, map[string]any{"adms": []any{}}, map[string]any{})
	if got != 1 {
		t.Fatalf("missing key: want 1 (escalate) got %d", got)
	}
}
