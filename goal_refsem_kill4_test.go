package pca

import "testing"

func TestP6xGoalRefRelatedSkipsEntriesOfAnotherRelationOrAnchor(t *testing.T) {
	ont := map[string]any{"rels": []any{
		map[string]any{"rel": "r", "anchor": "y", "members": []any{}},
		map[string]any{"rel": "zz", "anchor": "x", "members": []any{}},
		map[string]any{"rel": "r", "anchor": "x", "members": []any{"res"}},
	}}
	s := map[string]any{"k": "related", "rel": "r", "anchor": "x"}
	if !goalRefResOk(s, ont, "res") {
		t.Fatal("only the entry with this relation and this anchor lists the members")
	}
	if goalRefResOk(s, ont, "other") {
		t.Fatal("a resource outside the members is refused")
	}
}

func TestP6xGoalRefSlidingWindowIsOneSidedAndBounded(t *testing.T) {
	win := map[string]any{"k": "sliding", "ms": 10.0}
	at := func(t float64) map[string]any { return map[string]any{"t": t} }
	if !goalRefInWin(win, at(100), at(95)) {
		t.Fatal("an earlier action inside the window counts")
	}
	if goalRefInWin(win, at(100), at(105)) {
		t.Fatal("a later action never counts")
	}
	if goalRefInWin(win, at(100), at(85)) {
		t.Fatal("an action before the window never counts")
	}
}

func TestP6xGoalRefPrincipalScope(t *testing.T) {
	sc := map[string]any{"k": "principal"}
	pr := func(s string) map[string]any { return map[string]any{"prin": s} }
	if !goalRefInScope(sc, pr("p1"), pr("p1")) {
		t.Fatal("the same principal is in scope")
	}
	if goalRefInScope(sc, pr("p1"), pr("p2")) {
		t.Fatal("another principal is out of scope")
	}
}

func TestP6xGoalRefFsumConcatenatesWhatIsNotANumber(t *testing.T) {
	if got := goalRefFsum([]any{1.0, "a", 2.0}); got != "1a2" {
		t.Fatalf("got %v", got)
	}
	if got := goalRefFsum([]any{1.5, 2.0}); got != 3.5 {
		t.Fatalf("got %v", got)
	}
}

func TestP6xGoalRefExplainWithoutProhibitionsReportsNoneApply(t *testing.T) {
	a := map[string]any{"t": 100.0, "depth": 0.0, "verb": "v", "res": "r1", "params": map[string]any{}}
	ont := map[string]any{"verbs": []any{}, "rels": []any{}}
	r := goalRefExplain(killGrGoal(0), ont, a, map[string]any{})
	if r["prohibit"] != 2 || r["d"] != 2 || r["witness"] != "g1" {
		t.Fatalf("%v", r)
	}
}
