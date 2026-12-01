package pca

import (
	"fmt"
	"testing"
)

func TestN6wGoalClassifyLiteral(t *testing.T) {
	qlit := map[string]any{"k": "q", "q": map[string]any{"u": map[string]any{"k": "count"}, "n": goalNum(3)}}
	dlit := map[string]any{"k": "s", "s": "a"}
	empty := &GoalSpace{q: map[string][]goalQGroup{}, d: map[string][]string{}}
	grouped := &GoalSpace{q: map[string][]goalQGroup{"p": {{key: "count", vals: []float64{1}}}}, d: map[string][]string{}}
	if got := goalExClassifyLit(empty, "p", map[string]any{"k": "set"}); got != "missing" {
		t.Errorf("a set literal: %q", got)
	}
	if got := goalExClassifyLit(empty, "p", qlit); got != "any" {
		t.Errorf("a quantity in a space that knows nothing of the parameter: %q", got)
	}
	if got := goalExClassifyLit(empty, "p", dlit); got != "any" {
		t.Errorf("a name in a space that knows nothing of the parameter: %q", got)
	}
	if got := goalExClassifyLit(grouped, "p", dlit); got != "unit" {
		t.Errorf("a name where only quantities are known: %q", got)
	}
}

func TestN6wGoalReviewSetRefusesUnknownKind(t *testing.T) {
	ex := func(id, kind string) any { return map[string]any{"id": id, "kind": kind, "decision": "deny"} }
	if !l7xPanics(func() { goalReviewSet([]any{ex("a", "bogus"), ex("b", "member")}, 10) }) {
		t.Error("an unknown kind on the first example")
	}
	if !l7xPanics(func() { goalReviewSet([]any{ex("a", "member"), ex("b", "bogus")}, 10) }) {
		t.Error("an unknown kind on the second example")
	}
}

func TestN6wGoalReviewSetNegativeCap(t *testing.T) {
	ex := func(id string) any { return map[string]any{"id": id, "kind": "member", "decision": "deny"} }
	xs := []any{ex("a"), ex("b"), ex("c")}
	if got := goalReviewSet(xs, -1); len(got) != 2 {
		t.Errorf("a cap of -1 drops the last example: %d", len(got))
	}
	if got := goalReviewSet(xs, -10); len(got) != 0 {
		t.Errorf("a cap below -len keeps none: %d", len(got))
	}
}

func TestN6wGoalParamOptionsDeduplicate(t *testing.T) {
	sp := &GoalSpace{q: map[string][]goalQGroup{"x": {{key: "count", vals: []float64{10, 11}}}}, d: map[string][]string{}}
	if got := goalExParamOptions(sp, "x"); len(got) != 5 { // absent, 9, 10, 11, 12
		t.Errorf("%d options", len(got))
	}
}

func TestN6wGoalBuildSpaceIgnoresOtherLiterals(t *testing.T) {
	cond := l7xCmp("eq", l7xParam("y"), l7xLit(map[string]any{"k": "bool", "b": true}))
	sp := goalBuildSpace([]any{l7xGoal([]any{l7xGrant("g", "v", cond)}, []any{})}, nil)
	if _, has := sp.d["y"]; has {
		t.Errorf("a literal that is neither a quantity, a set nor a name makes no name option: %v", sp.d)
	}
}

func TestN6wGoalWalkCondSkipsNonLiteralComparisons(t *testing.T) {
	calls := 0
	f := func(string, any) { calls++ }
	q := l7xLit(l7xCnt(5))
	goalExWalkCond(l7xCmp("eq", q, q), f)
	goalExWalkCond(l7xCmp("eq", l7xParam("a"), l7xParam("b")), f)
	if calls != 0 {
		t.Errorf("%d calls", calls)
	}
}

// With too many cells to list, the base case takes the middle option of each parameter, or the last when there are fewer.
func TestN6wGoalCellsBaseChoice(t *testing.T) {
	sp := &GoalSpace{
		q: map[string][]goalQGroup{"x": {{key: "count", vals: []float64{10}}}},
		d: map[string][]string{"y": {}},
	}
	vs := make([]string, 80)
	for i := range vs {
		vs[i] = fmt.Sprintf("v%d", i)
		sp.resources = append(sp.resources, fmt.Sprintf("r%d", i))
	}
	c := goalCells(sp, vs)
	if c["complete"] != false {
		t.Fatal("the grid must be over the cap")
	}
	first := c["cases"].([]any)[0]
	params := anlGet(anlGet(first, "act"), "params")
	x := anlGet(anlGet(params, "x"), "q")
	if goalExNum(anlGet(x, "n")) != 10 {
		t.Errorf("x takes the middle option: %v", x)
	}
	if got := anlGet(anlGet(params, "y"), "s"); got != goalExOther {
		t.Errorf("y takes its last option: %v", got)
	}
}
