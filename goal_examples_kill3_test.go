package pca

import (
	"fmt"
	"testing"
)

// An unknown prohibition (its condition cannot be decided) leaves the meet at 1, which still counts as prohibited.
func TestN6vGoalDecideCaseUnknownProhibition(t *testing.T) {
	g := l7xGoal([]any{l7xGrant("g", "v", map[string]any{"k": "true"})}, []any{})
	mk := func(cond map[string]any) any {
		return map[string]any{"pid": "p1", "target": map[string]any{"k": "verb", "verb": "v"}, "res": map[string]any{"k": "any"}, "cond": cond}
	}
	ont := map[string]any{"verbs": []any{}, "rels": []any{}}
	c := map[string]any{"act": goalMkAct("v", "r", nil, nil)}
	g["prohibits"] = []any{mk(l7xCmp("eq", l7xParam("missing"), l7xLit(l7xCnt(1))))}
	if v := goalDecideCase(g, ont, c); v["prohibited"] != true {
		t.Errorf("an unknown prohibition: %v", v)
	}
	g["prohibits"] = []any{mk(map[string]any{"k": "true"})}
	if v := goalDecideCase(g, ont, c); v["prohibited"] != true {
		t.Errorf("a firing prohibition: %v", v)
	}
	g["prohibits"] = []any{mk(map[string]any{"k": "not", "c": map[string]any{"k": "true"}})}
	if v := goalDecideCase(g, ont, c); v["prohibited"] != false {
		t.Errorf("a prohibition that does not apply: %v", v)
	}
}

// The related-resource list comes out of a map, so only the sort puts it in order. With 24 distinct entries an unsorted
// map walk is in order with probability 1/24!, below 1e-23, so this cannot fail on the real code and cannot pass by chance without the sort.
func TestN6vGoalBuildSpaceSortsRels(t *testing.T) {
	var grants []any
	for i := 0; i < 24; i++ {
		res := map[string]any{"k": "related", "rel": fmt.Sprintf("r%02d", i), "anchor": "a"}
		grants = append(grants, map[string]any{"gid": fmt.Sprintf("g%02d", i), "verb": "v", "res": res, "cond": map[string]any{"k": "true"}})
	}
	sp := goalBuildSpace([]any{l7xGoal(grants, []any{})}, nil)
	if len(sp.rels) != 24 {
		t.Fatalf("%d rels", len(sp.rels))
	}
	for i, r := range sp.rels {
		if want := fmt.Sprintf("r%02d", i); r.rel != want {
			t.Fatalf("rels[%d] = %q, want %q", i, r.rel, want)
		}
	}
}
