package pca

import (
	"fmt"
	"testing"
)

func TestK7xGoalRankOf(t *testing.T) {
	for _, c := range []struct {
		d    any
		want int
	}{{"allow", 0}, {"escalate", 1}, {"deny", 2}, {"other", 2}, {nil, 2}} {
		if got := goalRankOf(c.d); got != c.want {
			t.Fatalf("rank of %v = %d, want %d", c.d, got, c.want)
		}
	}
}

// Over the cell cap, each verb lists: its base case, every resource with every relation bit set, then one case per parameter
// option on the first resource with no relation bits.
func TestK7xGoalCellsOverCapLayout(t *testing.T) {
	sp := &GoalSpace{
		q:         map[string][]goalQGroup{"x": {{key: "count", vals: []float64{10}}}},
		d:         map[string][]string{},
		resources: []string{"r0", "r1", "r2"},
		rels:      []goalRelAnchor{{"rel", "anc"}},
	}
	vs := make([]string, 1500)
	for i := range vs {
		vs[i] = fmt.Sprintf("v%04d", i)
	}
	c := goalCells(sp, vs)
	if c["complete"] != false {
		t.Fatal("the grid must be over the cap")
	}
	cases := c["cases"].([]any)
	members := func(cs any) int {
		return len(anlGet(anlGet(cs, "rels").([]any)[0], "members").([]any))
	}
	first := cases[0]
	if anlGet(anlGet(first, "act"), "res") != "r0" || members(first) != 0 {
		t.Fatalf("the first case is the first resource with no relation members: %v", first)
	}
	combos := map[string]bool{}
	sawX9 := false
	for _, cs := range cases {
		act := anlGet(cs, "act")
		if anlGet(act, "verb") != "v0000" {
			continue
		}
		combos[fmt.Sprintf("%v/%d", anlGet(act, "res"), members(cs))] = true
		if pm, ok := anlGet(act, "params").(map[string]any); ok {
			if x, ok := pm["x"]; ok && goalExNum(anlGet(anlGet(x, "q"), "n")) == 9 {
				sawX9 = true
				if anlGet(act, "res") != "r0" || members(cs) != 0 {
					t.Fatalf("a parameter variation sits on the first resource with no relation members: %v", cs)
				}
			}
		}
	}
	for _, r := range []string{"r0", "r1", "r2", "\x00other-resource"} {
		for _, m := range []int{0, 1} {
			if !combos[fmt.Sprintf("%s/%d", r, m)] {
				t.Fatalf("missing case %q with %d relation members: %v", r, m, combos)
			}
		}
	}
	if !sawX9 {
		t.Fatal("no parameter variation case for x = 9")
	}
}
