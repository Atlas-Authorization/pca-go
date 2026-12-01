package pca

import (
	"strconv"
	"testing"
)

func TestN6zOmegaDecodeCellZeroCountDim(t *testing.T) {
	vs := map[string]any{"verb": "v", "weight": 1.0, "dims": []any{ixKillCat()}}
	ixKillThrows(t, "division by zero", func() { ixDecodeCell(vs, 0) })
}

func TestN6zOmegaCatCellOfFallbacks(t *testing.T) {
	// no exact and no prefix match: the other cell, not cell 0
	d := ixKillCat(map[string]any{"kind": "exact", "value": "a"}, map[string]any{"kind": "other", "value": ixOther})
	if got := ixCatCellOf(d, "zzz"); got != 1 {
		t.Fatalf("other cell: %d", got)
	}
	// an empty prefix matches everything
	d = ixKillCat(map[string]any{"kind": "exact", "value": "a"}, map[string]any{"kind": "prefix", "value": ""})
	if got := ixCatCellOf(d, "q"); got != 1 {
		t.Fatalf("empty prefix: %d", got)
	}
}

func TestN6zOmegaCatRepSearchBound(t *testing.T) {
	vals := []map[string]any{}
	for k := 0; k < 64; k++ {
		s := "other"
		if k != 0 {
			s += strconv.Itoa(k)
		}
		vals = append(vals, map[string]any{"kind": "exact", "value": s})
	}
	vals = append(vals, map[string]any{"kind": "other", "value": ixOther})
	d := ixKillCat(vals...)
	// the 64 probes other, other1 .. other63 all hit exact cells: the search gives up and returns the base
	if got := ixCatRep(d, 64); got != "other" {
		t.Fatalf("the search stops after 64 probes: %q", got)
	}
}

func TestN6zOmegaHarmMaxCategoricalUsesValues(t *testing.T) {
	omega := map[string]any{"verbs": []any{map[string]any{"verb": "v", "reversibility": "reversible", "dims": []any{
		ixKillCat(map[string]any{"kind": "exact", "value": "a"}, map[string]any{"kind": "exact", "value": "b"}),
	}}}}
	h := &ixHarm{
		verb: func(map[string]any) float64 { return 1 },
		dim: func(d map[string]any, x any) float64 {
			if s, ok := x.(string); ok && s == "b" {
				return 5
			}
			return 2
		},
	}
	if got := ixHarmMax(omega, h); got != 5 {
		t.Fatalf("a categorical dimension takes the worst of its representatives: %v", got)
	}
}

func TestN6zOmegaIntervalWeightEmptyInterval(t *testing.T) {
	if got := ixIntervalWeight(ixKillNum(0, 10, "uniform"), 5, 2); got != 0 {
		t.Fatalf("an empty interval weighs nothing: %v", got)
	}
}

func TestN6zOmegaQuantileExactWalkBounds(t *testing.T) {
	// a 4096-value cell still takes the exact walk (the boundary of the continuous inverse is above it)
	if got := ixQuantileValue(ixKillNum(0, 4095, "loguniform"), 0.8); got != 0 {
		t.Fatalf("4096-value cell: %v", got)
	}
	// the cumulative weight of value 0 is exactly 1: a target of 1 belongs to value 1
	if got := ixQuantileValue(ixKillNum(0, 100, "loguniform"), 1.0); got != 1 {
		t.Fatalf("target on a value boundary: %v", got)
	}
}

func TestN6zOmegaSampleOutcomeVerbBoundary(t *testing.T) {
	omega := map[string]any{"verbs": []any{
		map[string]any{"verb": "v1", "weight": 0.5, "dims": []any{}},
		map[string]any{"verb": "v2", "weight": 0.5, "dims": []any{}},
	}}
	_, o := ixSampleOutcome(omega, func() float64 { return 0.5 })
	if o["verb"] != "v2" {
		t.Fatalf("a draw equal to the first weight belongs to the next verb: %v", o["verb"])
	}
}

func TestN6zOmegaAddResourceRecords(t *testing.T) {
	m := map[string]*ixFieldLits{}
	approx := map[string]bool{}
	ixAddResource("re:^x", m, approx)
	if !approx["re: resource matcher"] {
		t.Fatalf("a regex resource is approximated: %v", approx)
	}
	ixAddResource("abc*", m, approx)
	ixAddResource("exact", m, approx)
	f := m["action.resource"]
	if f == nil || !f.prefixes["abc"] || !f.exacts["exact"] {
		t.Fatalf("resource literals: %+v", f)
	}
}

func TestN6zOmegaCollectCondIgnoresNonLiteral(t *testing.T) {
	m := map[string]*ixFieldLits{}
	ixCollectCond(map[string]any{"field": "f", "op": "eq", "value": true}, m, map[string]bool{})
	ixCollectCond(map[string]any{"field": "f", "op": "prefix", "value": true}, m, map[string]bool{})
	f := m["f"]
	if f == nil || len(f.exacts) != 0 || len(f.prefixes) != 0 || len(f.nums) != 0 {
		t.Fatalf("a boolean literal is neither a string nor a number: %+v", f)
	}
}

func TestN6zOmegaCatalogAllGiven(t *testing.T) {
	got := ixCatalogAll(map[string]any{"x.y": map[string]any{"verb": "x.y"}})
	if len(got) != 1 || got[0]["verb"] != "x.y" {
		t.Fatalf("a catalog map is used as given: %v", got)
	}
	got = ixCatalogAll([]any{map[string]any{"verb": "a.b"}, map[string]any{"verb": "c.d"}})
	if len(got) != 2 || got[0]["verb"] != "a.b" || got[1]["verb"] != "c.d" {
		t.Fatalf("a catalog list is used as given: %v", got)
	}
}

func TestN6zOmegaSetPathKeepsSiblings(t *testing.T) {
	root := map[string]any{}
	ixSetPath(root, []string{"a", "b"}, 1)
	ixSetPath(root, []string{"a", "c"}, 2)
	a, _ := root["a"].(map[string]any)
	if a["b"] != 1 || a["c"] != 2 {
		t.Fatalf("an existing subtree is extended, not replaced: %v", root)
	}
}

func TestN6zOmegaRegionCellsEmptyDimension(t *testing.T) {
	vs := map[string]any{"verb": "v", "weight": 1.0, "dims": []any{ixKillNum(0, 10, "uniform")}}
	r := map[string]any{"verb": "v", "dims": map[string]any{"p": map[string]any{"kind": "num", "lo": 1000.0, "hi": 2000.0}}}
	got := ixRegionCells(vs, r, "inner")
	if got == nil || len(got) != 0 {
		t.Fatalf("a region that covers no cell is an empty, non-nil list: %#v", got)
	}
}
