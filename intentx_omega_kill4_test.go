package pca

import (
	"math"
	"testing"
)

func p5xIdentityHarm() *ixHarm {
	return &ixHarm{dim: func(_ map[string]any, x any) float64 { return x.(float64) }}
}

func TestP5xOmegaNumCellsSkipsOutOfRangeCutAndKeepsGoing(t *testing.T) {
	cells := ixNumCells(ixKillNum(0, 10, "uniform", -5, 5))
	if len(cells) != 3 || cells[0] != (ixCell{0, 4}) || cells[1] != (ixCell{5, 5}) || cells[2] != (ixCell{6, 10}) {
		t.Fatalf("%v", cells)
	}
}

func TestP5xOmegaIdxRefusesNegativeInfinity(t *testing.T) {
	ixKillThrows(t, "bad index", func() { ixIdx(math.Inf(-1)) })
}

func TestP5xOmegaCatCellOfWithoutAnOtherCellIsMinusOne(t *testing.T) {
	d := ixKillCat(map[string]any{"kind": "exact", "value": "a"})
	if got := ixCatCellOf(d, "zzz"); got != -1 {
		t.Fatalf("%d", got)
	}
}

func TestP5xOmegaCellRepMissingIndex(t *testing.T) {
	vs := map[string]any{"verb": "v", "weight": 1.0, "dims": []any{ixKillNum(0, 10, "uniform")}}
	ixKillThrows(t, "cell index missing", func() { ixCellRep(vs, []any{}) })
}

func TestP5xOmegaCellStatsMissingIndex(t *testing.T) {
	vs := map[string]any{"verb": "v", "weight": 1.0, "dims": []any{ixKillNum(0, 10, "uniform")}}
	ixKillThrows(t, "cell index missing", func() { ixCellStats(vs, []any{}, ixDefaultHarm) })
}

func TestP5xOmegaIntervalMoments(t *testing.T) {
	d := ixKillNum(0, 10, "uniform")
	if got := ixIntervalFirstMoment(d, 5, 2); got != 0 {
		t.Fatalf("an empty interval has no moment: %v", got)
	}
	if got := ixIntervalMeanX(d, 3, 5, 6); got != 0 {
		t.Fatalf("no weight from the cell start: %v", got)
	}
}

func TestP5xOmegaIntervalHarmPaths(t *testing.T) {
	h := p5xIdentityHarm()
	uni := func(hi float64) map[string]any { return ixKillNum(0, hi, "uniform") }
	if got := ixIntervalHarm(uni(4095), 0, 4095, h); got != 2047.5 {
		t.Fatalf("4096 points are summed exactly: %v", got)
	}
	if got := ixIntervalHarm(uni(2047), 0, 2047, h); got != 1023.5 {
		t.Fatalf("2048 points are summed exactly: %v", got)
	}
	// 4097 points use the 1024-piece midpoint rule: 1023 pieces of 4 points round their midpoint up by half a point
	if got := ixIntervalHarm(uni(4096), 0, 4096, h); math.Abs(got-(2048+2046.0/4097.0)) > 1e-9 {
		t.Fatalf("4097 points: %v", got)
	}
	if got := ixIntervalHarm(uni(8191), 0, 8191, h); got != 4096 {
		t.Fatalf("8192 points in 1024 pieces of 8: %v", got)
	}
	// a weight below 1 is still a weighted mean of the points
	lg := ixKillNum(0, 10, "loguniform")
	want := (3.0/4 + 4.0/5 + 5.0/6) / (1.0/4 + 1.0/5 + 1.0/6)
	if got := ixIntervalHarm(lg, 3, 5, h); math.Abs(got-want) > 1e-12 {
		t.Fatalf("%v want %v", got, want)
	}
	// an empty interval is the harm at its start
	if got := ixIntervalHarm(uni(10), 5, 2, h); got != 5 {
		t.Fatalf("%v", got)
	}
}

func TestP5xOmegaHarmonicSwitchesToTheAsymptoticSeries(t *testing.T) {
	s := 0.0
	for k := 4096; k > 0; k-- {
		s += 1 / float64(k)
	}
	if got := ixHarmonic(4096); got != s {
		t.Fatalf("4096 is summed exactly: %v want %v", got, s)
	}
	// a fractional argument above the span is not truncated to an integer sum
	if got := ixHarmonic(4097.5); math.Abs(got-(math.Log(4097.5)+ixEulerGamma+1/(2*4097.5))) > 1e-9 {
		t.Fatalf("%v", got)
	}
}

func TestP5xOmegaAddNumNormalisesNegativeZero(t *testing.T) {
	f := &ixFieldLits{map[float64]bool{}, map[string]bool{}, map[string]bool{}}
	ixAddNum(f, math.Copysign(0, -1))
	if len(f.nums) != 1 {
		t.Fatalf("%v", f.nums)
	}
	for k := range f.nums {
		if math.Signbit(k) {
			t.Fatal("a cut is never negative zero")
		}
	}
}

func TestP5xOmegaCollectCondLiterals(t *testing.T) {
	m := map[string]*ixFieldLits{}
	approx := map[string]bool{}
	ixCollectCond(map[string]any{"field": "f", "op": "exists", "value": "x"}, m, approx)
	if f := m["f"]; f == nil || len(f.exacts) != 0 || len(f.prefixes) != 0 {
		t.Fatalf("exists ignores its value: %+v", f)
	}
	ixCollectCond(map[string]any{"field": "g", "op": "prefix", "value": "ab"}, m, approx)
	if f := m["g"]; f == nil || !f.prefixes["ab"] || len(f.exacts) != 0 {
		t.Fatalf("%+v", f)
	}
}

func TestP5xOmegaVerbsOfSkipsNonStrings(t *testing.T) {
	w, vs := ixVerbsOf(map[string]any{"verb": []any{"a", 5.0, "b"}})
	if w || len(vs) != 2 || vs[0] != "a" || vs[1] != "b" {
		t.Fatalf("%v %v", w, vs)
	}
}

func TestP5xOmegaDeriveRefusesNonListPolicies(t *testing.T) {
	ixKillThrows(t, "policies is not iterable", func() { ixDeriveOmega(map[string]any{}) })
}

func TestP5xOmegaDeriveExtraVerbs(t *testing.T) {
	omega := ixDeriveOmega(map[string]any{"policies": []any{}, "extraVerbs": []any{"a.b"}})
	verbs := omega["verbs"].([]any)
	if len(verbs) != 1 || verbs[0].(map[string]any)["verb"] != "a.b" {
		t.Fatalf("%v", verbs)
	}
}

func p5xDeriveDim(where []any, domain map[string]any) map[string]any {
	omega := ixDeriveOmega(k12xDeriveOpts(where, map[string]any{"domains": map[string]any{"action.params.n": domain}}))
	return omega["verbs"].([]any)[0].(map[string]any)["dims"].([]any)[0].(map[string]any)
}

func TestP5xOmegaDeriveDomainWithoutLo(t *testing.T) {
	where := []any{map[string]any{"field": "action.params.n", "op": "lte", "value": -3.0}}
	d := p5xDeriveDim(where, map[string]any{"hi": 50.0})
	if d["lo"] != -4.0 || d["hi"] != 50.0 || d["dist"] != "uniform" {
		t.Fatalf("%v", d)
	}
}

func TestP5xOmegaDeriveKeepsCutsOnTheDomainEdges(t *testing.T) {
	where := []any{
		map[string]any{"field": "action.params.n", "op": "gte", "value": 0.0},
		map[string]any{"field": "action.params.n", "op": "lte", "value": 20.0},
	}
	d := p5xDeriveDim(where, map[string]any{"lo": 0.0, "hi": 20.0})
	cuts := d["cuts"].([]any)
	if len(cuts) != 2 || cuts[0] != 0.0 || cuts[1] != 20.0 {
		t.Fatalf("%v", cuts)
	}
}

func TestP5xOmegaValueInRegionDimCellsMustBeIntegerCellNumbers(t *testing.T) {
	values := []any{map[string]any{"kind": "exact", "value": "a"}, map[string]any{"kind": "other", "value": ixOther}}
	rd := func(cell any) map[string]any {
		return map[string]any{"kind": "cat", "values": values, "cells": []any{cell}}
	}
	if !ixValueInRegionDim("p", rd(0.0), "a") {
		t.Fatal("cell 0 holds a")
	}
	if ixValueInRegionDim("p", rd(1.0), "a") {
		t.Fatal("cell 1 does not hold a")
	}
	if ixValueInRegionDim("p", rd("x"), "a") {
		t.Fatal("a non-number cell holds nothing")
	}
	if ixValueInRegionDim("p", rd(0.5), "a") {
		t.Fatal("a fractional cell holds nothing")
	}
}
