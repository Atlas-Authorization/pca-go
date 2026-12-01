package pca

import "testing"

func TestK12xOmegaJsRoundHalfUp(t *testing.T) {
	if ixJsRound(2.4) != 2 || ixJsRound(2.5) != 3 || ixJsRound(-2.5) != -2 {
		t.Fatalf("round: %v %v %v", ixJsRound(2.4), ixJsRound(2.5), ixJsRound(-2.5))
	}
}

func TestK12xOmegaCatCellOfEqualPrefixesKeepFirst(t *testing.T) {
	d := ixKillCat(map[string]any{"kind": "prefix", "value": "ab"}, map[string]any{"kind": "prefix", "value": "ab"})
	if got := ixCatCellOf(d, "abc"); got != 0 {
		t.Fatalf("equal-length prefixes: the first one wins, got %d", got)
	}
}

func TestK12xOmegaQuantileExactWalkAtSpanBoundary(t *testing.T) {
	// 4096 values still take the exact walk (the 4097-value cell takes the continuous inverse, which gives 3)
	if got := ixQuantileValue(ixKillNum(0, 4095, "loguniform"), 1.5); got != 2 {
		t.Fatalf("4096-value cell: %v", got)
	}
}

func TestK12xOmegaHarmonicOfOne(t *testing.T) {
	if ixHarmonic(1) != 1 || ixHarmonic(0) != 0 {
		t.Fatalf("harmonic: %v %v", ixHarmonic(1), ixHarmonic(0))
	}
}

func k12xDeriveOpts(where []any, extra map[string]any) map[string]any {
	pol := map[string]any{"predicates": []any{map[string]any{"verb": "x.y", "resource": "*", "where": where}}, "caveats": []any{}}
	o := map[string]any{"policies": []any{pol}}
	for k, v := range extra {
		o[k] = v
	}
	return o
}

func TestK12xOmegaDerivedDomainWithoutHi(t *testing.T) {
	where := []any{map[string]any{"field": "action.params.n", "op": "lte", "value": 20.0}}
	omega := ixDeriveOmega(k12xDeriveOpts(where, map[string]any{"domains": map[string]any{"action.params.n": map[string]any{"lo": 0.0}}}))
	d := omega["verbs"].([]any)[0].(map[string]any)["dims"].([]any)[0].(map[string]any)
	if d["lo"] != 0.0 || d["hi"] != 40.0 {
		t.Fatalf("a domain without hi derives hi from the cuts: %v", d)
	}
}

func TestK12xOmegaSlotConstraintLiterals(t *testing.T) {
	slots := map[string]any{"constraints": []any{map[string]any{"verb": "x.y", "path": "p.q", "oneOf": []any{"a"}, "noneOf": []any{"b"}, "prefixOneOf": []any{"c"}}}}
	omega := ixDeriveOmega(k12xDeriveOpts([]any{}, map[string]any{"slots": slots}))
	d := omega["verbs"].([]any)[0].(map[string]any)["dims"].([]any)[0].(map[string]any)
	vals := d["values"].([]any)
	want := []map[string]any{{"kind": "exact", "value": "a"}, {"kind": "exact", "value": "b"}, {"kind": "prefix", "value": "c"}, {"kind": "other", "value": ixOther}}
	if d["kind"] != "cat" || len(vals) != len(want) {
		t.Fatalf("slot literals: %v", d)
	}
	for i, w := range want {
		g := vals[i].(map[string]any)
		if g["kind"] != w["kind"] || g["value"] != w["value"] {
			t.Fatalf("value %d: %v", i, g)
		}
	}
}

func TestK12xOmegaDimCellsInKindMismatch(t *testing.T) {
	rd := map[string]any{"kind": "cat", "values": []any{}, "cells": []any{}}
	ixKillThrows(t, "region: p is numeric in the space but categorical in the region", func() { ixDimCellsIn(ixKillNum(0, 10, "uniform"), rd, "inner") })
}
