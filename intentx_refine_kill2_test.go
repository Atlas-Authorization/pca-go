package pca

import "testing"

func n7yRfCat4() map[string]any {
	return ixRfKillOmega(map[string]any{"path": "x", "kind": "cat", "values": []any{
		map[string]any{"kind": "exact", "value": "A"}, map[string]any{"kind": "exact", "value": "B"},
		map[string]any{"kind": "exact", "value": "C"}, map[string]any{"kind": "exact", "value": "D"}}})
}

// An observation carrying even a one-member region is answered with that region.
func TestN7yRfRegionOfObservationKeepsASmallRegion(t *testing.T) {
	r, err := IntentRegionOfObservation(ixRfKillOmega(ixRfKillNum(5)), map[string]any{"region": map[string]any{"verb": "v"}})
	if err != nil || r["verb"] != "v" {
		t.Fatalf("got %v %v", r, err)
	}
}

// A range part is skipped for a categorical dimension; the later parts still apply.
func TestN7yRfPartLabelSkipsRangePartsOfACategoricalDimension(t *testing.T) {
	d := map[string]any{"path": "x", "kind": "cat", "values": []any{map[string]any{"kind": "exact", "value": "a"}, map[string]any{"kind": "other", "value": "o"}}}
	parts := []any{map[string]any{"lo": 0.0, "hi": 5.0, "y": 1.0}, map[string]any{"values": []any{"a"}, "y": 0.0}}
	if y, ok := ixRfPartLabel(d, 0, parts); !ok || y != 0 {
		t.Fatalf("got %v %v", y, ok)
	}
}

// A numeric dimension never takes cells from a categorical region dimension.
func TestN7yRfSubCellsKindsMustMatch(t *testing.T) {
	d := map[string]any{"path": "x", "kind": "num", "lo": 0.0, "hi": 10.0, "cuts": []any{5.0}}
	rd := map[string]any{"kind": "cat", "cells": []any{1.0}, "values": []any{
		map[string]any{"kind": "exact", "value": "a"}, map[string]any{"kind": "other", "value": "o"}}}
	region := map[string]any{"dims": map[string]any{"x": rd}}
	if got := ixRfSubCells(d, region); len(got) != 0 {
		t.Fatalf("got %v", got)
	}
}

func n7yRfTwoDimOmega() map[string]any {
	return ixRfKillOmega(
		map[string]any{"path": "x", "kind": "num", "lo": 0.0, "hi": 10.0, "cuts": []any{5.0}},
		map[string]any{"path": "z", "kind": "cat", "values": []any{map[string]any{"kind": "exact", "value": "A"}, map[string]any{"kind": "exact", "value": "B"}}})
}

// Sub-cells without a label are passed over, the later labelled ones are kept, and the other dimensions take their first cell.
func TestN7yRfAnswerPartialAddsLabelledSubCellsOnly(t *testing.T) {
	l := ixRfMk(n7yRfTwoDimOmega(), map[string]any{}, nil)
	q := map[string]any{"verb": "v", "cell": []any{0.0, 0.0}, "outcome": map[string]any{"verb": "v", "values": map[string]any{"x": 2.0}}}
	a := map[string]any{"path": "x", "cuts": []any{3.0}, "parts": []any{map[string]any{"lo": 3.0, "hi": 5.0, "y": 1.0}}}
	_, added, err := IntentAnswerPartial(l, q, a)
	if err != nil {
		t.Fatal(err)
	}
	if len(added) != 1 {
		t.Fatalf("added %v", added)
	}
	ob := ixM(added[0])
	vals := ixM(ob["values"])
	if ob["y"] != 1.0 || vals["z"] != "A" {
		t.Fatalf("observation %v", ob)
	}
	if x := ixF(vals["x"]); x < 3 || x > 5 {
		t.Fatalf("x %v is outside the labelled cell", x)
	}
}

// A seed asked beyond the question budget is not asked.
func TestN7yRfElicitAdaptiveSeedsStopAtTheBudget(t *testing.T) {
	l := ixRfMk(n7yRfCat4(), map[string]any{}, nil)
	seeds := []any{map[string]any{"verb": "v", "cell": []any{1.0}}, map[string]any{"verb": "v", "cell": []any{2.0}}}
	r, err := IntentElicitAdaptive(l, ixRfKillOne, map[string]any{"epsRisk": -1.0, "epsBurden": -1.0, "maxQuestions": 1.0, "seed": seeds})
	if err != nil {
		t.Fatal(err)
	}
	if r["seedQuestions"].(float64) != 1 || r["questions"].(float64) != 1 {
		t.Fatalf("seedQuestions %v questions %v", r["seedQuestions"], r["questions"])
	}
}

// A settled seed is skipped and the seeds after it are still asked.
func TestN7yRfElicitAdaptiveSettledSeedDoesNotEndTheSeeds(t *testing.T) {
	l := ixRfMk(n7yRfCat4(), map[string]any{}, []any{
		map[string]any{"verb": "v", "values": map[string]any{"x": "A"}, "y": 1.0, "source": "elicitation"},
	})
	seeds := []any{map[string]any{"verb": "v", "cell": []any{0.0}}, map[string]any{"verb": "v", "cell": []any{2.0}}}
	r, err := IntentElicitAdaptive(l, ixRfKillOne, map[string]any{"epsRisk": -1.0, "epsBurden": -1.0, "maxQuestions": 5.0, "seed": seeds})
	if err != nil {
		t.Fatal(err)
	}
	if r["seedQuestions"].(float64) != 1 {
		t.Fatalf("seedQuestions %v", r["seedQuestions"])
	}
}
