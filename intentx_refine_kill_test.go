package pca

import (
	"fmt"
	"strings"
	"testing"
)

func ixRfKillNum(cut float64) map[string]any {
	return map[string]any{"path": "x", "kind": "num", "lo": 0.0, "hi": 10.0, "cuts": []any{cut}}
}

func ixRfKillOmega(dims ...any) map[string]any {
	return map[string]any{"verbs": []any{map[string]any{"verb": "v", "weight": 1.0, "dims": dims}}}
}

func ixRfKillCuts(t *testing.T, omega map[string]any, i int) float64 {
	t.Helper()
	dims := ixL(ixM(ixL(omega["verbs"])[0])["dims"])
	cuts := ixL(ixM(dims[i])["cuts"])
	if len(cuts) != 1 {
		t.Fatalf("dim %d cuts %v", i, cuts)
	}
	return cuts[0].(float64)
}

func TestIxRfRefineOmegaUnknownVerb(t *testing.T) {
	_, err := IntentRefineOmega(ixRfKillOmega(ixRfKillNum(1)), map[string]any{"verb": "zz", "path": "x"})
	if err == nil || !strings.Contains(err.Error(), "refineOmega: no verb zz in") {
		t.Fatalf("got %v", err)
	}
}

// With two dimensions on one path, the first one is refined and a stable sort keeps their order.
func TestIxRfRefineOmegaDuplicatePaths(t *testing.T) {
	d1 := map[string]any{"path": "x", "kind": "num", "lo": 0.0, "hi": 10.0, "cuts": []any{}}
	d2 := map[string]any{"path": "x", "kind": "num", "lo": 0.0, "hi": 10.0, "cuts": []any{}}
	out, err := IntentRefineOmega(ixRfKillOmega(d1, d2), map[string]any{"verb": "v", "path": "x", "cuts": []any{5.0}})
	if err != nil {
		t.Fatal(err)
	}
	dims := ixL(ixM(ixL(out["verbs"])[0])["dims"])
	if len(ixL(ixM(dims[0])["cuts"])) != 1 || len(ixL(ixM(dims[1])["cuts"])) != 0 {
		t.Fatalf("the first dimension takes the cut: %v", dims)
	}
	out, err = IntentRefineOmega(ixRfKillOmega(ixRfKillNum(1), ixRfKillNum(2)),
		map[string]any{"verb": "v", "path": "y", "newDim": map[string]any{"path": "y", "kind": "num", "lo": 0.0, "hi": 10.0, "cuts": []any{}}})
	if err != nil {
		t.Fatal(err)
	}
	if a, b := ixRfKillCuts(t, out, 0), ixRfKillCuts(t, out, 1); a != 1 || b != 2 {
		t.Fatalf("equal paths keep their order: %v %v", a, b)
	}
}

func TestIxRfRefineOmegaTwentyValuesAllowed(t *testing.T) {
	var vals []any
	for i := 0; i < 19; i++ {
		vals = append(vals, map[string]any{"kind": "exact", "value": fmt.Sprintf("a%02d", i)})
	}
	omega := ixRfKillOmega(map[string]any{"path": "x", "kind": "cat", "values": vals})
	out, err := IntentRefineOmega(omega, map[string]any{"verb": "v", "path": "x"})
	if err != nil {
		t.Fatalf("19 values plus other is exactly 20: %v", err)
	}
	if n := len(ixL(ixM(ixL(ixM(ixL(out["verbs"])[0])["dims"])[0])["values"])); n != 20 {
		t.Fatalf("values %d", n)
	}
}

func TestIxRfPartLabelWithoutValuesOrBounds(t *testing.T) {
	d := map[string]any{"path": "x", "kind": "cat", "values": []any{
		map[string]any{"kind": "exact", "value": "a"}, map[string]any{"kind": "prefix", "value": "p"}}}
	parts := []any{map[string]any{"y": 1.0}}
	if y, ok := ixRfPartLabel(d, 1, parts); !ok || y != 1 {
		t.Fatalf("a bare part labels the non-exact cell: %v %v", y, ok)
	}
	if y, ok := ixRfPartLabel(d, 0, parts); ok || y != 0 {
		t.Fatalf("a bare part leaves an exact cell unlabelled: %v %v", y, ok)
	}
}

func TestIxRfSubCellsListsEachCellOnce(t *testing.T) {
	vals := []any{map[string]any{"kind": "exact", "value": "a"}, map[string]any{"kind": "exact", "value": "b"}}
	d := map[string]any{"path": "x", "kind": "cat", "values": vals}
	region := map[string]any{"dims": map[string]any{"x": map[string]any{"kind": "cat", "values": vals, "cells": []any{0.0, 0.0}}}}
	if got := ixRfSubCells(d, region); len(got) != 1 || got[0] != 0 {
		t.Fatalf("got %v", got)
	}
}

func TestIxRfAnswerPartialUnknownVerb(t *testing.T) {
	l := ixRfMk(ixRfKillOmega(ixRfKillNum(5)), map[string]any{}, nil)
	_, _, err := IntentAnswerPartial(l, map[string]any{"verb": "zz", "cell": []any{0.0}}, map[string]any{"path": "x"})
	if err == nil || !strings.Contains(err.Error(), "answerPartial: no verb zz") {
		t.Fatalf("got %v", err)
	}
}

func TestIxRfElicitAdaptiveReturnsErrors(t *testing.T) {
	l := ixRfMk(ixRfKillOmega(ixRfKillNum(5)), map[string]any{}, nil)
	r, err := IntentElicitAdaptive(l, func(q map[string]any, l *IntentLearner) any { return 1.0 }, map[string]any{})
	if err == nil || r != nil {
		t.Fatalf("missing stop thresholds must be an error: %v %v", r, err)
	}
}

// Without maxRefinements, eight partial answers refine and the ninth is a "no".
func TestIxRfElicitAdaptiveDefaultMaxRefinements(t *testing.T) {
	l := ixRfMk(ixRfKillOmega(ixRfKillNum(5)), map[string]any{}, nil)
	answer := func(q map[string]any, l *IntentLearner) any { return map[string]any{"path": "x", "cuts": []any{5.0}} }
	r, err := IntentElicitAdaptive(l, answer, map[string]any{"epsRisk": -1.0, "epsBurden": -1.0, "maxQuestions": 30.0})
	if err != nil {
		t.Fatal(err)
	}
	if r["refinements"].(float64) != 8 {
		t.Fatalf("refinements %v", r["refinements"])
	}
}

func ixRfKillThreeCells(t *testing.T) *IntentLearner {
	t.Helper()
	omega := ixRfKillOmega(map[string]any{"path": "x", "kind": "num", "lo": 0.0, "hi": 10.0, "cuts": []any{3.0, 6.0}})
	return ixRfMk(omega, map[string]any{}, []any{
		map[string]any{"verb": "v", "values": map[string]any{"x": 0.0}, "y": 1.0, "source": "elicitation"},
		map[string]any{"verb": "v", "values": map[string]any{"x": 10.0}, "y": 1.0, "source": "elicitation"},
	})
}

func ixRfKillOne(q map[string]any, l *IntentLearner) any { return 1.0 }

// Seeds whose answer is already settled (accepted or refused for certain) are skipped, not asked.
func TestIxRfElicitAdaptiveSkipsSettledSeeds(t *testing.T) {
	omega := ixRfKillOmega(map[string]any{"path": "x", "kind": "cat", "values": []any{
		map[string]any{"kind": "exact", "value": "A"}, map[string]any{"kind": "exact", "value": "B"},
		map[string]any{"kind": "exact", "value": "C"}, map[string]any{"kind": "exact", "value": "D"}}})
	l := ixRfMk(omega, map[string]any{}, []any{
		map[string]any{"verb": "v", "values": map[string]any{"x": "A"}, "y": 1.0, "source": "elicitation"},
		map[string]any{"verb": "v", "values": map[string]any{"x": "B"}, "y": 0.0, "source": "elicitation"},
	})
	seeds := []any{
		map[string]any{"verb": "v", "cell": []any{0.0}},
		map[string]any{"verb": "v", "cell": []any{1.0}},
	}
	r, err := IntentElicitAdaptive(l, ixRfKillOne, map[string]any{"epsRisk": -1.0, "epsBurden": -1.0, "maxQuestions": 1.0, "seed": seeds})
	if err != nil {
		t.Fatal(err)
	}
	if r["seedQuestions"].(float64) != 0 {
		t.Fatalf("seedQuestions %v", r["seedQuestions"])
	}
}

func ixRfKillPendingTotal(l *IntentLearner) float64 {
	total := 0.0
	for _, x := range l.UnconfirmedGrantCells() {
		total += x["weight"].(float64)
	}
	return total
}

// The audit stops when the unconfirmed weight equals the risk threshold.
func TestIxRfElicitAdaptiveAuditStopsAtThreshold(t *testing.T) {
	l := ixRfKillThreeCells(t)
	total := ixRfKillPendingTotal(l)
	if total <= 0 {
		t.Fatalf("expected an inferred, unconfirmed cell: %v", total)
	}
	r, err := IntentElicitAdaptive(l, ixRfKillOne, map[string]any{"epsRisk": total, "epsBurden": 1.0, "maxQuestions": 5.0, "audit": true})
	if err != nil {
		t.Fatal(err)
	}
	if r["auditQuestions"].(float64) != 0 || r["questions"].(float64) != 0 {
		t.Fatalf("audit asked: %v %v", r["auditQuestions"], r["questions"])
	}
}

// With no question budget left, the audit stops with "budget" instead of asking.
func TestIxRfElicitAdaptiveAuditBudgetBoundary(t *testing.T) {
	l := ixRfKillThreeCells(t)
	r, err := IntentElicitAdaptive(l, ixRfKillOne, map[string]any{"epsRisk": 0.0, "epsBurden": 1.0, "maxQuestions": 0.0, "audit": true})
	if err != nil {
		t.Fatal(err)
	}
	if r["stop"] != "budget" || r["questions"].(float64) != 0 || r["auditQuestions"].(float64) != 0 {
		t.Fatalf("got %v %v %v", r["stop"], r["questions"], r["auditQuestions"])
	}
}
