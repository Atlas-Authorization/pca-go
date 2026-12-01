package pca

import (
	"math"
	"reflect"
	"testing"
)

func TestP8xLog2OfOnePlusEpsilonIsNotZero(t *testing.T) {
	x := 1 + 0x1p-52
	want := 0x1p-52 / math.Ln2
	if got := ixLog2(x); got == 0 || math.Abs(got-want) > want*1e-12 {
		t.Fatalf("log2(1+2^-52) = %v, want about %v", got, want)
	}
}

func TestP8xBinaryEntropyIsZeroAtTheEdges(t *testing.T) {
	if ixLrBinEnt(0) != 0 || ixLrBinEnt(1) != 0 || ixLrBinEnt(0.5) != 1 {
		t.Fatalf("%v %v %v", ixLrBinEnt(0), ixLrBinEnt(1), ixLrBinEnt(0.5))
	}
}

func TestP8xUnionEnumerationCapAndDedup(t *testing.T) {
	boxes := [][]byte{{1, 0}, {0, 1}}
	if ixk2Panics(func() { ixLrEnumerateUnions(boxes, 2, 4, "v") }) {
		t.Fatal("four combination steps are within a cap of four")
	}
	if !ixk2Panics(func() { ixLrEnumerateUnions(boxes, 2, 3, "v") }) {
		t.Fatal("the fourth combination step must exceed a cap of three")
	}
	sets, cx := ixLrEnumerateUnions([][]byte{{1, 0}, {1, 0}}, 1, 10, "v")
	if len(sets) != 1 || !reflect.DeepEqual(cx, []int{1}) {
		t.Fatalf("identical boxes are one hypothesis: %v %v", sets, cx)
	}
}

func TestP8xEachNoiseRateIsBelowOneHalf(t *testing.T) {
	vs := ixk3Verb("v", 1, ixk3Dim("x", 2))
	for _, k := range []string{"etaPos", "etaNeg"} {
		if got := ixk3Err(t, map[string]any{k: 0.5}, vs); got != "pca-intent: etaPos and etaNeg must be in [0, 0.5)" {
			t.Fatalf("%s: %s", k, got)
		}
	}
}

func TestP8xRefreshIsCachedUntilTheNextObservation(t *testing.T) {
	l := ixk3Learner(t, nil, nil, ixk3Verb("v", 1, ixk3Dim("x", 2)))
	m := l.models[0]
	l.refresh(m)
	if m.dirty {
		t.Fatal("a refreshed model is clean")
	}
	m.p[0] = 0.123
	l.refresh(m)
	if m.p[0] != 0.123 {
		t.Fatalf("a clean model is not recomputed: %v", m.p[0])
	}
}

func TestP8xAgnosticYesOnTheOnlyBoxIsNoConflict(t *testing.T) {
	l := ixk3Learner(t, map[string]any{"agnosticSlack": 0.0}, nil, ixk3Verb("v", 1, ixk3Dim("x", 1)))
	obs, err := l.Observe(ixk3Out("v", 0), 1, "elicitation", nil)
	if err != nil || obs == nil {
		t.Fatalf("%v %v", obs, err)
	}
	if _, has := obs["conflict"]; has {
		t.Fatalf("the first hypothesis holds the cell: %v", obs)
	}
}

func TestP8xAgnosticLeastErrorIncludesTheNullHypothesis(t *testing.T) {
	l := ixk3Learner(t, map[string]any{"agnosticSlack": 0.0}, nil, ixk3Verb("v", 1, ixk3Dim("x", 1)))
	if _, err := l.Observe(ixk3Out("v", 0), 0, "elicitation", nil); err != nil {
		t.Fatal(err)
	}
	if got := l.Acceptance(ixk3Out("v", 0)); got != 0 {
		t.Fatalf("the null hypothesis alone makes no error on a refusal: %v", got)
	}
}

func TestP8xSeedQuestionSkipsCertainCells(t *testing.T) {
	l := ixk3Learner(t, nil, nil, ixk3Verb("v", 1, ixk3Dim("x", 1)))
	m := l.models[0]
	l.refresh(m)
	seed := map[string]any{"verb": "v", "cell": []any{0.0}}
	for _, p := range []float64{1e-10, 1e-9, 1 - 1e-9} {
		m.p[0] = p
		if q := l.seedQuestion(seed); q != nil {
			t.Fatalf("p = %v is too certain to ask: %v", p, q)
		}
	}
	m.p[0] = 0.5
	if q := l.seedQuestion(seed); q == nil || q["p"] != 0.5 {
		t.Fatalf("%v", q)
	}
}

func TestP8xElicitStopsWhenNothingIsUncertain(t *testing.T) {
	l := ixk3Learner(t, map[string]any{"nullMass": 0.0}, nil, ixk3Verb("v", 1, ixk3Dim("x", 1)))
	calls := 0
	res, err := IntentElicit(l, func(map[string]any) float64 { calls++; return 1 },
		map[string]any{"epsRisk": -1.0, "epsBurden": -1.0, "maxQuestions": 5.0})
	if err != nil || res["stop"] != "no-disagreement" || res["questions"] != 0.0 || calls != 0 {
		t.Fatalf("%v %v %d", res, err, calls)
	}
}

func TestP8xElicitReportsAnAuditThatRanOutOfBudget(t *testing.T) {
	l := ixk3Learner(t, map[string]any{"nullMass": 0.0}, nil, ixk3Verb("v", 1, ixk3Dim("x", 1)))
	res, err := IntentElicit(l, func(map[string]any) float64 { return 1 },
		map[string]any{"epsRisk": 0.0, "epsBurden": 0.0, "maxQuestions": 0.0, "audit": true})
	if err != nil || res["stop"] != "budget" || res["auditQuestions"] != 0.0 {
		t.Fatalf("%v %v", res, err)
	}
}

func TestP8xAuditUsesTheFirstVerbSpaceOfThatName(t *testing.T) {
	d2 := ixk3Dim("x", 1)
	d2["values"] = []any{map[string]any{"kind": "exact", "value": "zz"}}
	l := ixk3Learner(t, map[string]any{"nullMass": 0.0}, nil, ixk3Verb("v", 1, ixk3Dim("x", 1)), ixk3Verb("v", 1, d2))
	var got []any
	answer := func(q map[string]any) float64 {
		got = append(got, ixM(ixM(q["outcome"])["values"])["x"])
		return 1
	}
	asked := []any{}
	n, exhausted := l.auditRound(answer, map[string]any{"audit": true, "epsRisk": 0.0, "maxQuestions": 1.0}, &asked)
	if n != 1 || !exhausted || !reflect.DeepEqual(got, []any{"v0"}) {
		t.Fatalf("%d %v %v", n, exhausted, got)
	}
}

func TestP8xBoxCellsVisitCategoricalValuesInOrder(t *testing.T) {
	ranges := []*ixLrRange{{set: []int{2, 0, 1}}}
	var seen []int
	ixLrBoxCells(ranges, []bool{true}, func(idx []int) bool { seen = append(seen, idx[0]); return true })
	if !reflect.DeepEqual(seen, []int{0, 1, 2}) {
		t.Fatalf("%v", seen)
	}
}

func TestP8xCatConditionWithoutExactsHasNoEmptyExclusion(t *testing.T) {
	d := map[string]any{"path": "x", "kind": "cat", "values": []any{
		map[string]any{"kind": "prefix", "value": "p/"}, map[string]any{"kind": "other"}}}
	want := map[string]any{"not": map[string]any{"field": "x", "op": "prefix", "value": "p/"}}
	if got := ixLrCatCondition(d, []int{1}); !reflect.DeepEqual(got, want) {
		t.Fatalf("%v", got)
	}
}

func TestP8xCatConditionWithNothingToSayIsNil(t *testing.T) {
	d := map[string]any{"path": "x", "kind": "cat", "values": []any{
		map[string]any{"kind": "other"}, map[string]any{"kind": "other"}}}
	if got := ixLrCatCondition(d, []int{0}); got != nil {
		t.Fatalf("%v", got)
	}
}
