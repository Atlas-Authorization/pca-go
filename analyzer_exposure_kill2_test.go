package pca

import (
	"math"
	"testing"
)

func n6wConst(invs ...any) map[string]any { return map[string]any{"invariants": invs} }

func n6wRateInv(id any, when map[string]any, max float64, win float64) map[string]any {
	m := map[string]any{"kind": "rate", "when": when, "max": max, "window_secs": win}
	if id != nil {
		m["id"] = id
	}
	return m
}

func n6wBasis(t *testing.T, w map[string]any) []any {
	t.Helper()
	b, ok := w["basis"].([]any)
	if !ok {
		t.Fatalf("no basis: %v", w)
	}
	return b
}

// A finite window maximum above every threshold is reported as the maximum, attained.
func TestN6wExposureFiniteWindowMaxAboveThresholds(t *testing.T) {
	pa := aekMap(t, aekExposure(t, aekPolicy(nil), map[string]any{"max": 50.0})["perAction"])
	if pa["admitted"] != true || aekNum(t, pa["max"]) != 50 || pa["attained"] != true {
		t.Errorf("%v", pa)
	}
}

// A rate invariant whose verb is a list is universal when the list names the verb or "*".
func TestN6wExposureRateInvariantVerbList(t *testing.T) {
	for name, tc := range map[string]struct {
		verbs any
		want  float64
	}{
		"names the verb": {[]any{"pay"}, 3},
		"wildcard":       {[]any{"*"}, 3},
		"other verb":     {[]any{"refund"}, math.Inf(1)},
	} {
		c := n6wConst(n6wRateInv("r", map[string]any{"verb": tc.verbs}, 3, 3600))
		w := aekWindow(t, aekExposure(t, aekPolicy(nil), map[string]any{"windowSecs": 3600.0, "constitution": c}))
		if aekNum(t, w["maxActions"]) != tc.want {
			t.Errorf("%s: %v", name, w["maxActions"])
		}
	}
}

// A rate caveat with a one-second period still counts.
func TestN6wExposureRateCaveatOneSecond(t *testing.T) {
	cv := []any{map[string]any{"type": "rate", "max": 2.0, "per_secs": 1.0}}
	w := aekWindow(t, aekExposure(t, aekPolicy(cv), map[string]any{"windowSecs": 10.0}))
	if aekNum(t, w["maxActions"]) != 20 {
		t.Errorf("%v", w["maxActions"])
	}
}

// A negative-infinite action count leaves a negative-infinite bound, not an unbounded one.
func TestN6wExposureNegativeInfiniteCount(t *testing.T) {
	c := n6wConst(n6wRateInv("r", map[string]any{"verb": "pay"}, math.Inf(-1), 60))
	w := aekWindow(t, aekExposure(t, aekPolicy(nil, aekCond("lte", 1.0)), map[string]any{"windowSecs": 60.0, "constitution": c}))
	if !math.IsInf(aekNum(t, w["bound"]), -1) {
		t.Errorf("%v", w["bound"])
	}
}

// A budget equal to the bound already in force changes nothing and adds no basis line.
func TestN6wExposureBudgetTies(t *testing.T) {
	rate := map[string]any{"type": "rate", "max": 5.0, "per_secs": 60.0}
	dollars := aekPolicy([]any{rate, map[string]any{"type": "budget_alloc", "limit": 5.0}}, aekCond("lte", 1.0))
	w := aekWindow(t, aekExposure(t, dollars, map[string]any{"windowSecs": 60.0, "budgetModel": "dollars"}))
	if aekNum(t, w["bound"]) != 5 || len(n6wBasis(t, w)) != 2 {
		t.Errorf("dollars tie: %v", w)
	}
	risk := aekPolicy([]any{map[string]any{"type": "rate", "max": 3.0, "per_secs": 60.0}, map[string]any{"type": "budget_alloc", "limit": 3.0}}, aekCond("lte", 1.0))
	w = aekWindow(t, aekExposure(t, risk, map[string]any{"windowSecs": 60.0, "budgetModel": "risk", "kappa": 1.0, "blastRadius": 1.0}))
	if aekNum(t, w["maxActions"]) != 3 || len(n6wBasis(t, w)) != 2 {
		t.Errorf("risk tie: %v", w)
	}
}

// The blast radius is clamped to 1 before it costs budget.
func TestN6wExposureBlastRadiusClamped(t *testing.T) {
	cv := []any{map[string]any{"type": "budget_alloc", "limit": 10.0}}
	w := aekWindow(t, aekExposure(t, aekPolicy(cv), map[string]any{"budgetModel": "risk", "kappa": 1.0, "blastRadius": 5.0}))
	if aekNum(t, w["maxActions"]) != 10 {
		t.Errorf("%v", w["maxActions"])
	}
}

// A rate invariant that is not applied but has no id leaves no hole in notApplied.
func TestN6wExposureNotAppliedSkipsUnnamed(t *testing.T) {
	c := n6wConst(n6wRateInv(nil, map[string]any{"verb": "pay", "resource": "/x"}, 3, 3600))
	w := aekWindow(t, aekExposure(t, aekPolicy(nil), map[string]any{"windowSecs": 3600.0, "constitution": c}))
	if na, _ := w["notApplied"].([]any); len(na) != 0 {
		t.Errorf("%v", na)
	}
}

func TestN6wEscalationSurfaceNilOptions(t *testing.T) {
	pol := map[string]any{
		"predicates": []any{map[string]any{"verb": "pay", "resource": "*"}},
		"vetoes": []any{map[string]any{"id": "approve", "kind": "approval", "when": map[string]any{"verb": "*"},
			"over":   map[string]any{"path": "action.params.amount", "threshold": 100.0},
			"unless": []any{map[string]any{"field": "env.approved", "op": "eq", "value": true}}}},
	}
	for name, opts := range map[string]any{"nil": nil, "undefined": anlUndef} {
		if res := anlEscalationSurface(pol, opts); res["escalates"] != true {
			t.Errorf("%s: %v", name, res)
		}
	}
}

// One undecidable regex resource on one side alone makes the diff approximate.
func TestN6wDiffApproximateOneReason(t *testing.T) {
	a := map[string]any{"predicates": []any{map[string]any{"verb": "pay", "resource": "re:^x"}}, "caveats": []any{}}
	b := map[string]any{"predicates": []any{map[string]any{"verb": "pay", "resource": "*"}}, "caveats": []any{}}
	if d := anlDiffPolicies(a, b, nil); d["approximate"] != true {
		t.Errorf("a: %v", d)
	}
	if d := anlDiffPolicies(b, a, nil); d["approximate"] != true {
		t.Errorf("b: %v", d)
	}
}
