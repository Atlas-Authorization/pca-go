package pca

import (
	"math"
	"testing"
)

func aekCond(op string, v any) map[string]any {
	return map[string]any{"field": "action.params.amount", "op": op, "value": v}
}

func aekPolicy(caveats []any, where ...any) map[string]any {
	p := map[string]any{"verb": "pay", "resource": "*"}
	if len(where) > 0 {
		p["where"] = where
	}
	if caveats == nil {
		caveats = []any{}
	}
	return map[string]any{"predicates": []any{p}, "caveats": caveats}
}

func aekMap(t *testing.T, v any) map[string]any {
	t.Helper()
	m, ok := v.(map[string]any)
	if !ok {
		t.Fatalf("not an object: %#v", v)
	}
	return m
}

func aekNum(t *testing.T, v any) float64 {
	t.Helper()
	f, ok := v.(float64)
	if !ok {
		t.Fatalf("not a float64: %#v", v)
	}
	return f
}

func aekExposure(t *testing.T, pol map[string]any, o map[string]any) map[string]any {
	t.Helper()
	opts := map[string]any{"verb": "pay"}
	for k, v := range o {
		opts[k] = v
	}
	return anlMaxExposure(pol, opts)
}

func aekWindow(t *testing.T, e map[string]any) map[string]any { return aekMap(t, e["window"]) }

// Only a rate caveat with a positive period limits the number of actions in a window.
func TestAnalyzerExposureRateCaveatShape(t *testing.T) {
	for name, cv := range map[string]map[string]any{
		"negative period":      {"type": "rate", "max": 5.0, "per_secs": -60.0},
		"not a rate":           {"type": "delegation_depth", "max": 2.0, "per_secs": 60.0},
		"rate without period":  {"type": "rate", "max": 5.0},
		"rate with zero period": {"type": "rate", "max": 5.0, "per_secs": 0.0},
	} {
		w := aekWindow(t, aekExposure(t, aekPolicy([]any{cv}), map[string]any{"windowSecs": 3600.0}))
		if !math.IsInf(aekNum(t, w["maxActions"]), 1) {
			t.Errorf("%s: maxActions %v", name, w["maxActions"])
		}
	}
	w := aekWindow(t, aekExposure(t, aekPolicy([]any{map[string]any{"type": "rate", "max": 5.0, "per_secs": 60.0}}), map[string]any{"windowSecs": 3600.0}))
	if aekNum(t, w["maxActions"]) != 300 {
		t.Errorf("a rate caveat: %v", w["maxActions"])
	}
}

// A rate invariant whose scope is narrower than the verb is reported as not applied, never counted.
func TestAnalyzerExposureRateInvariantScope(t *testing.T) {
	c := map[string]any{"invariants": []any{map[string]any{"id": "r", "kind": "rate", "when": map[string]any{"verb": "pay", "resource": "/x"}, "max": 3.0, "window_secs": 3600.0}}}
	w := aekWindow(t, aekExposure(t, aekPolicy(nil), map[string]any{"windowSecs": 3600.0, "constitution": c}))
	na, _ := w["notApplied"].([]any)
	if !math.IsInf(aekNum(t, w["maxActions"]), 1) || len(na) != 1 || na[0] != "r" {
		t.Errorf("%v", w)
	}
}

func TestAnalyzerExposurePerActionCeilingBasis(t *testing.T) {
	e := aekExposure(t, aekPolicy(nil, aekCond("lte", 1.0)), nil)
	pa := aekMap(t, e["perAction"])
	basis, _ := aekWindow(t, e)["basis"].([]any)
	if aekNum(t, pa["max"]) != 1 || len(basis) != 1 || basis[0] != "per-action ceiling" {
		t.Errorf("%v %v", pa, basis)
	}
}

func TestAnalyzerExposureBudgetAllocGates(t *testing.T) {
	// a caveat of another type that happens to carry a limit is not a budget
	cv := []any{map[string]any{"type": "rate", "max": 5.0, "per_secs": 60.0, "limit": 7.0}}
	if na, _ := aekWindow(t, aekExposure(t, aekPolicy(cv), nil))["notApplied"].([]any); len(na) != 0 {
		t.Errorf("a rate caveat with a limit: %v", na)
	}
	budget := []any{map[string]any{"type": "budget_alloc", "limit": 10.0}}
	for name, o := range map[string]map[string]any{
		"kappa as text":    {"budgetModel": "risk", "kappa": "5"},
		"unknown model":    {"budgetModel": "x", "kappa": 5.0},
		"no kappa":         {"budgetModel": "risk"},
		"zero kappa":       {"budgetModel": "risk", "kappa": 0.0},
	} {
		if na, _ := aekWindow(t, aekExposure(t, aekPolicy(budget), o))["notApplied"].([]any); len(na) != 1 {
			t.Errorf("%s: %v", name, na)
		}
	}
}

func TestAnalyzerExposureBudgetCountsActions(t *testing.T) {
	risk := func(limit float64) []any {
		return []any{map[string]any{"type": "budget_alloc", "limit": limit}}
	}
	o := map[string]any{"budgetModel": "risk", "kappa": 1.0, "blastRadius": 1.0, "windowSecs": 60.0}
	// the budget allows 10 actions but the rate caveat only 1: the smaller count stays
	both := []any{map[string]any{"type": "rate", "max": 1.0, "per_secs": 60.0}, risk(10)[0]}
	if w := aekWindow(t, aekExposure(t, aekPolicy(both), o)); aekNum(t, w["maxActions"]) != 1 {
		t.Errorf("larger budget count replaced the rate count: %v", w["maxActions"])
	}
	// no budget left: nothing can leave, even when the per-action ceiling is unbounded
	if w := aekWindow(t, aekExposure(t, aekPolicy(risk(0)), o)); aekNum(t, w["maxActions"]) != 0 || aekNum(t, w["bound"]) != 0 {
		t.Errorf("empty budget: %v", w)
	}
	// one action allowed in the budget count of 3: bound = ceiling x count
	if w := aekWindow(t, aekExposure(t, aekPolicy(risk(3), aekCond("lte", 1.0)), o)); aekNum(t, w["maxActions"]) != 3 || aekNum(t, w["bound"]) != 3 {
		t.Errorf("budget of 3 actions at a ceiling of 1: %v", w)
	}
}

func TestAnalyzerExposureCapInvariants(t *testing.T) {
	cap := func(extra map[string]any) map[string]any {
		m := map[string]any{"id": "cp", "kind": "cap", "when": map[string]any{"verb": "pay"}, "amount": "action.params.amount", "max": 3000.0}
		for k, v := range extra {
			m[k] = v
		}
		return m
	}
	rate := map[string]any{"id": "rt", "kind": "rate", "when": map[string]any{"verb": "pay"}, "max": 3.0, "window_secs": 3600.0}
	// a cap listed after another kind is still read
	c := map[string]any{"invariants": []any{rate, cap(map[string]any{"max": 50.0})}}
	if w := aekWindow(t, aekExposure(t, aekPolicy(nil), map[string]any{"constitution": c})); aekNum(t, w["bound"]) != 50 {
		t.Errorf("cap after a rate invariant: %v", w["bound"])
	}
	// a windowed cap says nothing about a lifetime total
	c = map[string]any{"invariants": []any{cap(map[string]any{"window_secs": 86400.0})}}
	if w := aekWindow(t, aekExposure(t, aekPolicy(nil), map[string]any{"constitution": c})); !math.IsInf(aekNum(t, w["bound"]), 1) {
		t.Errorf("windowed cap without a window: %v", w["bound"])
	}
	// two days of a one-day cap
	if w := aekWindow(t, aekExposure(t, aekPolicy(nil), map[string]any{"constitution": c, "windowSecs": 172800.0})); aekNum(t, w["bound"]) != 6000 {
		t.Errorf("a one-day cap over two days: %v", w["bound"])
	}
}

func TestAnalyzerExposureZeroCeilingHasNoSequence(t *testing.T) {
	cv := []any{map[string]any{"type": "rate", "max": 5.0, "per_secs": 60.0}}
	e := aekExposure(t, aekPolicy(cv, aekCond("lte", 0.0)), map[string]any{"windowSecs": 3600.0})
	pa := aekMap(t, e["perAction"])
	if pa["admitted"] != true || aekNum(t, pa["max"]) != 0 {
		t.Fatalf("%v", pa)
	}
	if _, has := aekWindow(t, e)["sequence"]; has {
		t.Error("a sequence of zero-value actions was reported")
	}
}

// The search reaches the open interval between two thresholds, the window's own lower bound and upper bound.
func TestAnalyzerExposureCandidateGrid(t *testing.T) {
	pa := aekMap(t, aekExposure(t, aekPolicy(nil, aekCond("gt", 20.0), aekCond("lt", 20.5)), nil)["perAction"])
	w := aekMap(t, pa["witness"])
	if pa["admitted"] != true || aekNum(t, pa["max"]) != 20.5 || pa["attained"] != false || aekNum(t, aekMap(t, w["params"])["amount"]) != 20.25 {
		t.Errorf("open interval: %v", pa)
	}
	pa = aekMap(t, aekExposure(t, aekPolicy(nil, aekCond("gt", 40.0)), map[string]any{"min": 50.0})["perAction"])
	if pa["admitted"] != true || !math.IsInf(aekNum(t, pa["max"]), 1) {
		t.Errorf("above the window minimum: %v", pa)
	}
	pa = aekMap(t, aekExposure(t, aekPolicy(nil, aekCond("lte", 50.0)), map[string]any{"min": 50.0})["perAction"])
	if pa["admitted"] != true || aekNum(t, pa["max"]) != 50 || pa["attained"] != true {
		t.Errorf("the window minimum is a candidate: %v", pa)
	}
	pa = aekMap(t, aekExposure(t, aekPolicy(nil, aekCond("lte", 50.0)), map[string]any{"max": 50.0})["perAction"])
	if pa["admitted"] != true || aekNum(t, pa["max"]) != 50 || pa["attained"] != true {
		t.Errorf("the window maximum is a candidate: %v", pa)
	}
	pa = aekMap(t, aekExposure(t, aekPolicy(nil, aekCond("lte", 0.0)), nil)["perAction"])
	if pa["admitted"] != true || aekNum(t, pa["max"]) != 0 {
		t.Errorf("zero is a candidate: %v", pa)
	}
}

func TestAnalyzerExposureListThresholds(t *testing.T) {
	pa := aekMap(t, aekExposure(t, aekPolicy(nil, aekCond("in", []any{10.0, 30.0})), nil)["perAction"])
	if pa["admitted"] != true || aekNum(t, pa["max"]) != 30 || pa["attained"] != true {
		t.Errorf("%v", pa)
	}
}

func TestAnalyzerExposureIntegerWitness(t *testing.T) {
	pa := aekMap(t, aekExposure(t, aekPolicy(nil, aekCond("gt", 20.0), aekCond("lt", 22.5)), map[string]any{"integer": true})["perAction"])
	w := aekMap(t, pa["witness"])
	if aekNum(t, pa["max"]) != 22 || pa["attained"] != true || aekNum(t, aekMap(t, w["params"])["amount"]) != 22 {
		t.Errorf("%v", pa)
	}
}

func TestAnalyzerEscalationSurfaceVerbOption(t *testing.T) {
	pol := map[string]any{
		"predicates": []any{map[string]any{"verb": "pay", "resource": "*"}, map[string]any{"verb": "refund", "resource": "*"}},
		"vetoes": []any{map[string]any{"id": "approve", "kind": "approval", "when": map[string]any{"verb": "*"},
			"over":   map[string]any{"path": "action.params.amount", "threshold": 100.0},
			"unless": []any{map[string]any{"field": "env.approved", "op": "eq", "value": true}}}},
	}
	res := anlEscalationSurface(pol, map[string]any{"verb": "pay", "limit": 50.0})
	ws, _ := res["witnesses"].([]any)
	if res["escalates"] != true || len(ws) == 0 {
		t.Fatalf("%v", res)
	}
	for _, w := range ws {
		if aekMap(t, w)["verb"] != "pay" {
			t.Errorf("a witness of another verb: %v", w)
		}
	}
}

func TestAnalyzerDiffGateNeedsAListSummary(t *testing.T) {
	defer func() {
		if recover() == nil {
			t.Error("a widening diff with a text summary did not fail")
		}
	}()
	anlDiffGate(map[string]any{"widens": true, "summary": "deny->allow: x"}, nil)
}
