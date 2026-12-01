package pca

import (
	"fmt"
	"math"
	"testing"
)

// An approval threshold of a veto is a candidate amount: the largest amount that needs no human is the threshold itself.
func TestP3xExposureVetoThresholdBoundsTheAutonomousAmount(t *testing.T) {
	pol := aekPolicy(nil)
	pol["vetoes"] = []any{map[string]any{"id": "approve", "kind": "approval", "when": map[string]any{"verb": "*"},
		"over":   map[string]any{"path": "action.params.amount", "threshold": 100.0},
		"unless": []any{map[string]any{"field": "env.approved", "op": "eq", "value": true}}}}
	e := aekExposure(t, pol, nil)
	au := aekMap(t, e["autonomousPerAction"])
	if au["admitted"] != true || aekNum(t, au["max"]) != 100 || au["attained"] != true {
		t.Fatalf("autonomous: %v", au)
	}
	if pa := aekMap(t, e["perAction"]); !math.IsInf(aekNum(t, pa["max"]), 1) {
		t.Fatalf("an approval does not cap the admitted amount: %v", pa)
	}
}

// The window's own upper bound is a candidate even when it lies below the next candidate above the last threshold.
func TestP3xExposureWindowMaximumIsACandidate(t *testing.T) {
	pa := aekMap(t, aekExposure(t, aekPolicy(nil, aekCond("gt", 10.0)), map[string]any{"max": 10.5})["perAction"])
	if pa["admitted"] != true || aekNum(t, pa["max"]) != 10.5 || pa["attained"] != true {
		t.Fatalf("%v", pa)
	}
}

func TestP3xUniversalWhereShapes(t *testing.T) {
	mk := func(where any, has bool) map[string]any {
		p := map[string]any{"verb": "*", "resource": "*"}
		if has {
			p["where"] = where
		}
		return p
	}
	for name, c := range map[string]struct {
		where any
		has   bool
		want  bool
	}{
		"absent":         {nil, false, true},
		"empty list":     {[]any{}, true, true},
		"empty string":   {"", true, true},
		"non-empty list": {[]any{map[string]any{"field": "f"}}, true, false},
		"text":           {"x", true, false},
		"number":         {5.0, true, false},
	} {
		if got := anlUniversal(mk(c.where, c.has), "pay"); got != c.want {
			t.Errorf("%s: got %v", name, got)
		}
	}
	_, err := anlTry(func() any { return anlUniversal(mk(nil, true), "pay") })
	if err == nil || err.Error() != "cannot read properties of null (reading 'length')" {
		t.Fatalf("a null where: %v", err)
	}
}

// A windowed cap is skipped when no window is given, and the invariants after it are still read.
func TestP3xExposureWindowedCapDoesNotStopTheScan(t *testing.T) {
	cap := func(id string, extra map[string]any) map[string]any {
		m := map[string]any{"id": id, "kind": "cap", "when": map[string]any{"verb": "pay"}, "amount": "action.params.amount", "max": 3000.0}
		for k, v := range extra {
			m[k] = v
		}
		return m
	}
	c := map[string]any{"invariants": []any{cap("windowed", map[string]any{"window_secs": 86400.0}), cap("lifetime", map[string]any{"max": 50.0})}}
	if w := aekWindow(t, aekExposure(t, aekPolicy(nil), map[string]any{"constitution": c})); aekNum(t, w["bound"]) != 50 {
		t.Fatalf("the lifetime cap after the windowed one is read: %v", w["bound"])
	}
}

// Any positive rise of the maximum exposure is reported in the diff summary, not only a rise above 1.
func TestP3xDiffSummaryReportsASmallExposureRise(t *testing.T) {
	a := aekPolicy(nil, aekCond("lte", 10.0))
	b := aekPolicy(nil, aekCond("lte", 10.5))
	d := anlDiffPolicies(a, b, map[string]any{"exposure": map[string]any{"verb": "pay"}})
	found := false
	for _, s := range d["summary"].([]any) {
		if fmt.Sprint(s) == "max exposure of pay rises by 0.5" {
			found = true
		}
	}
	if !found {
		t.Fatalf("summary %v", d["summary"])
	}
}

// With no allowance, any rise of the maximum exposure fails the gate.
func TestP3xDiffGateDefaultAllowsNoExposureRise(t *testing.T) {
	d := map[string]any{"widens": false, "summary": []any{},
		"exposure": map[string]any{"delta": 0.5, "perActionDelta": 0.0, "autonomousDelta": 0.0}}
	g := anlDiffGate(d, nil)
	rs, _ := g["reasons"].([]any)
	if g["ok"] != false || len(rs) != 1 || rs[0] != "max exposure rises by 0.5" {
		t.Fatalf("%v", g)
	}
	if g := anlDiffGate(d, map[string]any{"maxExposureIncrease": 0.5}); g["ok"] != true {
		t.Fatalf("an allowance of the rise passes: %v", g)
	}
}
