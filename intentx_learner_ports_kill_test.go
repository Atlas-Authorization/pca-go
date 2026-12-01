package pca

import (
	"math"
	"strings"
	"testing"
)

func ixLpKillCatVerb(verb string, values []any) map[string]any {
	return map[string]any{"verb": verb, "weight": 1.0, "dims": []any{map[string]any{"path": "x", "kind": "cat", "values": values}}}
}

func ixLpKillSpec(verb, path string, gammaBar []any) map[string]any {
	return map[string]any{"verb": verb, "path": path, "cal": map[string]any{"labels": []any{"A", "B"}, "gammaBar": gammaBar}}
}

func ixLpKillObserve(t *testing.T, l *IntentLearner, verb, x string, y float64) {
	t.Helper()
	if _, err := l.Observe(map[string]any{"verb": verb, "values": map[string]any{"x": x}}, y, "elicitation", nil); err != nil {
		t.Fatal(err)
	}
}

func TestIxLpClassifierRejectsBadSpecs(t *testing.T) {
	omega := map[string]any{"verbs": []any{ixLpKillCatVerb("v", []any{map[string]any{"kind": "exact", "value": "A"}})}}
	l, err := NewIntentLearner(omega, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	gb := []any{[]any{0.5, 0.5}, []any{0.5, 0.5}}
	_, err = IntentClassifierAwareResidualRisk(l, []any{ixLpKillSpec("zz", "x", gb)})
	if err == nil || !strings.Contains(err.Error(), "classifier: no verb zz in") {
		t.Fatalf("aware, unknown verb: %v", err)
	}
	cells, err := IntentClassifierJitCells(l, ixLpKillSpec("zz", "x", gb), 0.1)
	if err == nil || cells != nil || !strings.Contains(err.Error(), "classifier: no verb zz in") {
		t.Fatalf("jit, unknown verb: %v %v", cells, err)
	}
	_, err = IntentClassifierAwareResidualRisk(l, []any{ixLpKillSpec("v", "nope", gb)})
	if err == nil || !strings.Contains(err.Error(), "classifier: v has no categorical dimension nope") {
		t.Fatalf("unknown path: %v", err)
	}
}

// Labels that are absent from the calibration, and non-exact values, never borrow label 0's row or column.
func TestIxLpClassifierGammaBarLabelLookup(t *testing.T) {
	omega := map[string]any{"verbs": []any{ixLpKillCatVerb("v", []any{
		map[string]any{"kind": "exact", "value": "A"},
		map[string]any{"kind": "exact", "value": "B"},
		map[string]any{"kind": "exact", "value": "Z"},
		map[string]any{"kind": "prefix", "value": "A"},
	})}}
	l, err := NewIntentLearner(omega, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	ixLpKillObserve(t, l, "v", "A", 1)
	ixLpKillObserve(t, l, "v", "Z", 1)
	ixLpKillObserve(t, l, "v", "B", 0)
	ixLpKillObserve(t, l, "v", "Aq", 0)
	gb := []any{[]any{0.3, 0.5}, []any{0.2, 0.4}}
	res, err := IntentClassifierAwareResidualRisk(l, []any{ixLpKillSpec("v", "x", gb)})
	if err != nil {
		t.Fatal(err)
	}
	// cell B (truth) sees only A as admitted label with gammaBar[B][A] = 0.2; the prefix cell has no exact label, so it counts fully
	want := 0.25*0.2 + 0.25*1
	if got := res["total"].(float64); math.Abs(got-want) > 1e-12 {
		t.Fatalf("total %v want %v", got, want)
	}
}

func TestIxLpClassifierAwareSpecVerbAndOthers(t *testing.T) {
	omega := map[string]any{"verbs": []any{
		ixLpKillCatVerb("S", []any{map[string]any{"kind": "exact", "value": "A"}}),
		map[string]any{"verb": "X", "weight": 0.1, "dims": []any{}},
		map[string]any{"verb": "Y", "weight": 0.1, "dims": []any{}},
	}}
	omega["verbs"].([]any)[0].(map[string]any)["weight"] = 0.2
	l, err := NewIntentLearner(omega, map[string]any{"tau": 0.5}, nil)
	if err != nil {
		t.Fatal(err)
	}
	spec := map[string]any{"verb": "S", "path": "x", "cal": map[string]any{"labels": []any{"A"}, "gammaBar": []any{[]any{0.7}}}}
	res, err := IntentClassifierAwareResidualRisk(l, []any{spec})
	if err != nil {
		t.Fatal(err)
	}
	// each other verb adds mass*(1-p)*harm (never subtracts); the classifier verb is added last
	pv := res["perVerb"].(map[string]any)
	q := 0.19999999999999996
	// tolerance, not ==: on arm64 the compiler may fuse the source's multiply-add (FMA); every mutant here moves these by far more
	near := func(a, b float64) bool { d := a - b; return d < 1e-15 && d > -1e-15 }
	if !near(pv["X"].(float64), 0.1*q) || !near(pv["Y"].(float64), 0.1*q) || !near(pv["S"].(float64), 0.2*q*1.0*0.7) {
		t.Fatalf("perVerb %v", pv)
	}
	if got := res["total"].(float64); !near(got, 0.06799999999999999) {
		t.Fatalf("total %v", got)
	}
}
