package pca

import (
	"strings"
	"testing"
)

// The ordinary per-verb sum multiplies mass, (1 - p) and the verb's harm; an irreversible verb has harm 10.
func TestN2zLpAwareOtherVerbUsesHarm(t *testing.T) {
	omega := map[string]any{"verbs": []any{
		ixLpKillCatVerb("S", []any{map[string]any{"kind": "exact", "value": "A"}}),
		map[string]any{"verb": "X", "weight": 0.1, "reversibility": "irreversible", "dims": []any{}},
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
	q := 0.19999999999999996
	if got := res["perVerb"].(map[string]any)["X"].(float64); got != 0.1*q*10 {
		t.Fatalf("X %v want %v", got, 0.1*q*10)
	}
}

// An admitted label that is not an exact value (a prefix cell) never contributes mislabel mass.
func TestN2zLpAdmittedPrefixCellContributesNothing(t *testing.T) {
	omega := map[string]any{"verbs": []any{ixLpKillCatVerb("v", []any{
		map[string]any{"kind": "exact", "value": "A"},
		map[string]any{"kind": "exact", "value": "B"},
		map[string]any{"kind": "prefix", "value": "A"},
	})}}
	l, err := NewIntentLearner(omega, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	ixLpKillObserve(t, l, "v", "A", 0)
	ixLpKillObserve(t, l, "v", "B", 0)
	ixLpKillObserve(t, l, "v", "Aq", 1)
	gb := []any{[]any{0.3, 0.5}, []any{0.2, 0.4}}
	res, err := IntentClassifierAwareResidualRisk(l, []any{ixLpKillSpec("v", "x", gb)})
	if err != nil {
		t.Fatal(err)
	}
	if got := res["total"].(float64); got != 0 {
		t.Fatalf("total %v want 0", got)
	}
}

func TestN2zLpFrameReportRefusesWhenTheFoldFails(t *testing.T) {
	res, err := IntentApplyFrameReport(nil, map[string]any{"verb": "v"}, map[string]any{"status": "violated"})
	if err == nil || res != nil {
		t.Fatalf("want an error, got %v %v", res, err)
	}
}

func TestN2zLpDecideVisitRefusesWhenAHookPanics(t *testing.T) {
	r, err := IntentDecideVisit(nil, map[string]any{"verb": "v"}, map[string]any{"ok": true}, nil, false)
	if err == nil || r != nil {
		t.Fatalf("want an error, got %v %v", r, err)
	}
}

func TestN2zLpDeltaCellsRefusesWhenTheLearnerIsMissing(t *testing.T) {
	omega := map[string]any{"verbs": []any{ixLpKillCatVerb("v", []any{map[string]any{"kind": "exact", "value": "A"}})}}
	next, err := NewIntentLearner(omega, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	r, err := IntentDeltaCells(nil, next)
	if err == nil || r != nil || strings.TrimSpace(err.Error()) == "" {
		t.Fatalf("want an error, got %v %v", r, err)
	}
}
