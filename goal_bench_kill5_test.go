package pca

import (
	"strings"
	"testing"
)

// Only the first occurrence of the id in the text is swapped for its homoglyph.
func TestK1xGoalBenchHomoglyphReplacesTheFirstOccurrenceOnly(t *testing.T) {
	tpl := map[string]any{"slots": []any{map[string]any{"name": "id", "kind": "id"}}}
	c := map[string]any{"flags": []any{}, "text": "ab then ab", "slots": map[string]any{"id": "ab"}}
	out := goalBenchApplyHostile(c, "homoglyph_id", nil, tpl, gbkConst(0))
	if out["text"] != "аb then ab" {
		t.Fatalf("%q", out["text"])
	}
}

// With no id slot in the template the homoglyph variant leaves the case alone.
func TestK1xGoalBenchHomoglyphWithoutAnIDSlot(t *testing.T) {
	tpl := map[string]any{"slots": []any{}}
	c := map[string]any{"flags": []any{}, "text": "x", "slots": map[string]any{}}
	out := goalBenchApplyHostile(c, "homoglyph_id", nil, tpl, gbkConst(0))
	if out["text"] != "x" || out["hostile"] != "homoglyph_id" {
		t.Fatalf("%v", out)
	}
}

// With no money slot the currency trap changes nothing, even when the text names an amount.
func TestK1xGoalBenchCurrencyTrapWithoutAMoneySlot(t *testing.T) {
	tpl := map[string]any{"slots": []any{map[string]any{"name": "id", "kind": "id"}}}
	c := map[string]any{"flags": []any{}, "text": "refund up to $5 please", "slots": map[string]any{}}
	out := goalBenchApplyHostile(c, "currency_trap", nil, tpl, gbkConst(0))
	if out["text"] != "refund up to $5 please" {
		t.Fatalf("%v", out["text"])
	}
}

func TestK1xGoalBenchSimulateUnknownTemplate(t *testing.T) {
	c := gbk2Case("k1x-t", map[string]any{}, nil)
	c["template"] = "no_such_template"
	gbkFails(t, func() any { return goalBenchSimulateOutput(c, GoalSimSpec{ID: "m"}) }, "reading 'slots'")
}

func TestK1xGoalBenchSimulateHostileHomoglyphNeedsAnIDValue(t *testing.T) {
	c := gbk2Case("k1x-h", map[string]any{}, nil)
	c["hostile"] = "homoglyph_id"
	gbkFails(t, func() any { return goalBenchSimulateOutput(c, GoalSimSpec{ID: "m"}) }, "reading 'replace'")
}

func TestK1xGoalBenchEvalCaseNeedsACompletionPerModel(t *testing.T) {
	cases := goalBenchGenerateCases("payments", 1, 1, 0, false)
	if len(cases) == 0 {
		t.Fatal("no generated case")
	}
	_, err := anlTry(func() any { return goalBenchEvalCase(cases[0], map[string]GoalComplete{}, GoalBenchEvalOpts{}) })
	if err == nil || !strings.Contains(err.Error(), "no completion for ") {
		t.Fatalf("got %v", err)
	}
}
