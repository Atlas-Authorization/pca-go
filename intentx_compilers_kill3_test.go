package pca

import "testing"

func TestP5xPanelFlagsOnASingleBackTranslationDiff(t *testing.T) {
	one := map[string]any{"unanimous": true, "backTranslation": []any{map[string]any{"diffs": []any{"d"}}}}
	if !ixPanelFlags(one) {
		t.Fatal("one diff must flag the panel")
	}
	none := map[string]any{"unanimous": true, "backTranslation": []any{map[string]any{"diffs": []any{}}}}
	if ixPanelFlags(none) {
		t.Fatal("no diffs and unanimous must not flag")
	}
}

func TestP5xAnalyzeKeepsOmegaSlotsWhenNoTopLevelSlots(t *testing.T) {
	opts := map[string]any{"omega": map[string]any{"slots": map[string]any{"verbs": []any{"zz.verb"}}}}
	r := ixAnalyzeDisagreement([]any{}, opts)
	vs := ixL(ixM(r["omega"])["verbs"])
	if len(vs) != 1 || ixM(vs[0])["verb"] != "zz.verb" {
		t.Fatalf("omega slots must survive: %v", r["omega"])
	}
}
