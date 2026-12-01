package pca

import (
	"strings"
	"testing"
)

// When a verb is listed twice, the first entry is the one refined.
func TestP2xRefineOmegaUsesTheFirstEntryOfAVerb(t *testing.T) {
	dx := map[string]any{"path": "x", "kind": "num", "lo": 0.0, "hi": 10.0, "cuts": []any{}}
	dy := map[string]any{"path": "y", "kind": "num", "lo": 0.0, "hi": 10.0, "cuts": []any{}}
	omega := map[string]any{"verbs": []any{
		map[string]any{"verb": "v", "weight": 1.0, "dims": []any{dx}},
		map[string]any{"verb": "v", "weight": 1.0, "dims": []any{dy}},
	}}
	out, err := IntentRefineOmega(omega, map[string]any{"verb": "v", "path": "x", "cuts": []any{5.0}})
	if err != nil {
		t.Fatal(err)
	}
	first := ixL(ixM(ixL(out["verbs"])[0])["dims"])
	if len(ixL(ixM(first[0])["cuts"])) != 1 {
		t.Fatalf("the first entry takes the cut: %v", first)
	}
}

func TestP2xRefineOmegaMissingDimensionNeedsNewDim(t *testing.T) {
	_, err := IntentRefineOmega(ixRfKillOmega(ixRfKillNum(1)), map[string]any{"verb": "v", "path": "q", "cuts": []any{2.0}})
	if err == nil || !strings.Contains(err.Error(), "refineOmega: v has no dimension q (pass newDim to add it)") {
		t.Fatalf("got %v", err)
	}
}

func TestP2xRefineLearnerReturnsTheRefineError(t *testing.T) {
	l := ixRfMk(ixRfKillOmega(ixRfKillNum(5)), map[string]any{}, nil)
	nl, err := IntentRefineLearner(l, map[string]any{"verb": "zz", "path": "x"}, nil)
	if err == nil || nl != nil || !strings.Contains(err.Error(), "refineOmega: no verb zz") {
		t.Fatalf("%v %v", nl, err)
	}
}

// A seed for an unknown verb or with a cell of the wrong length is skipped; the seeds after it are still asked.
func TestP2xElicitAdaptiveBadSeedsDoNotEndTheSeeds(t *testing.T) {
	l := ixRfMk(n7yRfCat4(), map[string]any{}, nil)
	seeds := []any{
		map[string]any{"verb": "zz", "cell": []any{0.0}},
		map[string]any{"verb": "v", "cell": []any{0.0, 0.0}},
		map[string]any{"verb": "v", "cell": []any{2.0}},
	}
	r, err := IntentElicitAdaptive(l, ixRfKillOne, map[string]any{"epsRisk": -1.0, "epsBurden": -1.0, "maxQuestions": 5.0, "seed": seeds})
	if err != nil {
		t.Fatal(err)
	}
	if r["seedQuestions"].(float64) != 1 {
		t.Fatalf("seedQuestions %v", r["seedQuestions"])
	}
}
