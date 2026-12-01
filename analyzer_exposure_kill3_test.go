package pca

import (
	"math"
	"strings"
	"testing"
)

// A negated threshold still yields the candidate amounts around it.
func TestK3xExposureNotGroupContributesThresholds(t *testing.T) {
	pa := aekMap(t, aekExposure(t, aekPolicy(nil, map[string]any{"not": aekCond("gt", 20.0)}), nil)["perAction"])
	if pa["admitted"] != true || aekNum(t, pa["max"]) != 20 || pa["attained"] != true {
		t.Errorf("%v", pa)
	}
}

// A zero-cost action never uses up a budget, whatever the limit: the count stays unbounded and no basis line is added.
func TestK3xExposureZeroCostBudgetCountsNothing(t *testing.T) {
	cv := []any{map[string]any{"type": "budget_alloc", "limit": -5.0}}
	w := aekWindow(t, aekExposure(t, aekPolicy(cv), map[string]any{"budgetModel": "risk", "kappa": 1.0, "blastRadius": 0.0}))
	if !math.IsInf(aekNum(t, w["maxActions"]), 1) || len(n6wBasis(t, w)) != 0 {
		t.Errorf("%v", w)
	}
}

// One undecidable construct is enough to mark the envelope approximate.
func TestK3xDelegationEnvelopeOneUndecidableIsApproximate(t *testing.T) {
	pol := map[string]any{"predicates": []any{map[string]any{"verb": "pay", "resource": "re:^x"}}, "caveats": []any{}}
	if und := anlToModel(pol)["undecidable"].([]any); len(und) != 1 {
		t.Fatalf("fixture: want exactly one undecidable construct, got %v", und)
	}
	out := anlDelegationEnvelope([]any{pol}, nil)
	reason, _ := out["reason"].(string)
	if out["approximate"] != true || !strings.HasPrefix(reason, "over-approximated (") {
		t.Errorf("%v", out)
	}
}
