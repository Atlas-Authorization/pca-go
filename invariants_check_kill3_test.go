package pca

import (
	"errors"
	"testing"
)

// These tests swap one core function at a time (via the invariants test seams) for a deliberately broken fake, so each property's
// violation branch is reached. None is parallel; every swap is restored with defer.

func n5uRestore() func() {
	a, b, c, d, e, f, g, h, i := invArbChain, invVerifyChain, invAllocationsMonotone, invEvaluatePredicates, invEvaluateCaveats,
		invRiskScore, invRiskCost, invAdmit, invValidateRiskPolicy
	return func() {
		invArbChain, invVerifyChain, invAllocationsMonotone, invEvaluatePredicates, invEvaluateCaveats = a, b, c, d, e
		invRiskScore, invRiskCost, invAdmit, invValidateRiskPolicy = f, g, h, i
	}
}

func n5uCav(k string) map[string]any { return map[string]any{"k": k} }

func n5uBudgetAlloc(lim float64) map[string]any {
	return map[string]any{"type": "budget_alloc", "limit": lim}
}

// n5uBenign installs fakes that accept everything, and a chain builder over the given per-cap caveat lists.
func n5uBenign(caveats ...[]any) {
	caps := make([]map[string]any, len(caveats))
	for i, c := range caveats {
		caps[i] = map[string]any{"caveats": c}
	}
	invArbChain = func(*InvRng) (*InvariantChain, error) {
		return &InvariantChain{Caps: caps, Predicates: []any{}, RootIssuer: "root"}, nil
	}
	invVerifyChain = func([]any, string, bool) (string, bool) { return "", true }
	invAllocationsMonotone = func(any) (string, bool) { return "", true }
	invEvaluatePredicates = func(any, map[string]any) bool { return true }
	invEvaluateCaveats = func(any, map[string]any) (bool, []string) { return true, nil }
}

func TestN5uAttenuationBenignBaselinePasses(t *testing.T) {
	defer n5uRestore()()
	n5uBenign([]any{n5uCav("a")}, []any{n5uCav("a"), n5uCav("b")})
	if !InvAttenuationMonotonicity(NewInvRng(1)) {
		t.Fatal("a legal attenuating chain under accepting fakes upholds the property")
	}
}

func TestN5uAttenuationChainBuildErrorFails(t *testing.T) {
	defer n5uRestore()()
	n5uBenign([]any{n5uCav("a")})
	invArbChain = func(*InvRng) (*InvariantChain, error) { return nil, errors.New("boom") }
	if InvAttenuationMonotonicity(NewInvRng(1)) {
		t.Fatal("a chain that cannot be built is a violation")
	}
}

func TestN5uAttenuationUnverifiableChainFails(t *testing.T) {
	defer n5uRestore()()
	n5uBenign([]any{n5uCav("a")})
	invVerifyChain = func([]any, string, bool) (string, bool) { return "bad", false }
	if InvAttenuationMonotonicity(NewInvRng(1)) {
		t.Fatal("a chain that does not verify is a violation")
	}
}

func TestN5uAttenuationChildDropsCaveatsFails(t *testing.T) {
	defer n5uRestore()()
	n5uBenign([]any{n5uCav("a"), n5uCav("b")}, []any{n5uCav("a")})
	if InvAttenuationMonotonicity(NewInvRng(1)) {
		t.Fatal("a child with fewer caveats than its parent is a violation")
	}
}

func TestN5uAttenuationChildRewritesCaveatFails(t *testing.T) {
	defer n5uRestore()()
	n5uBenign([]any{n5uCav("a"), n5uCav("b")}, []any{n5uCav("a"), n5uCav("c")})
	if InvAttenuationMonotonicity(NewInvRng(1)) {
		t.Fatal("a child that rewrites a parent caveat is a violation")
	}
}

func TestN5uAttenuationNonMonotoneAllocationsFail(t *testing.T) {
	defer n5uRestore()()
	n5uBenign([]any{n5uCav("a")})
	invAllocationsMonotone = func(any) (string, bool) { return "grew", false }
	if InvAttenuationMonotonicity(NewInvRng(1)) {
		t.Fatal("allocations that are not monotone are a violation")
	}
}

func TestN5uAttenuationGrowingBudgetAllocLimitFails(t *testing.T) {
	defer n5uRestore()()
	n5uBenign([]any{n5uBudgetAlloc(5), n5uBudgetAlloc(10)})
	if InvAttenuationMonotonicity(NewInvRng(1)) {
		t.Fatal("a budget_alloc limit that grows is a violation")
	}
	n5uBenign([]any{n5uBudgetAlloc(10), n5uBudgetAlloc(5)})
	if !InvAttenuationMonotonicity(NewInvRng(1)) {
		t.Fatal("a shrinking budget_alloc limit is legal")
	}
}

func TestN5uAttenuationWideningVerdictFails(t *testing.T) {
	defer n5uRestore()()
	n5uBenign([]any{n5uCav("a")}, []any{n5uCav("a")})
	n := 0
	invEvaluateCaveats = func(any, map[string]any) (bool, []string) { n++; return n%2 == 0, nil } // false at the root, true at the leaf
	if InvAttenuationMonotonicity(NewInvRng(1)) {
		t.Fatal("a verdict that goes false then true down the chain is a widening")
	}
}

func n5uPolicySeed() (*InvRng, RiskPolicy) {
	return NewInvRng(7), InvArbRiskPolicy(NewInvRng(7))
}

func TestN5uAdmissionBenignBaselinePasses(t *testing.T) {
	defer n5uRestore()()
	invRiskCost = func(float64, float64) float64 { return 0 }
	invAdmit = func(float64, TrustBudget, RiskPolicy) Admission { return Admission{} }
	if !InvAdmissionSoundness(NewInvRng(7)) {
		t.Fatal("a non-admitting decision with the real safety bound upholds the property")
	}
}

func TestN5uAdmissionInvalidPolicyFails(t *testing.T) {
	defer n5uRestore()()
	invValidateRiskPolicy = func(RiskPolicy) string { return "bad policy" }
	if InvAdmissionSoundness(NewInvRng(7)) {
		t.Fatal("a policy the validator rejects is a violation")
	}
}

func TestN5uAdmissionMeteredAtHumanTierFails(t *testing.T) {
	defer n5uRestore()()
	invRiskCost = func(float64, float64) float64 { return 0 }
	invAdmit = func(float64, TrustBudget, RiskPolicy) Admission { return Admission{Metered: true, T: 3} }
	if InvAdmissionSoundness(NewInvRng(7)) {
		t.Fatal("a metered decision at t=3 is a violation")
	}
}

func TestN5uAdmissionMeteredUncoveredCostFails(t *testing.T) {
	defer n5uRestore()()
	invRiskCost = func(float64, float64) float64 { return 1e9 }
	invAdmit = func(float64, TrustBudget, RiskPolicy) Admission { return Admission{Metered: true, T: 1} }
	if InvAdmissionSoundness(NewInvRng(7)) {
		t.Fatal("a metered decision whose cost exceeds the budget is a violation")
	}
}

func TestN5uAdmissionAdmitShapeFails(t *testing.T) {
	defer n5uRestore()()
	invRiskCost = func(float64, float64) float64 { return 0 }
	for _, adm := range []Admission{
		{Admit: true, Metered: true, T: 2},
		{Admit: true, Metered: false, T: 1},
	} {
		adm := adm
		invAdmit = func(float64, TrustBudget, RiskPolicy) Admission { return adm }
		if InvAdmissionSoundness(NewInvRng(7)) {
			t.Fatalf("an admit that is not exactly metered t=1 is a violation: %+v", adm)
		}
	}
	invAdmit = func(float64, TrustBudget, RiskPolicy) Admission { return Admission{Admit: true, Metered: true, T: 1} }
	if !InvAdmissionSoundness(NewInvRng(7)) {
		t.Fatal("an admit at metered t=1 with a covered cost is legal")
	}
}

func n5uCumulativeFakes() {
	invRiskCost = func(float64, float64) float64 { return 0 }
	invAdmit = func(float64, TrustBudget, RiskPolicy) Admission { return Admission{Metered: true, T: 1} }
}

func TestN5uCumulativeUncoveredDebitFails(t *testing.T) {
	defer n5uRestore()()
	n5uCumulativeFakes()
	invRiskScore = func(RiskInputs, RiskWeights) float64 { return 0 }
	if !InvCumulativeBudgetBound(NewInvRng(7)) {
		t.Fatal("zero-risk metered actions with zero cost are legal")
	}
	invRiskCost = func(float64, float64) float64 { return 1e9 }
	if InvCumulativeBudgetBound(NewInvRng(7)) {
		t.Fatal("a debit the budget cannot cover is a violation")
	}
}

func TestN5uCumulativeTotalRiskBoundEdge(t *testing.T) {
	defer n5uRestore()()
	n5uCumulativeFakes()
	_, policy := n5uPolicySeed()
	if policy.BMax < 0.01 || policy.Kappa <= 0 {
		t.Fatalf("seed precondition: policy %+v", policy)
	}
	bound := SafetyBound(policy.BMax, policy.Kappa)
	first := true
	scale := 1.0
	invRiskScore = func(RiskInputs, RiskWeights) float64 {
		if first {
			first = false
			return bound * scale
		}
		return 0
	}
	// Exactly at the bound the total is within the 1e-6 tolerance on both clauses: legal.
	if !InvCumulativeBudgetBound(NewInvRng(7)) {
		t.Fatal("total admitted risk exactly at bMax/kappa is legal")
	}
	first, scale = true, 2.0
	if InvCumulativeBudgetBound(NewInvRng(7)) {
		t.Fatal("total admitted risk above bMax/kappa is a violation")
	}
}
