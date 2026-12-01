package pca

import (
	"math"
	"reflect"
	"testing"
	"time"
)

// k17xRestore snapshots every test seam and returns the function that puts them back.
func k17xRestore() func() {
	a, b, c, d, e, f, g, h, i, j, k := invArbChain, invVerifyChain, invAllocationsMonotone, invEvaluatePredicates, invEvaluateCaveats,
		invRiskScore, invRiskCost, invAdmit, invValidateRiskPolicy, invEvalTri, invCaveatSatisfied
	return func() {
		invArbChain, invVerifyChain, invAllocationsMonotone, invEvaluatePredicates, invEvaluateCaveats = a, b, c, d, e
		invRiskScore, invRiskCost, invAdmit, invValidateRiskPolicy, invEvalTri, invCaveatSatisfied = f, g, h, i, j, k
	}
}

// A risk score of exactly 0 is inside [0, 1] for both the input and the worsened input.
func TestK17xRiskMonotoneAcceptsAZeroScore(t *testing.T) {
	defer k17xRestore()()
	invRiskScore = func(RiskInputs, RiskWeights) float64 { return 0 }
	if !InvRiskMonotone(NewInvRng(3)) {
		t.Fatal("a zero score is a legal risk")
	}
	invRiskScore = func(RiskInputs, RiskWeights) float64 { return 1 }
	if !InvRiskMonotone(NewInvRng(3)) {
		t.Fatal("a score of one is a legal risk")
	}
}

func k17xScoreOnce(first float64) func(RiskInputs, RiskWeights) float64 {
	done := false
	return func(RiskInputs, RiskWeights) float64 {
		if !done {
			done = true
			return first
		}
		return 0
	}
}

func k17xCumulativeFakes() {
	invRiskCost = func(float64, float64) float64 { return 0 }
	invAdmit = func(float64, TrustBudget, RiskPolicy) Admission { return Admission{Metered: true, T: 1} }
}

// The kappa*sum <= bMax + 1e-6 clause holds with equality: a total whose product is exactly bMax+1e-6 is within tolerance.
func TestK17xCumulativeBudgetToleranceIsInclusive(t *testing.T) {
	defer k17xRestore()()
	k17xCumulativeFakes()
	for seed := uint64(1); seed <= 400; seed++ {
		p := InvArbRiskPolicy(NewInvRng(seed))
		if p.Kappa < 2 || p.BMax < 1 {
			continue
		}
		limit := p.BMax + 1e-6
		bound := SafetyBound(p.BMax, p.Kappa)
		s := limit / p.Kappa
		for i := 0; i < 8; i++ {
			s = math.Nextafter(s, math.Inf(-1))
		}
		for i := 0; i < 17; i++ {
			s = math.Nextafter(s, math.Inf(1))
			if float64(p.Kappa*s) == limit && s <= bound+1e-6 {
				invRiskScore = k17xScoreOnce(s)
				if !InvCumulativeBudgetBound(NewInvRng(seed)) {
					t.Fatalf("seed %d: kappa*sum equal to bMax+1e-6 is within the tolerance", seed)
				}
				return
			}
		}
	}
	t.Fatal("precondition: no policy with an exactly representable edge was found")
}

// The sum <= bound + 1e-6 clause holds with equality too.
func TestK17xCumulativeSafetyBoundToleranceIsInclusive(t *testing.T) {
	defer k17xRestore()()
	k17xCumulativeFakes()
	for seed := uint64(1); seed <= 400; seed++ {
		p := InvArbRiskPolicy(NewInvRng(seed))
		if p.Kappa < 0.01 || p.Kappa > 0.9 || p.BMax < 1 {
			continue
		}
		bound := SafetyBound(p.BMax, p.Kappa)
		s := bound + 1e-6
		if !(float64(p.Kappa*s) <= p.BMax+1e-6) {
			continue
		}
		invRiskScore = k17xScoreOnce(s)
		if !InvCumulativeBudgetBound(NewInvRng(seed)) {
			t.Fatalf("seed %d: a total equal to the safety bound + 1e-6 is within the tolerance", seed)
		}
		return
	}
	t.Fatal("precondition: no suitable policy was found")
}

// A tri-state verdict of true on a leaf or a group the property treats as undecidable is a violation.
func TestK17xFailClosedPropertiesRejectATrueVerdict(t *testing.T) {
	if !InvUndecidableLeafFailsClosed(NewInvRng(1)) || !InvUndecidableGroupsFailClosed(NewInvRng(1)) {
		t.Fatal("precondition: the real core fails closed")
	}
	defer k17xRestore()()
	invEvalTri = func(any, map[string]any, *regexBudget) int { return triTrue }
	if InvUndecidableLeafFailsClosed(NewInvRng(1)) {
		t.Fatal("a true verdict on an undecidable leaf is a violation")
	}
	if InvUndecidableGroupsFailClosed(NewInvRng(1)) {
		t.Fatal("a true verdict on an undecidable group is a violation")
	}
}

func TestK17xUnknownCaveatTypeSatisfiedIsAViolation(t *testing.T) {
	if !InvUnknownCaveatTypeDenies(NewInvRng(1)) {
		t.Fatal("precondition: the real core denies an unknown caveat type")
	}
	defer k17xRestore()()
	invCaveatSatisfied = func(any, map[string]any) bool { return true }
	if InvUnknownCaveatTypeDenies(NewInvRng(1)) {
		t.Fatal("a satisfied unknown caveat type is a violation")
	}
	invCaveatSatisfied = caveatSatisfied
	invEvaluateCaveats = func(any, map[string]any) (bool, []string) { return true, nil }
	if InvUnknownCaveatTypeDenies(NewInvRng(1)) {
		t.Fatal("a caveat set with an unknown type that evaluates ok is a violation")
	}
}

// An unknown-type draw that collides with a known type is redrawn from the same stream with the same bounds.
func TestK17xUnknownCaveatTypeRedrawsAKnownType(t *testing.T) {
	for seed := uint64(1); seed <= 300; seed++ {
		first := invString(NewInvRng(seed), 1, 12)
		if invKnownCaveatTypes[first] {
			t.Fatalf("precondition: seed %d already draws a known type", seed)
		}
		invKnownCaveatTypes[first] = true
		ref := NewInvRng(seed)
		want := kStr(ref, 1, 12)
		for invKnownCaveatTypes[want] {
			want = kStr(ref, 1, 12)
		}
		ref.Int(0, 10_000_000)
		r := NewInvRng(seed)
		done := make(chan bool, 1)
		go func() { done <- InvUnknownCaveatTypeDenies(r) }()
		select {
		case ok := <-done:
			delete(invKnownCaveatTypes, first)
			if !ok || r.s != ref.s {
				t.Fatalf("seed %d: ok %v, state %x want %x", seed, ok, r.s, ref.s)
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("seed %d: a known type is never redrawn", seed)
		}
	}
}

func TestK17xForgedChainPropertyBranches(t *testing.T) {
	defer k17xRestore()()
	invArbChain = func(*InvRng) (*InvariantChain, error) { return nil, errTest17 }
	if InvForgedChainRejected(NewInvRng(1)) {
		t.Fatal("a chain that cannot be built is a violation")
	}
	invArbChain = InvArbChain
	invVerifyChain = func([]any, string, bool) (string, bool) { return "bad", false }
	if InvForgedChainRejected(NewInvRng(1)) {
		t.Fatal("a legal chain that does not verify is a violation")
	}
}

type k17xErr string

func (e k17xErr) Error() string { return string(e) }

const errTest17 = k17xErr("k17x: no chain")

// The tamper attack appends a forged caveat to a capability of the chain it hands the verifier.
func TestK17xForgedChainTamperAppendsACaveat(t *testing.T) {
	defer k17xRestore()()
	var second []any
	calls := 0
	invVerifyChain = func(c []any, _ string, _ bool) (string, bool) {
		calls++
		if calls == 1 {
			return "", true
		}
		second = c
		return "", false
	}
	marker := map[string]any{"type": "expires", "at": invNum(999)}
	tampered := 0
	for seed := uint64(1); seed <= 400; seed++ {
		calls, second = 0, nil
		if !InvForgedChainRejected(NewInvRng(seed)) {
			t.Fatalf("seed %d: a chain the verifier rejects is a rejected forgery", seed)
		}
		for _, c := range second {
			cv, _ := c.(map[string]any)["caveats"].([]any)
			if len(cv) > 0 && reflect.DeepEqual(cv[len(cv)-1], marker) {
				tampered++
				break
			}
		}
	}
	if tampered == 0 {
		t.Fatal("no run tampered a caveat into the chain")
	}
}

// When the auxiliary key is the chain's own root issuer, the wrong-root attack is inapplicable and the property holds.
func TestK17xForgedChainWrongRootIssuerThatIsTheRoot(t *testing.T) {
	defer k17xRestore()()
	invVerifyChain = func([]any, string, bool) (string, bool) { return "", true }
	for seed := uint64(1); seed <= 3000; seed++ {
		rr := NewInvRng(seed)
		mutation := invPick(rr, invMutations)
		rr.Int(0, 1_000_000)
		if mutation != "wrong-root-issuer" {
			continue
		}
		aux, err := InvariantKeyPairFromSeed(InvArbSeed32(rr))
		if err != nil {
			t.Fatal(err)
		}
		invArbChain = func(*InvRng) (*InvariantChain, error) {
			return &InvariantChain{Caps: []map[string]any{{"caveats": []any{}}}, Predicates: []any{}, RootIssuer: aux.Pub}, nil
		}
		if !InvForgedChainRejected(NewInvRng(seed)) {
			t.Fatalf("seed %d: the auxiliary key is the root, so there is no wrong root to try", seed)
		}
		return
	}
	t.Fatal("precondition: no seed draws the wrong-root attack")
}

// The garbage chain is six random strings per capability, drawn in a fixed order and length.
func TestK17xGarbageChainDrawsMatchTheReference(t *testing.T) {
	defer k17xRestore()()
	var got []any
	invVerifyChain = func(c []any, _ string, _ bool) (string, bool) { got = c; return "", false }
	for seed := uint64(1); seed <= 300; seed++ {
		got = nil
		r := NewInvRng(seed)
		if !InvGarbageChainRejected(r) {
			t.Fatalf("seed %d: a chain the verifier rejects is a rejected garbage chain", seed)
		}
		ref := NewInvRng(seed)
		want := make([]any, ref.Int(0, 4))
		for i := range want {
			want[i] = map[string]any{"id": kStr(ref, 0, 10), "issuer": kStr(ref, 0, 10), "holder": kStr(ref, 0, 10),
				"caveats": []any{map[string]any{"type": kStr(ref, 0, 10)}}, "body_digest": kStr(ref, 0, 10), "sig": kStr(ref, 0, 10)}
		}
		if !reflect.DeepEqual(got, want) || r.s != ref.s {
			t.Fatalf("seed %d: chain %#v want %#v (state %x want %x)", seed, got, want, r.s, ref.s)
		}
	}
}

// Determinism compares every repeatable quantity with itself: any one that differs between two calls is a violation.
func TestK17xDeterminismFlagsEveryNondeterministicQuantity(t *testing.T) {
	if !InvDeterminism(NewInvRng(5)) {
		t.Fatal("precondition: the real core is deterministic")
	}
	defer k17xRestore()()
	n := 0.0
	invRiskScore = func(RiskInputs, RiskWeights) float64 { n++; return n }
	if InvDeterminism(NewInvRng(5)) {
		t.Fatal("a risk score that changes between calls is a violation")
	}
	invRiskScore = RiskScore
	t3 := 0
	invAdmit = func(float64, TrustBudget, RiskPolicy) Admission { t3++; return Admission{T: t3} }
	if InvDeterminism(NewInvRng(5)) {
		t.Fatal("an admission that changes between calls is a violation")
	}
}
