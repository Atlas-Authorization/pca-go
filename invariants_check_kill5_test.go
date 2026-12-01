package pca

import (
	"fmt"
	"math"
	"reflect"
	"testing"
)

// p4xRestore snapshots every invariants test seam (including the decide/when seams) and returns the function that restores them.
func p4xRestore() func() {
	back := k17xRestore()
	d, w := invDecideClauses, invWhenMatches
	return func() {
		back()
		invDecideClauses, invWhenMatches = d, w
	}
}

func p4xSeed32(r *InvRng) {
	for i := 0; i < 32; i++ {
		r.U64()
	}
}

// The chain generator draws 1-4 root specs, 0-5 hops of 0-3 specs each, then the predicate list, in that order.
func TestP4xChainGeneratorDrawsMatchTheReference(t *testing.T) {
	for i := uint64(0); i < 300; i++ {
		a, b := NewInvRng(i*7919+1), NewInvRng(i*7919+1)
		if _, err := InvArbChain(a); err != nil {
			t.Fatalf("seed %d: %v", i, err)
		}
		p4xSeed32(b)
		p4xSeed32(b)
		for j := b.Int(1, 4); j > 0; j-- {
			kSpec(b)
		}
		for h := b.Int(0, 5); h > 0; h-- {
			p4xSeed32(b)
			for j := b.Int(0, 3); j > 0; j-- {
				kSpec(b)
			}
		}
		kPredList(b)
		if a.s != b.s {
			t.Fatalf("seed %d: state %x want %x", i, a.s, b.s)
		}
	}
}

// The cumulative property draws a risk policy and then 1-40 risk inputs.
func TestP4xCumulativeDrawsMatchTheReference(t *testing.T) {
	for i := uint64(0); i < 300; i++ {
		a, b := NewInvRng(i*7919+1), NewInvRng(i*7919+1)
		if !InvCumulativeBudgetBound(a) {
			t.Fatalf("seed %d: the real core upholds the property", i)
		}
		kPolicy(b)
		for j := b.Int(1, 40); j > 0; j-- {
			kInputs(b)
		}
		if a.s != b.s {
			t.Fatalf("seed %d: state %x want %x", i, a.s, b.s)
		}
	}
}

// The budget the property starts from is max(0, bMax), and a debit of the whole budget leaves exactly 0.
func TestP4xCumulativeBudgetTrajectory(t *testing.T) {
	defer p4xRestore()()
	for seed := uint64(1); seed <= 400; seed++ {
		policy := InvArbRiskPolicy(NewInvRng(seed))
		if policy.BMax >= 0.9 {
			continue
		}
		var seen []float64
		invRiskScore = func(RiskInputs, RiskWeights) float64 { return 0 }
		invAdmit = func(_ float64, b TrustBudget, _ RiskPolicy) Admission {
			seen = append(seen, b.B)
			return Admission{Metered: true, T: 1}
		}
		invRiskCost = func(float64, float64) float64 { return seen[len(seen)-1] }
		if !InvCumulativeBudgetBound(NewInvRng(seed)) {
			t.Fatalf("seed %d: debiting exactly the budget is legal", seed)
		}
		if len(seen) < 2 {
			continue
		}
		if seen[0] != math.Max(0, policy.BMax) {
			t.Fatalf("seed %d: first budget %v want %v", seed, seen[0], policy.BMax)
		}
		for i := 1; i < len(seen); i++ {
			if seen[i] != 0 {
				t.Fatalf("seed %d: budget after a full debit = %v", seed, seen[i])
			}
		}
		return
	}
	t.Fatal("precondition: no seed with bMax < 0.9 and two or more actions")
}

// A cost exactly equal to budget + 1e-9 is covered (the comparison is inclusive).
func TestP4xCumulativeCostAtTheToleranceEdgeIsCovered(t *testing.T) {
	defer p4xRestore()()
	_, policy := n5uPolicySeed()
	b0 := math.Max(0, policy.BMax)
	first := true
	invRiskScore = func(RiskInputs, RiskWeights) float64 { return 0 }
	invAdmit = func(float64, TrustBudget, RiskPolicy) Admission { return Admission{Metered: true, T: 1} }
	invRiskCost = func(float64, float64) float64 {
		if first {
			first = false
			return b0 + invEps
		}
		return 0
	}
	if !InvCumulativeBudgetBound(NewInvRng(7)) {
		t.Fatal("a cost equal to the budget plus the tolerance is covered")
	}
}

// An admit whose cost is exactly the budget plus half the tolerance is covered: the tolerance is added, not subtracted.
func TestP4xAdmissionToleranceIsAddedToTheBudget(t *testing.T) {
	defer n5uRestore()()
	r := NewInvRng(7)
	InvArbRiskPolicy(r)
	InvArbRiskInputs(r)
	budget := InvArbTrustBudget(r)
	invRiskCost = func(float64, float64) float64 { return budget.B + 0.5e-9 }
	invAdmit = func(float64, TrustBudget, RiskPolicy) Admission { return Admission{Admit: true, Metered: true, T: 1} }
	if !InvAdmissionSoundness(NewInvRng(7)) {
		t.Fatal("a metered admit whose cost is within the tolerance of the budget is legal")
	}
}

// A score outside [0, 1] is a violation even when the worsened score is back inside; the worsened score is checked against both ends.
func TestP4xRiskMonotoneRangeChecks(t *testing.T) {
	defer p4xRestore()()
	seq := func(vals ...float64) func(RiskInputs, RiskWeights) float64 {
		i := 0
		return func(RiskInputs, RiskWeights) float64 {
			v := vals[i%len(vals)]
			i++
			return v
		}
	}
	for _, c := range []struct {
		name string
		vals []float64
		want bool
	}{
		{"input below zero", []float64{-0.5, 0}, false},
		{"input above one", []float64{1.5, 1}, false},
		{"worsened above one", []float64{0.5, 2}, false},
		{"worsened below the input", []float64{0.5, 0.25}, false},
		{"worsened inside and higher", []float64{0.5, 0.7}, true},
	} {
		invRiskScore = seq(c.vals...)
		if got := InvRiskMonotone(NewInvRng(3)); got != c.want {
			t.Errorf("%s: got %v want %v", c.name, got, c.want)
		}
	}
}

// Only budget_alloc caveats count towards the shrinking-limit rule; other caveats that carry a limit are skipped without ending the scan.
func TestP4xAttenuationOnlyBudgetAllocLimitsCount(t *testing.T) {
	defer n5uRestore()()
	other := func(lim float64) map[string]any { return map[string]any{"type": "other", "limit": lim} }
	n5uBenign([]any{other(5), other(10)})
	if !InvAttenuationMonotonicity(NewInvRng(1)) {
		t.Fatal("limits on caveats that are not budget_alloc are ignored")
	}
	n5uBenign([]any{n5uCav("x"), n5uBudgetAlloc(5), n5uBudgetAlloc(10)})
	if InvAttenuationMonotonicity(NewInvRng(1)) {
		t.Fatal("a growing budget_alloc limit after a non-budget caveat is still a violation")
	}
}

// The per-hop verdict combines the predicates and the caveats: a predicate that denies the root but allows the leaf is a widening.
func TestP4xAttenuationPredicateVerdictCounts(t *testing.T) {
	defer n5uRestore()()
	n5uBenign([]any{n5uCav("a")}, []any{n5uCav("a"), n5uCav("b")})
	n := 0
	invEvaluatePredicates = func(any, map[string]any) bool { n++; return n%2 == 0 }
	if InvAttenuationMonotonicity(NewInvRng(1)) {
		t.Fatal("predicates that deny the root and allow the leaf are a widening")
	}
}

// ---- the forged-chain property, run against a verifier that records what it is handed ----

type p4xCall struct {
	caps []any
	root string
}

// p4xForged runs the property over a fixed chain: the verifier accepts the first call (the legal chain) and answers accept afterwards.
func p4xForged(chain *InvariantChain, seed uint64, accept bool) (bool, []p4xCall) {
	invArbChain = func(*InvRng) (*InvariantChain, error) { return chain, nil }
	var calls []p4xCall
	n := 0
	invVerifyChain = func(c []any, root string, _ bool) (string, bool) {
		n++
		if n == 1 {
			return "", true
		}
		calls = append(calls, p4xCall{c, root})
		return "", accept
	}
	return InvForgedChainRejected(NewInvRng(seed)), calls
}

// p4xChain finds a real chain with n capabilities whose leaf carries at least minLeaf caveats.
func p4xChain(t *testing.T, n, minLeaf int) *InvariantChain {
	t.Helper()
	for s := uint64(1); s <= 4000; s++ {
		c, err := InvArbChain(NewInvRng(s))
		if err == nil && len(c.Caps) == n && len(invCapCaveats(c.Caps[n-1])) >= minLeaf {
			return c
		}
	}
	t.Fatalf("precondition: no chain with %d capabilities and %d leaf caveats", n, minLeaf)
	return nil
}

// p4xEach runs every seed that draws the given mutation and hands the property verdict and the chain the verifier saw to f.
func p4xEach(t *testing.T, mut string, chain *InvariantChain, accept bool, f func(seed uint64, pick int, aux *InvariantKeyPair, ret bool, calls []p4xCall)) {
	t.Helper()
	runs := 0
	for s := uint64(1); s <= 900; s++ {
		rr := NewInvRng(s)
		if invPick(rr, invMutations) != mut {
			continue
		}
		pick := rr.Int(0, 1_000_000)
		aux, err := InvariantKeyPairFromSeed(InvArbSeed32(rr))
		if err != nil {
			t.Fatal(err)
		}
		ret, calls := p4xForged(chain, s, accept)
		f(s, pick, aux, ret, calls)
		runs++
	}
	if runs == 0 {
		t.Fatalf("precondition: no seed draws %s", mut)
	}
}

// p4xSame fails unless every capability except skip is unchanged (canonical hash).
func p4xSame(t *testing.T, seed uint64, got []any, chain *InvariantChain, skip int) {
	t.Helper()
	for i, c := range got {
		if i == skip || i >= len(chain.Caps) {
			continue
		}
		if invHash(c) != invHash(chain.Caps[i]) {
			t.Fatalf("seed %d: capability %d changed but only %d should", seed, i, skip)
		}
	}
}

func p4xOne(t *testing.T, seed uint64, calls []p4xCall, chain *InvariantChain) []any {
	t.Helper()
	if len(calls) != 1 {
		t.Fatalf("seed %d: verifier calls after the legal chain = %d want 1", seed, len(calls))
	}
	if calls[0].root != chain.RootIssuer {
		t.Fatalf("seed %d: verified against root %q want %q", seed, calls[0].root, chain.RootIssuer)
	}
	return calls[0].caps
}

func TestP4xForgedTamperAppendsTheMarkerToTheDrawnCapability(t *testing.T) {
	defer p4xRestore()()
	chain := p4xChain(t, 3, 2)
	marker := map[string]any{"type": "expires", "at": invNum(999)}
	p4xEach(t, "tamper-caveat", chain, true, func(s uint64, pick int, _ *InvariantKeyPair, ret bool, calls []p4xCall) {
		if ret {
			t.Fatalf("seed %d: an accepted forgery is a violation", s)
		}
		caps := p4xOne(t, s, calls, chain)
		idx := pick % 3
		cv := caps[idx].(map[string]any)["caveats"].([]any)
		if len(cv) != len(invCapCaveats(chain.Caps[idx]))+1 || !reflect.DeepEqual(cv[len(cv)-1], marker) {
			t.Fatalf("seed %d: capability %d caveats %#v", s, idx, cv)
		}
		p4xSame(t, s, caps, chain, idx)
	})
}

func TestP4xForgedDropLeafCaveatRemovesExactlyTheLastOne(t *testing.T) {
	defer p4xRestore()()
	chain := p4xChain(t, 3, 2)
	p4xEach(t, "drop-leaf-caveat", chain, true, func(s uint64, _ int, _ *InvariantKeyPair, ret bool, calls []p4xCall) {
		if ret {
			t.Fatalf("seed %d: an accepted forgery is a violation", s)
		}
		caps := p4xOne(t, s, calls, chain)
		orig := invCapCaveats(chain.Caps[2])
		cv := caps[2].(map[string]any)["caveats"].([]any)
		if len(cv) != len(orig)-1 {
			t.Fatalf("seed %d: leaf caveats %d want %d", s, len(cv), len(orig)-1)
		}
		for i := range cv {
			if invHash(cv[i]) != invHash(orig[i]) {
				t.Fatalf("seed %d: caveat %d changed", s, i)
			}
		}
		p4xSame(t, s, caps, chain, 2)
	})
}

func TestP4xForgedDropLeafCaveatEdgeLeaves(t *testing.T) {
	defer p4xRestore()()
	hb := func(cv []any) *InvariantChain {
		return &InvariantChain{Caps: []map[string]any{{"caveats": cv}}, Predicates: []any{}, RootIssuer: "r"}
	}
	// a leaf with a single caveat still has it dropped
	p4xEach(t, "drop-leaf-caveat", hb([]any{map[string]any{"type": "expires", "at": invNum(5)}}), true,
		func(s uint64, _ int, _ *InvariantKeyPair, ret bool, calls []p4xCall) {
			if ret || len(calls) != 1 {
				t.Fatalf("seed %d: one-caveat leaf: ret %v calls %d", s, ret, len(calls))
			}
			if cv := calls[0].caps[0].(map[string]any)["caveats"].([]any); len(cv) != 0 {
				t.Fatalf("seed %d: leaf caveats %v", s, cv)
			}
		})
	// a leaf with no caveats leaves nothing to drop: the attack is inapplicable and nothing is verified
	p4xEach(t, "drop-leaf-caveat", hb([]any{}), true, func(s uint64, _ int, _ *InvariantKeyPair, ret bool, calls []p4xCall) {
		if !ret || len(calls) != 0 {
			t.Fatalf("seed %d: empty leaf: ret %v calls %d", s, ret, len(calls))
		}
	})
}

func TestP4xForgedSwapHolderWritesTheAuxiliaryKey(t *testing.T) {
	defer p4xRestore()()
	chain := p4xChain(t, 3, 1)
	p4xEach(t, "swap-holder", chain, true, func(s uint64, pick int, aux *InvariantKeyPair, ret bool, calls []p4xCall) {
		if ret {
			t.Fatalf("seed %d: an accepted forgery is a violation", s)
		}
		caps := p4xOne(t, s, calls, chain)
		idx := pick % 3
		if got, _ := caps[idx].(map[string]any)["holder"].(string); got != aux.Pub {
			t.Fatalf("seed %d: holder %q want %q", s, got, aux.Pub)
		}
		p4xSame(t, s, caps, chain, idx)
	})
}

func TestP4xForgedBreakParentTargetsTheDrawnCapabilityFromTheSecond(t *testing.T) {
	defer p4xRestore()()
	bogus := invHash(map[string]any{"bogus": "x", "tag": "not-a-real-parent"})
	chain := p4xChain(t, 3, 1)
	p4xEach(t, "break-parent", chain, true, func(s uint64, pick int, _ *InvariantKeyPair, ret bool, calls []p4xCall) {
		if ret {
			t.Fatalf("seed %d: an accepted forgery is a violation", s)
		}
		caps := p4xOne(t, s, calls, chain)
		target := max(1, pick%3)
		if got, _ := caps[target].(map[string]any)["parent"].(string); got != bogus {
			t.Fatalf("seed %d: capability %d parent %q want %q", s, target, got, bogus)
		}
		p4xSame(t, s, caps, chain, target)
	})
	// two capabilities: the second is broken, and the attack applies
	two := p4xChain(t, 2, 1)
	p4xEach(t, "break-parent", two, true, func(s uint64, _ int, _ *InvariantKeyPair, ret bool, calls []p4xCall) {
		if ret || len(calls) != 1 {
			t.Fatalf("seed %d: two-capability chain: ret %v calls %d", s, ret, len(calls))
		}
	})
	// one capability has no parent to break: inapplicable, nothing verified
	one := p4xChain(t, 1, 1)
	p4xEach(t, "break-parent", one, true, func(s uint64, _ int, _ *InvariantKeyPair, ret bool, calls []p4xCall) {
		if !ret || len(calls) != 0 {
			t.Fatalf("seed %d: one-capability chain: ret %v calls %d", s, ret, len(calls))
		}
	})
}

func TestP4xForgedBadSigIsTheAuxiliarySignatureOfFourBytes(t *testing.T) {
	defer p4xRestore()()
	chain := p4xChain(t, 3, 1)
	p4xEach(t, "bad-sig", chain, true, func(s uint64, pick int, aux *InvariantKeyPair, ret bool, calls []p4xCall) {
		if ret {
			t.Fatalf("seed %d: an accepted forgery is a violation", s)
		}
		caps := p4xOne(t, s, calls, chain)
		idx := pick % 3
		want := b64.EncodeToString(aux.Signer.Sign([]byte{1, 2, 3, 4}))
		if got, _ := caps[idx].(map[string]any)["sig"].(string); got != want {
			t.Fatalf("seed %d: sig %q want %q", s, got, want)
		}
		p4xSame(t, s, caps, chain, idx)
	})
}

func TestP4xForgedSuiteMismatchSetsTheAlgorithm(t *testing.T) {
	defer p4xRestore()()
	chain := p4xChain(t, 3, 1)
	p4xEach(t, "suite-mismatch", chain, true, func(s uint64, pick int, _ *InvariantKeyPair, ret bool, calls []p4xCall) {
		if ret {
			t.Fatalf("seed %d: an accepted forgery is a violation", s)
		}
		caps := p4xOne(t, s, calls, chain)
		idx := pick % 3
		if got, _ := caps[idx].(map[string]any)["alg"].(string); got != "ml-dsa-65" {
			t.Fatalf("seed %d: alg %q", s, got)
		}
		p4xSame(t, s, caps, chain, idx)
	})
}

func TestP4xForgedHopIsDelegatedFromTheLeaf(t *testing.T) {
	defer p4xRestore()()
	chain := p4xChain(t, 3, 1)
	leafHash, err := CapHash(chain.Caps[2])
	if err != nil || leafHash == "" {
		t.Fatalf("leaf hash %q %v", leafHash, err)
	}
	p4xEach(t, "append-forged-hop", chain, true, func(s uint64, _ int, _ *InvariantKeyPair, ret bool, calls []p4xCall) {
		if ret {
			t.Fatalf("seed %d: an accepted forged hop is a violation", s)
		}
		caps := p4xOne(t, s, calls, chain)
		if len(caps) != 4 {
			t.Fatalf("seed %d: chain length %d want 4", s, len(caps))
		}
		if got := fmt.Sprint(caps[3].(map[string]any)["parent"]); got != leafHash {
			t.Fatalf("seed %d: forged parent %q want the leaf %q", s, got, leafHash)
		}
		p4xSame(t, s, caps[:3], chain, -1)
	})
}

// When the hop cannot even be issued, the attack is refused outright and nothing is verified.
func TestP4xForgedHopRefusedOutright(t *testing.T) {
	defer p4xRestore()()
	bad := &InvariantChain{Caps: []map[string]any{{"caveats": "not-a-list"}}, Predicates: []any{}, RootIssuer: "r"}
	p4xEach(t, "append-forged-hop", bad, true, func(s uint64, _ int, _ *InvariantKeyPair, ret bool, calls []p4xCall) {
		if !ret || len(calls) != 0 {
			t.Fatalf("seed %d: refused hop: ret %v calls %d", s, ret, len(calls))
		}
	})
}

// The unknown caveat type is evaluated at the drawn clock value.
func TestP4xUnknownCaveatTypeUsesTheDrawnClock(t *testing.T) {
	defer p4xRestore()()
	for seed := uint64(1); seed <= 200; seed++ {
		var got any
		invCaveatSatisfied = func(_ any, ctx map[string]any) bool { got = ctx["now"]; return false }
		if !InvUnknownCaveatTypeDenies(NewInvRng(seed)) {
			t.Fatalf("seed %d: an unsatisfied unknown caveat is denied", seed)
		}
		ref := NewInvRng(seed)
		for {
			if s := kStr(ref, 1, 12); !invKnownCaveatTypes[s] {
				break
			}
		}
		if want := float64(ref.Int(0, 10_000_000)); got != want {
			t.Fatalf("seed %d: now %v want %v", seed, got, want)
		}
	}
}

// ---- determinism ----

func TestP4xDeterminismFlagsEachRepeatedQuantity(t *testing.T) {
	if !InvDeterminism(NewInvRng(5)) {
		t.Fatal("precondition: the real core is deterministic")
	}
	defer p4xRestore()()
	invArbChain = func(*InvRng) (*InvariantChain, error) { return nil, errTest17 }
	if InvDeterminism(NewInvRng(5)) {
		t.Fatal("a chain that cannot be built is a violation")
	}
	invArbChain = InvArbChain
	n := 0
	invVerifyChain = func([]any, string, bool) (string, bool) { n++; return "", n%2 == 0 }
	if InvDeterminism(NewInvRng(5)) {
		t.Fatal("a verification that changes between calls is a violation")
	}
	invVerifyChain = VerifyChain
	invEvaluatePredicates = func(any, map[string]any) bool { n++; return n%2 == 0 }
	if InvDeterminism(NewInvRng(5)) {
		t.Fatal("a predicate verdict that changes between calls is a violation")
	}
	invEvaluatePredicates = evaluatePredicates
	invEvaluateCaveats = func(any, map[string]any) (bool, []string) { n++; return n%2 == 0, nil }
	if InvDeterminism(NewInvRng(5)) {
		t.Fatal("a caveat verdict that changes between calls is a violation")
	}
	invEvaluateCaveats = func(any, map[string]any) (bool, []string) { n++; return true, []string{fmt.Sprint(n)} }
	if InvDeterminism(NewInvRng(5)) {
		t.Fatal("a failed-caveat list that changes between calls is a violation")
	}
}

// ---- forbid-wins monotonicity ----

func p4xDecide(decisions ...string) func(any, any, []string, []string) map[string]any {
	i := 0
	return func(any, any, []string, []string) map[string]any {
		d := decisions[i%len(decisions)]
		i++
		return map[string]any{"decision": d}
	}
}

func TestP4xForbidMonotoneBranches(t *testing.T) {
	defer p4xRestore()()
	invWhenMatches = func(any, any) bool { return false }
	invDecideClauses = p4xDecide("escalate", "allow", "allow")
	if InvForbidMonotone(NewInvRng(1)) {
		t.Fatal("adding a forbid that moves a decision from escalate up to allow is a violation")
	}
	invDecideClauses = p4xDecide("allow", "allow", "allow")
	if !InvForbidMonotone(NewInvRng(1)) {
		t.Fatal("an unchanged decision with no matching forbid is legal")
	}
	invDecideClauses = p4xDecide("allow", "bogus", "bogus")
	if InvForbidMonotone(NewInvRng(1)) {
		t.Fatal("an unknown decision is a violation")
	}
	invDecideClauses = p4xDecide("bogus", "allow", "allow")
	if InvForbidMonotone(NewInvRng(1)) {
		t.Fatal("an unknown baseline decision is a violation")
	}
	invWhenMatches = func(any, any) bool { return true }
	invDecideClauses = p4xDecide("allow", "allow", "allow")
	if InvForbidMonotone(NewInvRng(1)) {
		t.Fatal("a matching forbid that does not deny is a violation")
	}
	invDecideClauses = p4xDecide("allow", "deny", "deny")
	if !InvForbidMonotone(NewInvRng(1)) {
		t.Fatal("a matching forbid that denies is legal")
	}
	invDecideClauses = p4xDecide("allow", "deny", "allow")
	if InvForbidMonotone(NewInvRng(1)) {
		t.Fatal("a rotation that changes the decision is a violation")
	}
}

// The rotation applied to the clause list is the drawn value modulo the list length.
func TestP4xForbidMonotoneRotationIsTheDrawnValue(t *testing.T) {
	defer p4xRestore()()
	invWhenMatches = func(any, any) bool { return false }
	for seed := uint64(1); seed <= 200; seed++ {
		var calls [][]any
		invDecideClauses = func(c any, _ any, _ []string, _ []string) map[string]any {
			calls = append(calls, c.([]any))
			return map[string]any{"decision": "allow"}
		}
		if !InvForbidMonotone(NewInvRng(seed)) {
			t.Fatalf("seed %d: constant decisions are monotone", seed)
		}
		ref := NewInvRng(seed)
		var ids []string // the draw order is permits, forbids, extra; the clause order is permits, extra, forbids
		permits, forbids, extra := kPredList(ref), kPredList(ref), kPredList(ref)
		kActionCtx(ref)
		kCavCtx(ref)
		rot := ref.Int(0, 5)
		for i := range permits {
			ids = append(ids, fmt.Sprintf("p%d", i))
		}
		for i := range extra {
			ids = append(ids, fmt.Sprintf("e%d", i))
		}
		for i := range forbids {
			ids = append(ids, fmt.Sprintf("f%d", i))
		}
		if len(calls) != 3 {
			t.Fatalf("seed %d: %d decisions want 3", seed, len(calls))
		}
		if len(calls[2]) != len(ids) {
			t.Fatalf("seed %d: rotated list of %d want %d", seed, len(calls[2]), len(ids))
		}
		if got := calls[2][0].(map[string]any)["id"]; got != ids[rot%len(ids)] {
			t.Fatalf("seed %d: rotated list starts at %v want %v (rot %d of %d)", seed, got, ids[rot%len(ids)], rot, len(ids))
		}
	}
}
