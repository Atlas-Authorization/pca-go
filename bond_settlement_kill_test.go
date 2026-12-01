package pca

import (
	"errors"
	"math"
	"strings"
	"testing"
)

// Mutation kills for bond_settlement.go.

type l5gView struct {
	bonds      map[string]map[string]any
	bal        map[string]float64
	count, sum float64
}

func (v l5gView) Bond(id string) map[string]any            { return v.bonds[id] }
func (v l5gView) BalanceOf(a string) float64                { return v.bal[a] }
func (v l5gView) OpenTotals(string) (float64, float64)      { return v.count, v.sum }
func l5gOpenBond(id string, amount float64) map[string]map[string]any {
	return map[string]map[string]any{id: {"status": "open", "depositor": "alice", "amount": amount}}
}

func l5gKeys(t *testing.T) *KeyPair {
	t.Helper()
	k, err := KeyPairFromSeed(make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func l5gPlanner(t *testing.T, o BondPlannerOptions) *BondSettlementPlanner {
	t.Helper()
	if o.Guardian == nil {
		o.Guardian = l5gKeys(t)
	}
	p, err := NewBondSettlementPlanner(o)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

type l5gLog struct{ err error }

func (l l5gLog) AppendCommitment(string) (int, error) { return 7, l.err }

func l5gMoves(t *testing.T, plan map[string]any) []map[string]any {
	t.Helper()
	list, _ := plan["moves"].([]any)
	var out []map[string]any
	for _, x := range list {
		m, _ := x.(map[string]any)
		out = append(out, m)
	}
	return out
}

func TestL5gBondMoneyHelpers(t *testing.T) {
	if m, ok := ToMicros(-1); m != 0 || ok {
		t.Fatalf("negative: %d %v", m, ok)
	}
	if m, ok := ToMicros(1.5e-6); m != 0 || ok {
		t.Fatalf("sub-micro: %d %v", m, ok)
	}
	// on the grid although the scaled value is off by more than 1e-3: the round trip decides
	if m, ok := ToMicros(550684991.246167); m != 550684991246167 || !ok {
		t.Fatalf("on-grid large amount: %d %v", m, ok)
	}
	if got := bsUlpOf(math.Nextafter(8, 0)); got != math.Ldexp(1, -50) {
		t.Fatalf("ulp just below 8: %g", got)
	}
	if got := bsUlpOf(8); got != math.Ldexp(1, -49) {
		t.Fatalf("ulp of 8: %g", got)
	}
	if r, err := bsPowEighths(256, 1.125); err != nil || r != 512 {
		t.Fatalf("256^1.125 = %v %v", r, err)
	}
	if got, err := BondAmount(BondPolicy{Floor: 1, K: 1, Curve: &BondCurve{Kind: "power", Gamma: 1.125}}, 256); err != nil || got != 512 {
		t.Fatalf("power bond %v %v", got, err)
	}
}

func TestL5gBondCurveErrors(t *testing.T) {
	for _, c := range []struct {
		name  string
		curve *BondCurve
		want  string
	}{
		{"gamma", &BondCurve{Kind: "power", Gamma: 0.5}, "bondAmount: power curve requires finite gamma >= 1"},
		{"none", &BondCurve{Kind: "piecewise"}, "bondAmount: piecewise curve requires at least one tier"},
		{"negative upTo", &BondCurve{Kind: "piecewise", Tiers: []BondTier{{UpTo: math.Inf(-1), MarginalK: 1}}}, "bondAmount: piecewise tier `upTo` must be strictly increasing"},
		{"marginal", &BondCurve{Kind: "piecewise", Tiers: []BondTier{{UpTo: 10, MarginalK: -1}}}, "bondAmount: piecewise `marginalK` must be a finite number >= 0"},
		{"convex", &BondCurve{Kind: "piecewise", Tiers: []BondTier{{UpTo: 10, MarginalK: 2}, {UpTo: 20, MarginalK: 1}}}, "bondAmount: piecewise marginal rates must be non-decreasing (convex)"},
	} {
		v, err := bsCurve(c.curve, 1, 5)
		if v != 0 || err == nil || err.Error() != c.want {
			t.Fatalf("%s: %v %v", c.name, v, err)
		}
	}
	if v, err := bsCurve(&BondCurve{Kind: "piecewise", Tiers: []BondTier{{UpTo: math.Inf(1), MarginalK: 2}}}, 1, 5); err != nil || v != 10 {
		t.Fatalf("an infinite last tier is allowed: %v %v", v, err)
	}
}

func TestL5gSettlementCommitAndAppend(t *testing.T) {
	bad := map[string]any{"x": make(chan int)}
	if c, err := SettlementCommit("salt", bad); err == nil || c != "" {
		t.Fatalf("an unhashable record: %q %v", c, err)
	}
	rec := map[string]any{"claimId": "c"}
	if _, err := AppendSettlement(l5gLog{}, bad, "salt"); err == nil {
		t.Fatal("an unhashable record is refused")
	}
	boom := errors.New("log down")
	if _, err := AppendSettlement(l5gLog{err: boom}, rec, "salt"); err != boom {
		t.Fatalf("a log error is returned: %v", err)
	}
	a, err := AppendSettlement(l5gLog{}, rec, "")
	if err != nil || a.Index != 7 {
		t.Fatalf("anchor %v %v", a, err)
	}
	if _, ok := DecodeB64uStrict(a.Salt, 16); !ok {
		t.Fatalf("a drawn salt is 16 bytes: %q", a.Salt)
	}
	if !VerifySettlementCommit(a.Commit, a.Salt, rec) {
		t.Fatal("the anchor opens")
	}
}

func TestL5gNewPlannerErrors(t *testing.T) {
	k := l5gKeys(t)
	if _, err := NewBondSettlementPlanner(BondPlannerOptions{}); err == nil || err.Error() != "BondLedger: a guardian key is required" {
		t.Fatalf("no guardian: %v", err)
	}
	for _, e := range []int64{-1, maxSafeInt + 1} {
		e := e
		if _, err := NewBondSettlementPlanner(BondPlannerOptions{Guardian: k, GuardianEpoch: &e}); err == nil || err.Error() != "BondLedger: guardianEpoch must be a non-negative safe integer" {
			t.Fatalf("epoch %d: %v", e, err)
		}
	}
	if _, err := NewBondSettlementPlanner(BondPlannerOptions{Guardian: k, Suite: &SuiteOpts{Alg: "nope"}}); err == nil || err.Error() != "BondLedger: unknown signature alg 'nope'" {
		t.Fatalf("unknown alg: %v", err)
	}
}

func TestL5gPlannerSigningErrors(t *testing.T) {
	view := l5gView{bonds: l5gOpenBond("c1", 10)}
	// a PQ suite without a PQ key pair
	p := l5gPlanner(t, BondPlannerOptions{Suite: &SuiteOpts{Alg: "ml-dsa-65"}})
	if _, err := p.PlanRelease(view, "c1", 5); err == nil || !strings.Contains(err.Error(), "needs a post-quantum key pair") {
		t.Fatalf("no pq key: %v", err)
	}
	// a PQ key of another family
	pq, err := GeneratePqKeyPairFromSeed("ML-DSA-65", make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	p = l5gPlanner(t, BondPlannerOptions{Suite: &SuiteOpts{Alg: "ml-dsa-87", Pq: pq}})
	if _, err := p.PlanRelease(view, "c1", 5); err == nil || !strings.Contains(err.Error(), "needs a matching post-quantum key pair") {
		t.Fatalf("wrong pq family: %v", err)
	}
	// a record that cannot be canonicalized
	p = l5gPlanner(t, BondPlannerOptions{})
	if _, err := p.PlanRelease(view, "c1", math.NaN()); err == nil || err.Error() != "settlement record is not canonicalizable" {
		t.Fatalf("release: %v", err)
	}
	pv := l5gView{bal: map[string]float64{"alice": 100}}
	if _, err := p.PlanOpen(pv, "c2", 10, "alice", 0, math.NaN(), nil); err == nil || err.Error() != "settlement record is not canonicalizable" {
		t.Fatalf("open: %v", err)
	}
	if _, err := p.slashPlan(100, "c1", math.NaN(), "ev", SlashParams{Treasury: "T"}); err == nil || err.Error() != "settlement record is not canonicalizable" {
		t.Fatalf("slash: %v", err)
	}
}

func TestL5gHybridSettlementVerifies(t *testing.T) {
	k := l5gKeys(t)
	pq, err := GeneratePqKeyPairFromSeed("ML-DSA-65", make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	p := l5gPlanner(t, BondPlannerOptions{Guardian: k, Suite: &SuiteOpts{Alg: "hybrid-ed25519-ml-dsa-65", Pq: pq}})
	plan, err := p.PlanRelease(l5gView{bonds: l5gOpenBond("c1", 10)}, "c1", 5)
	if err != nil {
		t.Fatal(err)
	}
	rec, _ := plan["record"].(map[string]any)
	if s, _ := rec["pq_sig"].(string); s == "" {
		t.Fatal("a hybrid record carries pq_sig")
	}
	pins := map[string]string{k.Public: pq.Public}
	if !VerifySettlement(rec, k.Public, pins) {
		t.Fatal("a pinned hybrid record verifies")
	}
	if VerifySettlement(rec, k.Public) {
		t.Fatal("no pin")
	}
	if VerifySettlement(rec, k.Public, map[string]string{k.Public: "other"}) {
		t.Fatal("a pin that is not the record's pq_pk")
	}
	if VerifySettlement(rec, k.Public, map[string]string{"someone": pq.Public}) {
		t.Fatal("a pin for another identity")
	}
	noPk := copyMap(rec)
	delete(noPk, "pq_pk")
	if VerifySettlement(noPk, k.Public, pins) {
		t.Fatal("no pq_pk")
	}
	emptyPk := copyMap(rec)
	emptyPk["pq_pk"] = ""
	if VerifySettlement(emptyPk, k.Public, map[string]string{k.Public: ""}) {
		t.Fatal("an empty pq_pk")
	}
	if VerifySettlement("x", k.Public, pins) || VerifySettlement(map[string]any{"alg": "ed25519"}, k.Public) {
		t.Fatal("malformed records")
	}
}

func TestL5gPlanOpenRefusals(t *testing.T) {
	pol := &BondPolicy{Floor: 1, K: 1, MaxOpenClaims: 100, MaxOpenAmount: 12}
	p := l5gPlanner(t, BondPlannerOptions{BondPolicy: pol})
	view := l5gView{bal: map[string]float64{"alice": 100}}
	for _, a := range []float64{math.NaN(), 0, -1, math.Inf(1)} {
		if _, err := p.PlanOpen(view, "c1", a, "alice", 0, 5, nil); err == nil || err.Error() != "openBond: amount must be a positive finite number" {
			t.Fatalf("amount %v: %v", a, err)
		}
	}
	if _, err := p.PlanOpen(l5gView{bonds: l5gOpenBond("c1", 10), bal: view.bal}, "c1", 10, "alice", 0, 5, nil); err == nil || err.Error() != "openBond: bond c1 already exists (double-open refused)" {
		t.Fatalf("double open: %v", err)
	}
	bad := l5gPlanner(t, BondPlannerOptions{BondPolicy: &BondPolicy{Floor: 1, K: 1, MaxOpenClaims: 100, MaxOpenAmount: 12, Curve: &BondCurve{Kind: "power", Gamma: 0.5}}})
	if _, err := bad.PlanOpen(view, "c1", 10, "alice", 5, 5, nil); err == nil || err.Error() != "bondAmount: power curve requires finite gamma >= 1" {
		t.Fatalf("curve error: %v", err)
	}
	if _, err := p.PlanOpen(view, "c1", 0.5, "alice", 0, 5, nil); err == nil || !strings.Contains(err.Error(), "below the required bond") {
		t.Fatalf("below the floor: %v", err)
	}
	if _, err := p.PlanOpen(l5gView{bal: view.bal, count: 0, sum: 5}, "c1", 10, "alice", 0, 5, nil); err == nil || err.Error() != "openBond: depositor aggregate open-bond cap exceeded" {
		t.Fatalf("aggregate cap: %v", err)
	}
	plan, err := p.PlanOpen(l5gView{bal: view.bal, count: 0, sum: 2}, "c1", 10, "alice", 0, 5, nil)
	if err != nil {
		t.Fatalf("exactly at the aggregate cap is allowed: %v", err)
	}
	if mv := l5gMoves(t, plan); len(mv) != 2 || mv[0]["account"] != "alice" || mv[0]["op"] != "debit" || mv[1]["account"] != "escrow" || mv[1]["op"] != "credit" {
		t.Fatalf("moves %v", mv)
	}
}

func TestL5gOpenBondAndRelease(t *testing.T) {
	if a, d, err := bsOpenBond(l5gView{}, "w", "bond", "c1"); a != 0 || d != "" || err == nil || err.Error() != "w: no bond for c1" {
		t.Fatalf("missing bond: %v %q %v", a, d, err)
	}
	closed := map[string]map[string]any{"c1": {"status": "released", "depositor": "alice", "amount": 10.0}}
	if a, d, err := bsOpenBond(l5gView{bonds: closed}, "w", "bond", "c1"); a != 0 || d != "" || err == nil || err.Error() != "w: bond c1 is already released (double-settle refused)" {
		t.Fatalf("closed bond: %v %q %v", a, d, err)
	}
	if a, d, err := bsOpenBond(l5gView{bonds: l5gOpenBond("c1", 10)}, "w", "bond", "c1"); a != 10 || d != "alice" || err != nil {
		t.Fatalf("open bond: %v %q %v", a, d, err)
	}
}

func TestL5gSlashPlanMoves(t *testing.T) {
	p := l5gPlanner(t, BondPlannerOptions{})
	empty, ch := "", "ch"
	plan, err := p.slashPlan(100, "c1", 5, "ev", SlashParams{Treasury: "T", ChallengerAccount: &empty})
	if err != nil {
		t.Fatal(err)
	}
	mv := l5gMoves(t, plan)
	if len(mv) != 3 || mv[1]["account"] != CompensationPoolAccount || mv[2]["account"] != "T" {
		t.Fatalf("an empty challenger account earns nothing: %v", mv)
	}
	split := SlashSplitPolicy{ChallengerBps: 5000, VictimBps: 5000}
	plan, err = p.slashPlan(100, "c1", 5, "ev", SlashParams{Treasury: "T", ChallengerAccount: &ch, SplitPolicy: &split})
	if err != nil {
		t.Fatal(err)
	}
	mv = l5gMoves(t, plan)
	if len(mv) != 3 || mv[1]["account"] != "ch" || mv[2]["account"] != CompensationPoolAccount {
		t.Fatalf("a zero treasury remainder moves nothing: %v", mv)
	}
	plan, err = p.slashPlan(100, "c1", 5, "ev", SlashParams{Treasury: "T", ChallengerAccount: &ch})
	if err != nil {
		t.Fatal(err)
	}
	if mv = l5gMoves(t, plan); len(mv) != 4 || mv[1]["account"] != "ch" || jsF(mv[1]["amount"]) != 50 {
		t.Fatalf("full split: %v", mv)
	}
}

func TestL5gPlanSlashRefusals(t *testing.T) {
	p := l5gPlanner(t, BondPlannerOptions{})
	view := l5gView{bonds: l5gOpenBond("c1", 100)}
	claim := map[string]any{"bond_ref": "c1", "pcactn_digest": make(chan int)}
	for _, c := range []struct {
		name string
		run  func(q SlashParams) error
		pre  string
	}{
		{"slashBond", func(q SlashParams) error { _, e := p.PlanSlash(view, q, 5); return e }, "slashBond"},
		{"slashBondOnRevocation", func(q SlashParams) error { _, e := p.PlanSlashOnRevocation(view, q, 5); return e }, "slashBondOnRevocation"},
		{"slashBondOnDispute", func(q SlashParams) error { _, e := p.PlanSlashOnDispute(view, q, 5); return e }, "slashBondOnDispute"},
	} {
		if err := c.run(SlashParams{ClaimID: "c1", Claim: claim}); err == nil || err.Error() != c.pre+": treasury is required" {
			t.Fatalf("%s treasury: %v", c.name, err)
		}
		if err := c.run(SlashParams{ClaimID: "c1", Treasury: "T", Claim: map[string]any{"bond_ref": "other"}}); err == nil || err.Error() != c.pre+": claim.bond_ref does not match claimId" {
			t.Fatalf("%s claim: %v", c.name, err)
		}
	}
	// the evidence digest of an unhashable claim is refused
	if _, err := p.PlanSlashOnRevocation(view, SlashParams{ClaimID: "c1", Treasury: "T", Claim: claim, RevokedCapID: "cap"}, 5); err == nil {
		t.Fatal("an unhashable claim has no revocation evidence")
	}
}

func TestL5gPlanSlashOnDisputeAndCounterBond(t *testing.T) {
	p := l5gPlanner(t, BondPlannerOptions{})
	view := l5gView{bonds: l5gOpenBond("c1", 100)}
	claim := map[string]any{"pcactn_digest": "D", "bond_ref": "c1", "claimed_r": 0.1}
	dispute := map[string]any{"input": "blastRadius", "pcactn_digest": "D", "bond_ref": "c1"}
	oracleOf := func(v float64) ObjectiveOracle {
		return func(input string, snap map[string]any) map[string]any {
			return map[string]any{"input": "blastRadius", "valid": true, "value": v}
		}
	}
	chanSnap := func() map[string]any {
		s := l5gSnap(0, 0, "read")
		s["risk"].(map[string]any)["blastRadius"] = make(chan int)
		return s
	}
	ch := "ch"
	q := func(snap map[string]any, v float64) SlashParams {
		return SlashParams{ClaimID: "c1", Claim: claim, Treasury: "T", ChallengerAccount: &ch, Dispute: dispute, Grant: l5gGrant(), OpenSnapshot: snap, Oracle: oracleOf(v)}
	}
	// an unhashable agent value cannot be bound into the evidence
	if _, err := p.PlanSlashOnDispute(view, q(chanSnap(), 0.9), 5); err == nil {
		t.Fatal("dispute evidence over an unhashable value")
	}
	if _, err := p.PlanSlashCounterBond(view, q(chanSnap(), 0), 5); err == nil {
		t.Fatal("counter-bond evidence over an unhashable value")
	}
	// the dispute slash pays the challenger; the counter-bond slash never does
	plan, err := p.PlanSlashOnDispute(view, q(l5gSnap(0, 0, "read"), 0.9), 5)
	if err != nil {
		t.Fatal(err)
	}
	if mv := l5gMoves(t, plan); len(mv) != 4 || mv[1]["account"] != "ch" {
		t.Fatalf("dispute moves %v", mv)
	}
	plan, err = p.PlanSlashCounterBond(view, q(l5gSnap(0, 0, "read"), 0), 5)
	if err != nil {
		t.Fatal(err)
	}
	mv := l5gMoves(t, plan)
	if len(mv) != 2 || mv[1]["account"] != "T" || jsF(mv[1]["amount"]) != 100 {
		t.Fatalf("counter-bond moves %v", mv)
	}
}

func TestL5gCollectPremiumInfinite(t *testing.T) {
	pool, err := NewInsuranceCapitalPool(0)
	if err != nil {
		t.Fatal(err)
	}
	score := 0.5
	if _, err := pool.CollectPremium(&score, 1e308, map[string]any{"riskLoad": 1e10}); err == nil || err.Error() != "collectPremium: priced premium is not a non-negative finite number" {
		t.Fatalf("an infinite premium: %v", err)
	}
	if pool.PremiumsIn() != 0 {
		t.Fatal("nothing collected")
	}
}
