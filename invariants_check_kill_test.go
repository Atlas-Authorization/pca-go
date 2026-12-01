package pca

import (
	"fmt"
	"reflect"
	"testing"
)

const killGamma uint64 = 0x9e3779b97f4a7c15

func killInvMod(a uint64) uint64 {
	x := a
	for i := 0; i < 6; i++ {
		x *= 2 - a*x
	}
	return x
}

// killRngAt returns a generator whose g-th draw (1-based) is exactly o: SplitMix64 is a bijection, so the state is inverted.
func killRngAt(g int, o uint64) *InvRng {
	z := o
	z ^= z>>31 ^ z>>62
	z *= killInvMod(0x94d049bb133111eb)
	z ^= z>>27 ^ z>>54
	z *= killInvMod(0xbf58476d1ce4e5b9)
	z ^= z>>30 ^ z>>60
	return &InvRng{s: z - uint64(g)*killGamma}
}

// killHunt tries every alignment of a forced draw o against the first draws of f and reports whether f ever returns true.
func killHunt(o uint64, f func(r *InvRng) bool) bool {
	for m := 1; m <= 8; m++ {
		for g := m; g < m+120; g++ {
			r := killRngAt(g, o)
			for i := 0; i < g-m; i++ {
				r.U64()
			}
			if f(r) {
				return true
			}
		}
	}
	return false
}

var killEdges = []uint64{0, 1, 2, 3, 4, 5, 6, 7, 10, 11, 20, 21, 100, 105, 106, 1000, 1001, 3599, 3600, 9_999_999, 10_000_000, 10_000_001, 1 << 63, ^uint64(0)}

func TestKillInvRngGolden(t *testing.T) {
	r := NewInvRng(0)
	for i, want := range []uint64{0xe220a8397b1dcdaf, 0x6e789e6aa1b965f4, 0x06c45d188009454f} {
		if got := r.U64(); got != want {
			t.Fatalf("draw %d = %#x want %#x", i, got, want)
		}
	}
	for _, o := range killEdges {
		if got := killRngAt(3, o); true {
			got.U64()
			got.U64()
			if v := got.U64(); v != o {
				t.Fatalf("killRngAt: %#x != %#x", v, o)
			}
		}
	}
}

func TestKillInvRngPrimitives(t *testing.T) {
	o := uint64(0xfffffffffffffc00)
	if got, want := killRngAt(1, o).Float(), float64(o>>11)/9007199254740992.0; got != want {
		t.Fatalf("Float %v want %v", got, want)
	}
	if got := killRngAt(1, 0xfedcba9876543210).Float(); got != float64(0xfedcba9876543210>>11)/9007199254740992.0 {
		t.Fatalf("Float %v", got)
	}
	for _, c := range []struct {
		o      uint64
		lo, hi int
		want   int
	}{{5, 10, 20, 15}, {10, 10, 20, 20}, {11, 10, 20, 10}, {0, 10, 20, 10}, {5, 5, 5, 5}, {5, 5, 3, 5}, {13, -3, 3, 3}} {
		if got := killRngAt(1, c.o).Int(c.lo, c.hi); got != c.want {
			t.Errorf("Int(%d,%d) o=%d = %d want %d", c.lo, c.hi, c.o, got, c.want)
		}
	}
	for o, want := range map[uint64]bool{0: false, 1: true, 2: false, 3: true} {
		if got := killRngAt(1, o).Bool(); got != want {
			t.Errorf("Bool o=%d = %v", o, got)
		}
	}
	at := func(x float64) uint64 { return uint64(x*9007199254740992.0) << 11 }
	if got := killRngAt(1, at(0.05)).Dbl(10, 20); got != 10 {
		t.Errorf("Dbl low endpoint = %v", got)
	}
	if got := killRngAt(1, at(0.15)).Dbl(10, 20); got != 20 {
		t.Errorf("Dbl high endpoint = %v", got)
	}
	for _, x := range []float64{0.17, 0.5, 0.9} {
		if got := killRngAt(1, at(x)).Dbl(10, 20); !(got > 10 && got < 20) {
			t.Errorf("Dbl interior x=%v = %v", x, got)
		}
	}
	xs := []string{"a", "b", "c", "d"}
	if got := invPick(killRngAt(1, 0), xs); got != "a" {
		t.Errorf("invPick first = %q", got)
	}
	if got := invPick(killRngAt(1, 3), xs); got != "d" {
		t.Errorf("invPick last = %q", got)
	}
}

// ---- reference generators: the same draw sequence written independently, compared draw for draw ----

func kStr(r *InvRng, lo, hi int) string {
	n := r.Int(lo, hi)
	b := make([]byte, n)
	for i := range b {
		b[i] = byte(r.Int(0x20, 0x7e))
	}
	return string(b)
}

func kPick[T any](r *InvRng, xs []T) T { return xs[r.Int(0, len(xs)-1)] }

func kRes(r *InvRng) string {
	if r.Float() < 0.5 {
		return kPick(r, invResources)
	}
	return kStr(r, 0, 10)
}

func kLeaf(r *InvRng) map[string]any {
	var v any
	switch r.Int(0, 3) {
	case 0:
		v = kStr(r, 0, 10)
	case 1:
		v = float64(r.Int(-10, 10))
	case 2:
		v = r.Bool()
	default:
		a := make([]any, r.Int(0, 3))
		for i := range a {
			a[i] = kStr(r, 0, 10)
		}
		v = a
	}
	return map[string]any{"field": kPick(r, invFields), "op": kPick(r, invLeafOps), "value": v}
}

func kPred(r *InvRng) map[string]any {
	var verb any
	switch r.Int(0, 2) {
	case 0:
		verb = kPick(r, invVerbs)
	case 1:
		a := make([]any, r.Int(1, 3))
		for i := range a {
			a[i] = kPick(r, invVerbs)
		}
		verb = a
	default:
		verb = "*"
	}
	p := map[string]any{"verb": verb}
	switch r.Int(0, 3) {
	case 1:
		p["resource"] = "*"
	case 2:
		p["resource"] = kPick(r, []string{"/acct/*", "/docs/*"})
	case 3:
		p["resource"] = kRes(r)
	}
	if r.Float() < 0.5 {
		a := make([]any, r.Int(0, 2))
		for i := range a {
			a[i] = kLeaf(r)
		}
		p["where"] = a
	}
	return p
}

func kPredList(r *InvRng) []any {
	a := make([]any, r.Int(1, 4))
	for i := range a {
		a[i] = kPred(r)
	}
	return a
}

func kActionCtx(r *InvRng) map[string]any {
	action := map[string]any{"verb": kPick(r, invVerbs), "resource": kRes(r)}
	if r.Float() < 0.5 {
		params := map[string]any{}
		keys := []string{"amount", "target", "reason"}
		for i := r.Int(0, 3); i > 0 && len(keys) > 0; i-- {
			j := r.Int(0, len(keys)-1)
			k := keys[j]
			keys = append(keys[:j], keys[j+1:]...)
			switch r.Int(0, 2) {
			case 0:
				params[k] = kStr(r, 0, 10)
			case 1:
				params[k] = float64(r.Int(-5, 100))
			default:
				params[k] = r.Bool()
			}
		}
		action["params"] = params
	}
	ctx := map[string]any{"action": action}
	role, tier, ip := kPick(r, []string{"admin", "user", "guest"}), r.Int(0, 5), kStr(r, 0, 10)
	if r.Float() < 0.5 {
		ctx["subject"] = map[string]any{"role": role, "tier": float64(tier)}
	}
	if r.Float() < 0.5 {
		ctx["env"] = map[string]any{"ip": ip}
	}
	return ctx
}

func kCavCtx(r *InvRng) map[string]any {
	ctx := map[string]any{"now": float64(r.Int(0, 10_000_000))}
	if r.Float() < 0.5 {
		ctx["blast_radius"] = r.Dbl(0, 1)
	}
	if r.Float() < 0.5 {
		ctx["reversibility_class"] = kPick(r, []string{"reversible", "rate_limited", "irreversible", "teleport"})
	}
	if r.Float() < 0.5 {
		ctx["delegation_depth"] = float64(r.Int(0, 20))
	}
	if r.Float() < 0.5 {
		a := make([]any, r.Int(0, 6))
		for i := range a {
			a[i] = float64(r.Int(0, 10_000_000))
		}
		ctx["recent_action_times"] = a
	}
	return ctx
}

func kSpec(r *InvRng) map[string]any {
	switch r.Int(0, 6) {
	case 0:
		return map[string]any{"k": "expires", "at": invNum(r.Int(0, 10_000_000))}
	case 1:
		return map[string]any{"k": "not_before", "at": invNum(r.Int(0, 10_000_000))}
	case 2:
		return map[string]any{"k": "rate", "max": invNum(r.Int(1, 10)), "per_secs": invNum(r.Int(1, 3600))}
	case 3:
		return map[string]any{"k": "max_blast_radius", "max": jsNumber(float64(r.Int(0, 1000)) / 1000)}
	case 4:
		return map[string]any{"k": "reversibility_max", "cls": kPick(r, []string{"reversible", "rate_limited", "irreversible"})}
	case 5:
		return map[string]any{"k": "delegation_depth", "max": invNum(r.Int(0, 20))}
	}
	return map[string]any{"k": "budget_frac", "frac": jsNumber(r.Dbl(0, 1))}
}

func kPolicy(r *InvRng) RiskPolicy {
	w := RiskWeights{Alpha: r.Dbl(0, 2), Beta: r.Dbl(0, 2), Gamma: r.Dbl(0, 2), Delta: r.Dbl(0, 2), Epsilon: r.Dbl(0, 2), Zeta: r.Dbl(0, 2)}
	t1 := r.Dbl(0, 1)
	return RiskPolicy{Weights: w, Theta1: t1, Theta2: t1 + r.Dbl(0, 1), Kappa: r.Dbl(0.001, 5), Lambda: r.Dbl(0, 0.01), Rho: r.Dbl(0, 2), BMax: r.Dbl(0, 10)}
}

func kInputs(r *InvRng) RiskInputs {
	return RiskInputs{SemanticDistance: r.Dbl(0, 1), Reversibility: r.Dbl(0, 1), BlastRadius: r.Dbl(0, 1), Taint: r.Dbl(0, 1), Confidence: r.Dbl(0, 1), Age: r.Dbl(0, 1)}
}

func kBudget(r *InvRng) TrustBudget {
	b := TrustBudget{B: r.Dbl(0, 10), Tau: float64(r.Int(0, 10_000_000))}
	if r.Float() < 0.5 {
		b.AsOf, b.HasAsOf = float64(r.Int(0, 10_000_000)), true
	}
	return b
}

func kWorsen(b RiskInputs, r *InvRng) RiskInputs {
	return RiskInputs{
		SemanticDistance: invClamp01(b.SemanticDistance + r.Dbl(0, 1)), BlastRadius: invClamp01(b.BlastRadius + r.Dbl(0, 1)),
		Taint: invClamp01(b.Taint + r.Dbl(0, 1)), Age: invClamp01(b.Age + r.Dbl(0, 1)),
		Reversibility: invClamp01(b.Reversibility - r.Dbl(0, 1)), Confidence: invClamp01(b.Confidence - r.Dbl(0, 1)),
	}
}

func killCompare(t *testing.T, name string, impl, ref func(r *InvRng) any) {
	t.Helper()
	for i := uint64(0); i < 1500; i++ {
		a, b := NewInvRng(i*7919+1), NewInvRng(i*7919+1)
		x, y := impl(a), ref(b)
		if !reflect.DeepEqual(x, y) || a.s != b.s {
			t.Fatalf("%s seed %d: got %#v (state %x) want %#v (state %x)", name, i, x, a.s, y, b.s)
		}
	}
	for _, o := range killEdges {
		if killHunt(o, func(r *InvRng) bool {
			twin := &InvRng{s: r.s}
			x, y := impl(r), ref(twin)
			return !reflect.DeepEqual(x, y) || r.s != twin.s
		}) {
			t.Fatalf("%s diverges with a forced draw %d", name, o)
		}
	}
}

func TestKillInvGeneratorsMatchReference(t *testing.T) {
	killCompare(t, "resource", func(r *InvRng) any { return invArbResource(r) }, func(r *InvRng) any { return kRes(r) })
	killCompare(t, "leaf", func(r *InvRng) any { return InvArbLeafCondition(r) }, func(r *InvRng) any { return kLeaf(r) })
	killCompare(t, "predicate", func(r *InvRng) any { return InvArbPredicate(r) }, func(r *InvRng) any { return kPred(r) })
	killCompare(t, "predicate list", func(r *InvRng) any { return InvArbPredicateList(r) }, func(r *InvRng) any { return kPredList(r) })
	killCompare(t, "action ctx", func(r *InvRng) any { return InvArbActionContext(r) }, func(r *InvRng) any { return kActionCtx(r) })
	killCompare(t, "caveat ctx", func(r *InvRng) any { return InvArbCaveatContext(r) }, func(r *InvRng) any { return kCavCtx(r) })
	killCompare(t, "eval point", func(r *InvRng) any { return InvArbEvalPoint(r) },
		func(r *InvRng) any { return InvEvalPoint{Action: kActionCtx(r), CavCtx: kCavCtx(r)} })
	killCompare(t, "caveat spec", func(r *InvRng) any { return InvArbCaveatSpec(r) }, func(r *InvRng) any { return kSpec(r) })
	killCompare(t, "risk policy", func(r *InvRng) any { return InvArbRiskPolicy(r) }, func(r *InvRng) any { return kPolicy(r) })
	killCompare(t, "risk inputs", func(r *InvRng) any { return InvArbRiskInputs(r) }, func(r *InvRng) any { return kInputs(r) })
	killCompare(t, "trust budget", func(r *InvRng) any { return InvArbTrustBudget(r) }, func(r *InvRng) any { return kBudget(r) })
	for _, base := range []RiskInputs{{}, {SemanticDistance: 1, Reversibility: 1, BlastRadius: 1, Taint: 1, Confidence: 1, Age: 1},
		{SemanticDistance: 0.3, Reversibility: 0.6, BlastRadius: 0.4, Taint: 0.7, Confidence: 0.2, Age: 0.9}} {
		killCompare(t, "worsen", func(r *InvRng) any { return invWorsen(base, r) }, func(r *InvRng) any { return kWorsen(base, r) })
	}
}

func TestKillInvEndpointsReached(t *testing.T) {
	// the endpoints of every risk generator range are hit exactly (Dbl returns lo and hi on purpose) and never exceeded
	var mn, mx RiskPolicy
	first := true
	for i := uint64(1); i <= 600; i++ {
		p := InvArbRiskPolicy(NewInvRng(i))
		if first {
			mn, mx, first = p, p, false
		}
		for _, f := range []struct {
			v      float64
			lo, hi *float64
		}{{p.Weights.Alpha, &mn.Weights.Alpha, &mx.Weights.Alpha}, {p.Weights.Zeta, &mn.Weights.Zeta, &mx.Weights.Zeta},
			{p.BMax, &mn.BMax, &mx.BMax}, {p.Rho, &mn.Rho, &mx.Rho}, {p.Theta1, &mn.Theta1, &mx.Theta1}} {
			if f.v < *f.lo {
				*f.lo = f.v
			}
			if f.v > *f.hi {
				*f.hi = f.v
			}
		}
	}
	if mn.Weights.Alpha != 0 || mx.Weights.Alpha != 2 || mn.Weights.Zeta != 0 || mx.Weights.Zeta != 2 || mn.BMax != 0 || mx.BMax != 10 ||
		mn.Rho != 0 || mx.Rho != 2 || mn.Theta1 != 0 || mx.Theta1 != 1 {
		t.Fatalf("endpoints: min %+v max %+v", mn, mx)
	}
	// the chain generator yields 1 to 6 capabilities and the predicate list 1 to 4 predicates
	seen := map[int]int{}
	for i := uint64(1); i <= 400; i++ {
		c, err := InvArbChain(NewInvRng(i))
		if err != nil {
			t.Fatal(err)
		}
		seen[len(c.Caps)]++
		if len(c.Predicates.([]any)) < 1 || len(c.Predicates.([]any)) > 4 {
			t.Fatalf("predicates %d", len(c.Predicates.([]any)))
		}
	}
	for n := 1; n <= 6; n++ {
		if seen[n] == 0 {
			t.Fatalf("chain length %d never generated: %v", n, seen)
		}
	}
	if len(seen) != 6 {
		t.Fatalf("chain lengths %v", seen)
	}
}

func TestKillInvRunPropAndCheckInvariants(t *testing.T) {
	n := 0
	if err := invRunProp(func(*InvRng) bool { n++; return true }, 7, 3); err != nil || n != 7 {
		t.Fatalf("runs %d err %v", n, err)
	}
	var states []uint64
	err := invRunProp(func(r *InvRng) bool { states = append(states, r.s); return len(states) < 3 }, 10, 42)
	master := NewInvRng(42)
	master.U64()
	master.U64()
	cs3 := master.U64()
	if want := fmt.Sprintf("property failed after %d run(s) (seed %d, case seed %d)", 3, 42, cs3); err == nil || err.Error() != want {
		t.Fatalf("err %v want %s", err, want)
	}
	if len(states) != 3 {
		t.Fatalf("ran %d", len(states))
	}
	if err := invRunProp(func(*InvRng) bool { panic("boom") }, 1, 1); err == nil || err.Error() != "property panicked: boom" {
		t.Fatalf("panic err %v", err)
	}

	old := InvariantRegistry
	defer func() { InvariantRegistry = old }()
	ok := func(*InvRng) bool { return true }
	bad := func(*InvRng) bool { return false }
	InvariantRegistry = []InvariantCheck{{"a", ok}, {"b", bad}, {"c", ok}}
	res, err := CheckInvariants(2, 9, false)
	if err != nil || len(res) != 3 || !res[0].OK || res[1].OK || !res[2].OK || res[1].Error == "" || res[0].Error != "" {
		t.Fatalf("no-bail %+v %v", res, err)
	}
	if res[1].Name != "b" || res[1].NumRuns != 2 || res[1].Seed != 9 {
		t.Fatalf("result fields %+v", res[1])
	}
	if res, _ = CheckInvariants(2, 9, true); len(res) != 2 {
		t.Fatalf("bail stops at first failure: %d", len(res))
	}
	InvariantRegistry = []InvariantCheck{{"a", ok}, {"b", ok}, {"c", ok}}
	if res, _ = CheckInvariants(2, 9, true); len(res) != 3 {
		t.Fatalf("bail with no failure runs all: %d", len(res))
	}
	if res, _ = CheckInvariants(0, 9, false); res[0].NumRuns != InvariantsDefaultNumRuns {
		t.Fatalf("default runs %d", res[0].NumRuns)
	}
	if res, err = CheckInvariants(1, 9, false); err != nil || res[0].NumRuns != 1 {
		t.Fatalf("one run %v %v", res, err)
	}
	for _, bad := range []int{-1, 10_000_001} {
		if _, err := CheckInvariants(bad, 9, false); err == nil || err.Error() != "checkInvariants: numRuns must be a positive integer" {
			t.Fatalf("numRuns %d: %v", bad, err)
		}
	}
}

func TestKillInvAllInvariantsHold(t *testing.T) {
	for _, seed := range []int64{1, 7, 20260101} {
		res, err := CheckInvariants(120, seed, false)
		if err != nil || len(res) != len(InvariantNames) {
			t.Fatalf("err %v n %d", err, len(res))
		}
		for _, r := range res {
			if !r.OK {
				t.Errorf("seed %d %s: %s", seed, r.Name, r.Error)
			}
		}
	}
}
