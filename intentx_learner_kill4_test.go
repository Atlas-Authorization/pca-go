package pca

import (
	"math"
	"reflect"
	"testing"
)

func n4vLearner1(t *testing.T, opts map[string]any) (*IntentLearner, *ixLrVerbModel) {
	t.Helper()
	l := ixk3Learner(t, opts, nil, ixk3Verb("v", 1, ixk3Dim("x", 1)))
	m := l.models[0]
	l.refresh(m)
	return l, m
}

// 1.4142104004592888 has the mantissa word 0x6a09b, one below the first one that is renormalised by 2^-1: the two paths
// agree to within an ulp and only the exact fdlibm result tells them apart.
// n4uLog2Renorm is ixLog2's tail for a normal x whose mantissa word is hx, with the 2^-1 renormalisation chosen by i
// (0 or 0x100000) instead of by the threshold test: the mutant's value is the i=0x100000 run.
func n4uLog2Renorm(x float64, i int32) float64 {
	const (
		ivln2hi = 1.44269504072144627571e+00
		ivln2lo = 1.67517131648865118353e-10
	)
	bits := math.Float64bits(x)
	hx := int32(bits >> 32)
	k := int(hx>>20) - 1023
	hx &= 0x000fffff
	bits = uint64(uint32(hx|(i^0x3ff00000)))<<32 | uint64(uint32(bits))
	x = math.Float64frombits(bits)
	k += int(i >> 20)
	y := float64(k)
	f := x - 1.0
	hfsq := float64(0.5*f) * f
	r := ixKLog1p(f)
	hi := f - hfsq
	hi = math.Float64frombits(math.Float64bits(hi) &^ 0xffffffff)
	lo := float64(float64(f-hi)-hfsq) + r
	valHi := hi * ivln2hi
	valLo := float64(float64(lo+hi)*ivln2lo) + float64(lo*ivln2hi)
	w := y + valHi
	valLo += float64(y-w) + valHi
	return valLo + w
}

func TestIntentLearnerKill4Log2NormalisationThreshold(t *testing.T) {
	x := 1.4142104004592888
	want, mut := 0.4999967744033936, n4uLog2Renorm(x, 0x100000)
	gap := math.Abs(want - mut)
	if !(gap > 0) {
		t.Fatalf("the renormalised path must differ from the pin: %v %v", want, mut)
	}
	if got := ixLog2(x); math.Abs(got-want) >= gap/2 {
		t.Fatalf("log2 = %v, want %v (mutant %v)", got, want, mut)
	}
}

func TestIntentLearnerKill4BinEntCacheIsBounded(t *testing.T) {
	c := &ixBinEntCache{m: map[float64]float64{}}
	for i := 0; i < 4096; i++ {
		c.put(float64(i)+0.5, 1)
	}
	if len(c.m) != 4096 {
		t.Fatalf("%d entries", len(c.m))
	}
	c.put(-1.5, 2)
	if v, ok := c.get(-1.5); len(c.m) != 1 || !ok || v != 2 {
		t.Fatalf("a full cache is cleared before the next entry: %d %v %v", len(c.m), v, ok)
	}
}

func TestIntentLearnerKill4DecisionListCarriesDecidedCells(t *testing.T) {
	tests := [][]byte{{0, 0, 1}, {0, 1, 1}}
	sets, cx := ixLrEnumerateDecisionLists(tests, 3, 2, 1000, "v")
	want := [][]byte{{1, 1, 1}, {1, 1, 0}, {0, 0, 1}, {1, 0, 0}, {0, 1, 1}, {0, 1, 0}, {1, 0, 1}}
	if !reflect.DeepEqual(sets, want) || !reflect.DeepEqual(cx, []int{1, 1, 1, 1, 1, 2, 2}) {
		t.Fatalf("%v %v", sets, cx)
	}
}

func TestIntentLearnerKill4AcceptanceOutsideTheSpaceIsZero(t *testing.T) {
	l := ixk3Learner(t, nil, nil, ixk3Verb("v", 1, ixk3Dim("x", 2)))
	if got := l.Acceptance(ixk3Out("v", 0)); !(got > 0) {
		t.Fatalf("a cell inside the space has mass: %v", got)
	}
	if got := l.Acceptance(ixk3Out("v", 7)); got != 0 {
		t.Fatalf("an outcome outside the space is 0: %v", got)
	}
}

func TestIntentLearnerKill4ZeroLambdaAnchorIsIgnored(t *testing.T) {
	policy := map[string]any{"predicates": []any{map[string]any{"verb": "v", "resource": "*"}}}
	one := map[string]any{"lambda": 1.0, "policy": policy}
	zero := map[string]any{"lambda": 0.0, "policy": policy}
	vs := ixk3Verb("v", 1, ixk3Dim("x", 2))
	both := ixk3Learner(t, map[string]any{"anchors": []any{zero, one}}, nil, vs)
	only := ixk3Learner(t, map[string]any{"anchors": []any{one}}, nil, vs)
	if !reflect.DeepEqual(both.models[0].w, only.models[0].w) {
		t.Fatalf("%v %v", both.models[0].w, only.models[0].w)
	}
	plain := ixk3Learner(t, nil, nil, vs)
	if reflect.DeepEqual(only.models[0].w, plain.models[0].w) {
		t.Fatal("the lambda 1 anchor must shape the prior")
	}
}

func TestIntentLearnerKill4NoConflictThresholdOnAYesIsInclusive(t *testing.T) {
	l := ixk3Learner(t, map[string]any{"agnosticSlack": 0.0, "nullMass": 0.0}, nil, ixk3Verb("v", 1, ixk3Dim("x", 2)))
	m := l.models[0]
	m.w = []float64{0, 0, 1e-12, 0}
	m.dirty = true
	obs, err := l.Observe(ixk3Out("v", 1), 1, "elicitation", nil)
	if err != nil || obs == nil || obs["conflict"] != true {
		t.Fatalf("%v %v", obs, err)
	}
}

func TestIntentLearnerKill4NoisyZeroTotalWithBothNoiseRatesIsNoConflict(t *testing.T) {
	l := ixk3Learner(t, map[string]any{"eta": 0.1}, nil, ixk3Verb("v", 1, ixk3Dim("x", 2)))
	m := l.models[0]
	m.w = make([]float64, m.nh)
	m.dirty = true
	obs, err := l.Observe(ixk3Out("v", 0), 0, "elicitation", nil)
	if err != nil || obs == nil {
		t.Fatalf("%v %v", obs, err)
	}
	if _, has := obs["conflict"]; has {
		t.Fatalf("only a one-sided noise model can detect a contradiction: %v", obs)
	}
}

func TestIntentLearnerKill4DisagreementExcludesTheLowerEdge(t *testing.T) {
	l, m := n4vLearner1(t, nil)
	m.p[0] = 1e-12
	if got := l.Metrics()["disagreementMass"]; got != 0.0 {
		t.Fatalf("%v", got)
	}
}

func TestIntentLearnerKill4EmptyVersionSpaceHasZeroBits(t *testing.T) {
	l, m := n4vLearner1(t, nil)
	m.w = make([]float64, m.nh)
	m.dirty = true
	if got := l.Metrics()["log2VersionSpace"]; got != 0.0 {
		t.Fatalf("%v", got)
	}
}

func TestIntentLearnerKill4ScoreOfExactlyTheFloorIsNotAQuestion(t *testing.T) {
	l, m := n4vLearner1(t, map[string]any{"strategy": "risk"})
	m.p[0], m.mass[0], m.harm[0] = 0.5, 1e-15, 1
	if q := l.NextQuestion(); q != nil {
		t.Fatalf("%v", q)
	}
	m.mass[0] = 2e-15
	if q := l.NextQuestion(); q == nil {
		t.Fatal("a score above the floor is asked")
	}
}

func TestIntentLearnerKill4SeedLoopStopsWhenConverged(t *testing.T) {
	l := ixk3Learner(t, nil, nil, ixk3Verb("v", 1, ixk3Dim("x", 2)))
	calls := 0
	seed := []any{map[string]any{"verb": "v", "cell": []any{0.0}}}
	res, err := IntentElicit(l, func(map[string]any) float64 { calls++; return 1 },
		map[string]any{"epsRisk": 100.0, "epsBurden": 100.0, "maxQuestions": 5.0, "seed": seed})
	if err != nil || calls != 0 || res["seedQuestions"] != 0.0 || res["questions"] != 0.0 || res["stop"] != "converged" {
		t.Fatalf("%v %v %d", res, err, calls)
	}
}

func TestIntentLearnerKill4SeedLoopSkipsAnUnusableSeed(t *testing.T) {
	l := ixk3Learner(t, nil, nil, ixk3Verb("v", 1, ixk3Dim("x", 2)))
	seed := []any{
		map[string]any{"verb": "zz", "cell": []any{0.0}},
		map[string]any{"verb": "v", "cell": []any{0.0}},
	}
	res, err := IntentElicit(l, func(map[string]any) float64 { return 1 },
		map[string]any{"epsRisk": 0.0, "epsBurden": 0.0, "maxQuestions": 5.0, "seed": seed})
	if err != nil || res["seedQuestions"] != 1.0 {
		t.Fatalf("%v %v", res, err)
	}
}

func TestIntentLearnerKill4SeedQuestionUsesTheFirstVerbSpaceOfAName(t *testing.T) {
	l := ixk3Learner(t, nil, nil, ixk3Verb("v", 1, ixk3Dim("x", 2)), ixk3Verb("v", 1, ixk3Dim("x", 2), ixk3Dim("y", 2)))
	q := l.seedQuestion(map[string]any{"verb": "v", "cell": []any{0.0}})
	if q == nil || q["verb"] != "v" {
		t.Fatalf("%v", q)
	}
}

func TestIntentLearnerKill4StopsWhenNothingIsUncertain(t *testing.T) {
	l := ixk3Learner(t, nil, nil, ixk3Verb("v", 1, ixk3Dim("x", 2)))
	m := l.models[0]
	m.veto[0], m.veto[1] = 1, 1
	res, err := IntentElicit(l, func(map[string]any) float64 { t.Fatal("nothing to ask"); return 0 },
		map[string]any{"epsRisk": 0.0, "epsBurden": 0.0, "maxQuestions": 5.0})
	if err != nil || res["stop"] != "no-disagreement" || res["questions"] != 0.0 {
		t.Fatalf("%v %v", res, err)
	}
}

func TestIntentLearnerKill4AuditNeedsAVerbSpace(t *testing.T) {
	l := ixk3Learner(t, map[string]any{"nullMass": 0.0}, nil, ixk3Verb("v", 1, ixk3Dim("x", 1)))
	l.omega = ixk3Omega()
	_, err := ixTry(func() any {
		asked := []any{}
		l.auditRound(func(map[string]any) float64 { return 1 }, map[string]any{"audit": true, "epsRisk": 0.0, "maxQuestions": 3.0}, &asked)
		return nil
	})
	if err == nil || err.Error() != "no verb space" {
		t.Fatalf("%v", err)
	}
}
