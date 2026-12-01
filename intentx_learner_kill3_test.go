package pca

import (
	"reflect"
	"strconv"
	"strings"
	"testing"
)

func ixk3Dim(path string, n int) map[string]any {
	vals := make([]any, n)
	for i := range vals {
		vals[i] = map[string]any{"kind": "exact", "value": "v" + strconv.Itoa(i)}
	}
	return map[string]any{"path": path, "kind": "cat", "values": vals}
}

func ixk3Verb(verb string, weight float64, dims ...map[string]any) map[string]any {
	ds := []any{}
	for _, d := range dims {
		ds = append(ds, d)
	}
	return map[string]any{"verb": verb, "weight": weight, "dims": ds}
}

func ixk3Omega(vss ...map[string]any) map[string]any {
	vs := []any{}
	for _, v := range vss {
		vs = append(vs, v)
	}
	return map[string]any{"verbs": vs}
}

func ixk3Learner(t *testing.T, opts map[string]any, hooks *IntentLearnerHooks, vss ...map[string]any) *IntentLearner {
	t.Helper()
	l, err := NewIntentLearner(ixk3Omega(vss...), opts, hooks)
	if err != nil {
		t.Fatal(err)
	}
	return l
}

func ixk3Out(verb string, i int) map[string]any {
	return map[string]any{"verb": verb, "values": map[string]any{"x": "v" + strconv.Itoa(i)}}
}

func ixk3Err(t *testing.T, opts map[string]any, vs map[string]any) string {
	t.Helper()
	l, err := NewIntentLearner(ixk3Omega(vs), opts, nil)
	if err == nil || l != nil {
		t.Fatalf("expected a refusal, got %v %v", l, err)
	}
	return err.Error()
}

func TestIntentLearnerKill3DecisionListEmissionDeduplicates(t *testing.T) {
	tests := [][]byte{{1, 0}, {1, 0}}
	sets, cx := ixLrEnumerateDecisionLists(tests, 2, 2, 1000, "v")
	want := [][]byte{{1, 1}, {0, 1}, {1, 0}}
	if !reflect.DeepEqual(sets, want) || !reflect.DeepEqual(cx, []int{1, 1, 1}) {
		t.Fatalf("%v %v", sets, cx)
	}
}

// depth 1 is 4 steps, depth 2 is 16, depth 3 is 16: states reached by different routes merge, and a test that decides nothing new still counts.
func TestIntentLearnerKill3DecisionListWorkCount(t *testing.T) {
	tests := [][]byte{{1, 0}, {0, 1}}
	if ixk2Panics(func() { ixLrEnumerateDecisionLists(tests, 2, 3, 36, "v") }) {
		t.Fatal("36 steps are within the cap")
	}
	if !ixk2Panics(func() { ixLrEnumerateDecisionLists(tests, 2, 3, 35, "v") }) {
		t.Fatal("the 36th step must exceed a cap of 35")
	}
}

func TestIntentLearnerKill3MaxHypothesesDefault(t *testing.T) {
	vs := ixk3Verb("v", 1, ixk3Dim("x", 10), ixk3Dim("y", 9))
	if got := ixk3Err(t, nil, vs); got != "pca-intent: |Θ_v| = 522754 exceeds maxHypotheses 400000; coarsen the cuts" {
		t.Fatal(got)
	}
}

func TestIntentLearnerKill3MaxHypothesesBoundaryBox(t *testing.T) {
	vs := ixk3Verb("v", 1, ixk3Dim("x", 3))
	if got := ixk3Err(t, map[string]any{"maxHypotheses": 7.0}, vs); got != "pca-intent: |Θ_v| = 8 exceeds maxHypotheses 7; coarsen the cuts" {
		t.Fatal(got)
	}
	ixk3Learner(t, map[string]any{"maxHypotheses": 8.0}, nil, vs)
}

func TestIntentLearnerKill3MaxHypothesesBoundaryUnion(t *testing.T) {
	vs := ixk3Verb("v", 1, ixk3Dim("x", 3))
	cls := map[string]any{"kind": "union", "k": 1.0}
	if got := ixk3Err(t, map[string]any{"maxHypotheses": 7.0, "hypothesisClass": cls}, vs); got != "pca-intent: |Θ_v| = 8 exceeds maxHypotheses 7; coarsen the cuts" {
		t.Fatal(got)
	}
	ixk3Learner(t, map[string]any{"maxHypotheses": 8.0, "hypothesisClass": cls}, nil, vs)
}

func TestIntentLearnerKill3NormalizeLeavesZeroMassAlone(t *testing.T) {
	l := ixk3Learner(t, map[string]any{"nullMass": 0.0}, nil, ixk3Verb("v", 1, ixk3Dim("x", 0)))
	if w := l.models[0].w; len(w) != 1 || w[0] != 0 {
		t.Fatalf("%v", w)
	}
}

func TestIntentLearnerKill3MonotonePenalisesExactlyTheNonMonotone(t *testing.T) {
	num := map[string]any{"path": "n", "kind": "num", "lo": 0.0, "hi": 2.0, "cuts": []any{1.0}, "dist": "uniform"}
	opts := map[string]any{"nullMass": 0.0, "monotone": map[string]any{"paths": []any{"n"}, "offMass": 0.0}}
	l := ixk3Learner(t, opts, nil, ixk3Verb("v", 1, ixk3Dim("c", 2), num))
	m := l.models[0]
	mono, bad := 0, 0
	for h := 1; h < m.nh; h++ {
		ok := true
		for c := 0; c < m.nCells; c++ {
			if m.holds(h, c) && c%3 > 0 && !m.holds(h, c-1) {
				ok = false
			}
		}
		if ok {
			mono++
			if !(m.w[h] > 0) {
				t.Fatalf("monotone hypothesis %d lost its weight", h)
			}
		} else {
			bad++
			if m.w[h] != 0 {
				t.Fatalf("non-monotone hypothesis %d kept weight %v", h, m.w[h])
			}
		}
	}
	if mono == 0 || bad == 0 {
		t.Fatalf("%d %d", mono, bad)
	}
}

func TestIntentLearnerKill3PriorMixWeightValidation(t *testing.T) {
	vs := ixk3Verb("v", 1, ixk3Dim("x", 2))
	if got := ixk3Err(t, map[string]any{"priorMix": map[string]any{"beta": 0.5}}, vs); got != "pca-intent: priorMix.weight must be finite and >= 0" {
		t.Fatal(got)
	}
	// a weight of exactly 0 is allowed: nothing to mix, the prior is unchanged
	zero := &IntentLearnerHooks{PriorMixWeight: func(map[string]any, func(int) bool) float64 { return 0 }}
	mixed := ixk3Learner(t, map[string]any{"priorMix": map[string]any{"beta": 0.5}}, zero, vs)
	plain := ixk3Learner(t, nil, nil, vs)
	if !reflect.DeepEqual(mixed.models[0].w, plain.models[0].w) {
		t.Fatalf("%v %v", mixed.models[0].w, plain.models[0].w)
	}
}

func TestIntentLearnerKill3EtaRefused(t *testing.T) {
	vs := ixk3Verb("v", 1, ixk3Dim("x", 2))
	for _, eta := range []float64{0.5, 0.7, -0.1} {
		if got := ixk3Err(t, map[string]any{"eta": eta}, vs); got != "pca-intent: eta must be in [0, 0.5)" {
			t.Fatalf("%v: %s", eta, got)
		}
	}
}

func TestIntentLearnerKill3CustomHarmIsUsed(t *testing.T) {
	h := &ixHarm{
		verb: func(map[string]any) float64 { return 7 },
		dim:  func(map[string]any, any) float64 { return 1 },
	}
	l := ixk3Learner(t, nil, &IntentLearnerHooks{harm: h}, ixk3Verb("v", 1, ixk3Dim("x", 1)))
	if got := ixM(l.Cells()[0])["harm"]; got != 7.0 {
		t.Fatalf("%v", got)
	}
}

func TestIntentLearnerKill3AnchorShapesThePrior(t *testing.T) {
	anchor := map[string]any{"lambda": 1.0, "policy": map[string]any{"predicates": []any{map[string]any{"verb": "v", "resource": "*"}}}}
	l := ixk3Learner(t, map[string]any{"anchor": anchor}, nil, ixk3Verb("v", 1, ixk3Dim("x", 2)))
	// hypotheses {v0} and {v0,v1} start with equal Occam weight; the anchor separates them
	if w := l.models[0].w; w[1] == w[3] {
		t.Fatalf("anchor had no effect: %v", w)
	}
}

func TestIntentLearnerKill3BoxClassIgnoresDecay(t *testing.T) {
	opts := map[string]any{"hypothesisClass": map[string]any{"kind": "box", "decay": 5.0}}
	ixk3Learner(t, opts, nil, ixk3Verb("v", 1, ixk3Dim("x", 2)))
}

func TestIntentLearnerKill3OccamWeights(t *testing.T) {
	opts := map[string]any{"hypothesisClass": map[string]any{"kind": "union", "k": 2.0, "decay": 0.3}}
	l := ixk3Learner(t, opts, nil, ixk3Verb("v", 1, ixk3Dim("x", 2), ixk3Dim("y", 2)))
	m := l.models[0]
	nm, decay := 0.2, 0.3
	raws := make([]float64, m.nh)
	z := 0.0
	for h := 1; h < m.nh; h++ {
		raws[h] = DetPowInt(decay, m.cmplx[h]-1)
		z += raws[h]
	}
	pre := make([]float64, m.nh)
	pre[0] = nm
	s := nm
	for h := 1; h < m.nh; h++ {
		pre[h] = ((1 - nm) * raws[h]) / z
		s += pre[h]
	}
	for h := range pre {
		if m.w[h] != pre[h]/s {
			t.Fatalf("h=%d: %v want %v", h, m.w[h], pre[h]/s)
		}
	}
}

func TestIntentLearnerKill3GrantBoundary(t *testing.T) {
	l := ixk3Learner(t, nil, nil, ixk3Verb("v", 1, ixk3Dim("x", 1)))
	m := l.models[0]
	l.refresh(m)
	l.tau = 0.7
	m.p[0] = l.tau - 1e-12
	if !l.inGrant(m, 0) {
		t.Fatal("p = tau - 1e-12 is inside the grant")
	}
}

func TestIntentLearnerKill3RefreshClamps(t *testing.T) {
	l := ixk3Learner(t, nil, nil, ixk3Verb("v", 1, ixk3Dim("x", 2)))
	m := l.models[0]
	m.w = []float64{0.3, 0.9, -0.5, 0.4}
	m.dirty = true
	l.refresh(m)
	if m.p[0] != 1 || m.p[1] != 0 {
		t.Fatalf("%v", m.p)
	}
}

func TestIntentLearnerKill3AgnosticConflictVetoesAZeroAnswer(t *testing.T) {
	l := ixk3Learner(t, map[string]any{"agnosticSlack": 0.0, "nullMass": 0.0}, nil, ixk3Verb("v", 1, ixk3Dim("x", 1)))
	obs, err := l.Observe(ixk3Out("v", 0), 0, "elicitation", nil)
	if err != nil || obs == nil || obs["conflict"] != true {
		t.Fatalf("%v %v", obs, err)
	}
	if !l.IsVetoed(ixk3Out("v", 0)) {
		t.Fatal("a contradicted refusal is vetoed")
	}
}

func TestIntentLearnerKill3AgnosticConflictOnAYesDoesNotVeto(t *testing.T) {
	l := ixk3Learner(t, map[string]any{"agnosticSlack": 0.0, "nullMass": 0.0}, nil, ixk3Verb("v", 1, ixk3Dim("x", 2)))
	m := l.models[0]
	m.w = []float64{0, 1, 0, 0}
	m.dirty = true
	obs, err := l.Observe(ixk3Out("v", 1), 1, "elicitation", nil)
	if err != nil || obs == nil || obs["conflict"] != true {
		t.Fatalf("%v %v", obs, err)
	}
	if l.IsVetoed(ixk3Out("v", 1)) {
		t.Fatal("a contradicted approval is not vetoed")
	}
}

func TestIntentLearnerKill3ConflictThresholdIsInclusive(t *testing.T) {
	l := ixk3Learner(t, map[string]any{"agnosticSlack": 0.0, "nullMass": 0.0}, nil, ixk3Verb("v", 1, ixk3Dim("x", 2)))
	m := l.models[0]
	m.w = []float64{0, 1 - 1e-12, 0, 0}
	m.dirty = true
	obs, err := l.Observe(ixk3Out("v", 0), 0, "elicitation", nil)
	if err != nil || obs == nil || obs["conflict"] != true {
		t.Fatalf("%v %v", obs, err)
	}
}

func TestIntentLearnerKill3NoisyConflictWithOneSidedNoise(t *testing.T) {
	// etaPos = 0: a yes on a cell no live hypothesis holds zeroes every weight
	l := ixk3Learner(t, map[string]any{"etaPos": 0.0, "etaNeg": 0.1, "nullMass": 1.0}, nil, ixk3Verb("v", 1, ixk3Dim("x", 1)))
	obs, err := l.Observe(ixk3Out("v", 0), 1, "elicitation", nil)
	if err != nil || obs == nil || obs["conflict"] != true {
		t.Fatalf("%v %v", obs, err)
	}
	// etaNeg = 0: a no on a cell every live hypothesis holds zeroes every weight
	l = ixk3Learner(t, map[string]any{"etaPos": 0.1, "etaNeg": 0.0, "nullMass": 0.0}, nil, ixk3Verb("v", 1, ixk3Dim("x", 1)))
	obs, err = l.Observe(ixk3Out("v", 0), 0, "elicitation", nil)
	if err != nil || obs == nil || obs["conflict"] != true {
		t.Fatalf("%v %v", obs, err)
	}
}

func TestIntentLearnerKill3DisagreementExcludesTheUpperEdge(t *testing.T) {
	l := ixk3Learner(t, nil, nil, ixk3Verb("v", 1, ixk3Dim("x", 1)))
	m := l.models[0]
	l.refresh(m)
	m.p[0] = 1 - 1e-12
	if got := l.Metrics()["disagreementMass"]; got != 0.0 {
		t.Fatalf("%v", got)
	}
}

func TestIntentLearnerKill3NextQuestionSkipsVetoedCells(t *testing.T) {
	l := ixk3Learner(t, nil, nil, ixk3Verb("v", 1, ixk3Dim("x", 2)))
	if l.NextQuestion() == nil {
		t.Fatal("an uncertain cell is asked")
	}
	m := l.models[0]
	m.veto[0], m.veto[1] = 1, 1
	if q := l.NextQuestion(); q != nil {
		t.Fatalf("%v", q)
	}
}

func TestIntentLearnerKill3NextQuestionProbabilityEdges(t *testing.T) {
	l := ixk3Learner(t, nil, nil, ixk3Verb("v", 1, ixk3Dim("x", 1)))
	m := l.models[0]
	l.refresh(m)
	for _, p := range []float64{1e-10, 1e-9, 1 - 1e-9} {
		m.p[0] = p
		if q := l.NextQuestion(); q != nil {
			t.Fatalf("p = %v is too certain to ask: %v", p, q)
		}
	}
}

func TestIntentLearnerKill3NextQuestionNegligibleScore(t *testing.T) {
	h := &ixHarm{
		verb: func(map[string]any) float64 { return 1 },
		dim: func(_ map[string]any, x any) float64 {
			if x == "v0" {
				return 1e-20
			}
			return 1
		},
	}
	l := ixk3Learner(t, map[string]any{"strategy": "risk"}, &IntentLearnerHooks{harm: h}, ixk3Verb("v", 1, ixk3Dim("x", 2)))
	m := l.models[0]
	l.refresh(m)
	m.p[0], m.p[1] = 0.5, 0
	if q := l.NextQuestion(); q != nil {
		t.Fatalf("a negligible score is not a question: %v", q)
	}
	m.p[1] = 0.5
	q := l.NextQuestion()
	if q == nil || !reflect.DeepEqual(q["cell"], []any{1.0}) {
		t.Fatalf("%v", q)
	}
}

func TestIntentLearnerKill3UnconfirmedRefreshes(t *testing.T) {
	l := ixk3Learner(t, map[string]any{"nullMass": 0.0}, nil, ixk3Verb("v", 1, ixk3Dim("x", 1)))
	out := l.UnconfirmedGrantCells()
	if len(out) != 1 || out[0]["weight"] != 1.0 {
		t.Fatalf("%v", out)
	}
}

func TestIntentLearnerKill3SynthesizeCaveatNeedsAKnownReversibility(t *testing.T) {
	l := ixk3Learner(t, map[string]any{"nullMass": 0.0}, nil, ixk3Verb("v", 1, ixk3Dim("x", 1)))
	got := l.Synthesize()
	if len(got["predicates"].([]any)) != 1 || len(got["caveats"].([]any)) != 0 {
		t.Fatalf("%v", got)
	}
}

func TestIntentLearnerKill3ReplayErrors(t *testing.T) {
	omega := ixk3Omega(ixk3Verb("v", 1, ixk3Dim("x", 2)))
	l, err := ReplayIntentLearner(omega, map[string]any{"eta": 0.7}, nil, nil)
	if err == nil || l != nil {
		t.Fatalf("%v %v", l, err)
	}
	bad := map[string]any{"verb": "v", "values": map[string]any{"x": "v0"}, "y": 1.0, "source": "elicitation",
		"region": map[string]any{"verb": "zz", "dims": map[string]any{}}}
	l, err = ReplayIntentLearner(omega, nil, nil, []map[string]any{bad})
	if err == nil || l != nil || !strings.Contains(err.Error(), "does not match") {
		t.Fatalf("%v %v", l, err)
	}
}

func TestIntentLearnerKill3CatConditionOfNothing(t *testing.T) {
	d := map[string]any{"path": "x", "kind": "cat", "values": []any{
		map[string]any{"kind": "other"}, map[string]any{"kind": "exact", "value": "A"}}}
	if got := ixLrCatCondition(d, []int{}); got != nil {
		t.Fatalf("%v", got)
	}
}

func TestIntentLearnerKill3ElicitErrorAndEmptyResult(t *testing.T) {
	o := map[string]any{"epsRisk": 0.0, "epsBurden": 0.0, "maxQuestions": 3.0}
	l := ixk3Learner(t, nil, nil, ixk3Verb("v", 1, ixk3Dim("x", 2)))
	res, err := IntentElicit(l, func(map[string]any) float64 { panic("boom") }, o)
	if err == nil || res != nil || err.Error() != "boom" {
		t.Fatalf("%v %v", res, err)
	}
	l = ixk3Learner(t, map[string]any{"nullMass": 0.0}, nil, ixk3Verb("v", 1, ixk3Dim("x", 1)))
	res, err = IntentElicit(l, func(map[string]any) float64 { t.Fatal("nothing to ask"); return 0 },
		map[string]any{"epsRisk": 0.1, "epsBurden": 0.1, "maxQuestions": 3.0})
	if err != nil || res == nil {
		t.Fatalf("%v %v", res, err)
	}
	asked, ok := res["asked"].([]any)
	if !ok || asked == nil || len(asked) != 0 || res["stop"] != "converged" || res["questions"] != 0.0 {
		t.Fatalf("%#v", res)
	}
}

func TestIntentLearnerKill3SeedsStopAtTheBudget(t *testing.T) {
	l := ixk3Learner(t, nil, nil, ixk3Verb("v", 1, ixk3Dim("x", 2)))
	seed := []any{
		map[string]any{"verb": "v", "cell": []any{0.0}},
		map[string]any{"verb": "v", "cell": []any{1.0}},
	}
	res, err := IntentElicit(l, func(map[string]any) float64 { return 1 },
		map[string]any{"epsRisk": 0.0, "epsBurden": 0.0, "maxQuestions": 1.0, "seed": seed})
	if err != nil || res["seedQuestions"] != 1.0 || res["questions"] != 1.0 || res["stop"] != "budget" {
		t.Fatalf("%v %v", res, err)
	}
}

func TestIntentLearnerKill3AuditStopsAtTheRiskBoundary(t *testing.T) {
	l := ixk3Learner(t, map[string]any{"nullMass": 0.0}, nil, ixk3Verb("v", 1, ixk3Dim("x", 1)))
	calls := 0
	answer := func(map[string]any) float64 { calls++; return 1 }
	asked := []any{}
	n, exhausted := l.auditRound(answer, map[string]any{"audit": true, "epsRisk": 1.0, "maxQuestions": 5.0}, &asked)
	if n != 0 || exhausted || calls != 0 {
		t.Fatalf("%d %v %d", n, exhausted, calls)
	}
}

func TestIntentLearnerKill3AuditReportsAnExhaustedBudget(t *testing.T) {
	l := ixk3Learner(t, map[string]any{"nullMass": 0.0}, nil, ixk3Verb("v", 1, ixk3Dim("x", 1)))
	calls := 0
	answer := func(map[string]any) float64 { calls++; return 1 }
	asked := []any{}
	n, exhausted := l.auditRound(answer, map[string]any{"audit": true, "epsRisk": 0.0, "maxQuestions": 0.0}, &asked)
	if n != 0 || !exhausted || calls != 0 {
		t.Fatalf("%d %v %d", n, exhausted, calls)
	}
}

func TestIntentLearnerKill3AuditAsksInTheRightVerbSpace(t *testing.T) {
	hooks := &IntentLearnerHooks{NullMass: func(map[string]any) float64 { return 0 }}
	l := ixk3Learner(t, nil, hooks, ixk3Verb("v", 1, ixk3Dim("x", 2)), ixk3Verb("w", 1, ixk3Dim("x", 1)))
	var verbs []string
	answer := func(q map[string]any) float64 {
		verbs = append(verbs, ixS(ixM(q["outcome"])["verb"]))
		return 1
	}
	asked := []any{}
	n, exhausted := l.auditRound(answer, map[string]any{"audit": true, "epsRisk": 0.0, "maxQuestions": 5.0}, &asked)
	if n != 1 || exhausted || !reflect.DeepEqual(verbs, []string{"w"}) {
		t.Fatalf("%d %v %v", n, exhausted, verbs)
	}
}
