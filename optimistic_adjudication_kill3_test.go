package pca

import "testing"

func k2xOaGame(steps []any, def, ch []float64) map[string]any {
	a := func(vs []float64) []any {
		out := []any{}
		for _, v := range vs {
			out = append(out, map[string]any{"value": v})
		}
		return out
	}
	return map[string]any{"pcactn_digest": "D", "bond_ref": "B", "steps": steps, "defender": a(def), "challenger": a(ch)}
}

func k2xOaRun(g any) map[string]any {
	claim := map[string]any{"pcactn_digest": "D", "bond_ref": "B", "claimed_r": 0.1}
	oracle := func(input string, s map[string]any) map[string]any {
		return map[string]any{"input": input, "valid": true, "value": 0.9}
	}
	return AdjudicateDisputeGame(claim, g, l5gGrant(), l5gSnap(0, 0, "read"), oracle, nil)
}

// The bisection finds the first step where the two traces differ, in the right number of rounds, over several steps.
func TestK2xOaBisectsToTheFirstDifferingStep(t *testing.T) {
	sd, bv := "semanticDistance", "blastRadius"
	for name, c := range map[string]struct {
		steps     []any
		def, ch   []float64
		contested float64
		input     string
		rounds    float64
	}{
		"first":  {[]any{bv, sd, sd}, []float64{0, 0, 0}, []float64{1, 0, 0}, 0, bv, 1},
		"middle": {[]any{sd, bv, sd}, []float64{0, 0, 0}, []float64{0, 1, 0}, 1, bv, 2},
		"last":   {[]any{sd, bv, bv}, []float64{0, 0, 0}, []float64{0, 0, 1}, 2, bv, 2},
	} {
		res := k2xOaRun(k2xOaGame(c.steps, c.def, c.ch))
		if res["converged"] != true || res["contestedStep"] != jsNumber(c.contested) || res["contestedInput"] != c.input || res["rounds"] != jsNumber(c.rounds) {
			t.Errorf("%s: %v", name, res)
		}
	}
}

// Both parties must be believed about the fast-path admission before a step is bisected.
func TestK2xOaAdmissionPreconditions(t *testing.T) {
	bv := "blastRadius"
	res := k2xOaRun(k2xOaGame([]any{bv}, []float64{1}, []float64{1}))
	l5gGameVerdict(t, res, "defender does not defend the fast-path admission; nothing to adjudicate", bv)
	res = k2xOaRun(k2xOaGame([]any{bv}, []float64{0}, []float64{0.05}))
	l5gGameVerdict(t, res, "the parties do not disagree on admission; no genuine dispute to bisect", bv)
}

// A trace entry that is not an assertion fails closed, on either side.
func TestK2xOaMalformedAssertionFailsClosed(t *testing.T) {
	const msg = "dispute game adjudication error (fail closed): dispute game trace is shorter than its step list"
	bv := "blastRadius"
	g := k2xOaGame([]any{bv}, []float64{0}, []float64{1})
	g["defender"] = []any{"x"}
	l5gGameVerdict(t, k2xOaRun(g), msg, bv)
	g = k2xOaGame([]any{bv}, []float64{0}, []float64{1})
	g["challenger"] = []any{"x"}
	l5gGameVerdict(t, k2xOaRun(g), msg, bv)
}
