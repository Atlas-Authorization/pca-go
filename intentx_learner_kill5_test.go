package pca

import "testing"

func TestIntentLearnerK8xBoxMasksCapAndCount(t *testing.T) {
	vs := map[string]any{"verb": "v", "dims": []any{map[string]any{}}}
	run := func(capN float64) [][]byte {
		return ixLrBoxMasks(vs, 1, []int{0}, []int{1}, [][]byte{{1, 1, 1}}, []int{3}, capN)
	}
	if got := run(3); len(got) != 3 {
		t.Fatalf("three boxes expected, got %d", len(got))
	}
	if !ixk2Panics(func() { run(2) }) {
		t.Fatal("three boxes exceed a cap of two")
	}
}

func TestIntentLearnerK8xEmptyDimensionKeepsOneChoiceSlot(t *testing.T) {
	l := ixk3Learner(t, nil, nil, ixk3Verb("v", 1, ixk3Dim("x", 0)))
	if got := len(l.models[0].choice); got != 1 {
		t.Fatalf("choice has %d slots", got)
	}
}

func TestIntentLearnerK8xElicitStopsSeedsWhenRiskEqualsTheTarget(t *testing.T) {
	l := ixk3Learner(t, nil, nil, ixk3Verb("v", 1, ixk3Dim("x", 2)))
	m := l.Metrics()
	seed := []any{map[string]any{"verb": "v", "cell": []any{0.0}}}
	res, err := IntentElicit(l, func(map[string]any) float64 { return 1 },
		map[string]any{"epsRisk": m["residualRisk"], "epsBurden": m["burden"], "maxQuestions": 5.0, "seed": seed})
	if err != nil || res["seedQuestions"] != 0.0 || res["questions"] != 0.0 || res["stop"] != "converged" {
		t.Fatalf("%v %v", res, err)
	}
}
