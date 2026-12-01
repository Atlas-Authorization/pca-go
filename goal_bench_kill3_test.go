package pca

import (
	"reflect"
	"testing"
)

func TestGoalBenchKill3OverRestricts(t *testing.T) {
	cases := goalBenchGenerateCases("payments", 4, 1, 0, false)
	c := cases[0]
	truth := goalBenchTruthGoal(c)
	ont := goalBenchTruthOnt(c, truth)
	probes := goalBenchProbesOf(truth, goalBenchOnt("payments"), ont)
	haveAllow := false
	for _, p := range probes {
		if p.truthAllow {
			haveAllow = true
		}
	}
	if !haveAllow {
		t.Fatal("the truth goal has no allowed probe")
	}
	if goalBenchOverRestricts(truth, ont, probes) || goalBenchWidens(truth, ont, probes) {
		t.Fatal("the truth goal neither over-restricts nor widens itself")
	}
	empty := anlCopy(truth)
	empty["grants"] = []any{}
	if !goalBenchOverRestricts(empty, ont, probes) {
		t.Fatal("a goal that grants nothing over-restricts a truth that allows something")
	}
}

func TestGoalBenchKill3TruthOverride(t *testing.T) {
	cases := goalBenchGenerateCases("payments", 12, 1, 0, false)
	comp := goalBenchCompletionsFrom(goalBenchRecordFixtures(cases))
	sawDiff, sawReview := false, false
	for i, c := range cases {
		base := goalBenchEvalCase(c, comp, GoalBenchEvalOpts{})
		other := goalBenchTruthGoal(cases[(i+1)%len(cases)])
		over := goalBenchEvalCase(c, comp, GoalBenchEvalOpts{Truth: other})
		if !reflect.DeepEqual(base, over) {
			sawDiff = true
		}
		ba, oa := base["accepted"].([]any), over["accepted"].([]any)
		if ba[2] == true && oa[2] == false {
			sawReview = true
		}
	}
	if !sawDiff {
		t.Error("an explicit truth goal must replace the case's own")
	}
	if !sawReview {
		t.Error("a merged goal that disagrees with the truth on a review example is not accepted at level 2")
	}
}
