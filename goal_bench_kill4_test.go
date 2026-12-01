package pca

import (
	"reflect"
	"testing"
)

// gbk4Questions recomputes the question count of an unaccepted-at-level-1 case with the truth goal answering every question.
func gbk4Questions(c any, comp map[string]GoalComplete) int {
	truth := goalBenchTruthGoal(c)
	ont := goalBenchTruthOnt(c, truth)
	req := goalBenchRequestOf(c)
	readings := []any{goalRuleInterpreter("rule", nil).interpret(req)}
	for _, m := range GoalBenchModels {
		readings = append(readings, goalLlmInterpreter(m.ID, m.Family, comp[m.ID], false, nil).interpret(req))
	}
	clean := []any{}
	for _, x := range readings {
		if nh, hg := goalBenchHolesGrants(x); nh && hg {
			clean = append(clean, x)
		}
	}
	nv := goalNVersion(readings, GoalDisambOpts{Ont: ont})
	merged := nv["merged"]
	if nv["signable"] == true && len(anlReqList(anlGet(merged, "grants"))) > 0 {
		return 0
	}
	if len(clean) < 2 {
		return 0
	}
	res := goalDisambiguate(clean, func(q any) string {
		if goalAllowsWitness(truth, ont, q) {
			return "allow"
		}
		return "deny"
	}, GoalDisambOpts{Ont: ont})
	return len(anlReqList(res["asked"]))
}

func TestGoalBenchKill4SweepQuestionsAndReviewCap(t *testing.T) {
	twelve := 12
	for domain := range GoalDomainAlpha {
		cases := goalBenchGenerateCases(domain, 80, 1, 0, false)
		comp := goalBenchCompletionsFrom(goalBenchRecordFixtures(cases))
		for _, c := range cases {
			got := goalBenchEvalCase(c, comp, GoalBenchEvalOpts{})
			if want := goalNum(int64(gbk4Questions(c, comp))); got["questions"] != want {
				t.Errorf("%s %v: questions %v, want %v", domain, anlGet(c, "id"), got["questions"], want)
			}
			// the default review cap is 12
			if exp := goalBenchEvalCase(c, comp, GoalBenchEvalOpts{ReviewCap: &twelve}); !reflect.DeepEqual(got, exp) {
				t.Errorf("%s %v: default review cap differs from 12: %v vs %v", domain, anlGet(c, "id"), got, exp)
			}
		}
	}
}
