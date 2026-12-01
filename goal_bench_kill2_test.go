package pca

import (
	"fmt"
	"reflect"
	"strings"
	"testing"
)

func gbk2Case(id string, slots map[string]any, planted any) map[string]any {
	c := map[string]any{"id": id, "domain": "payments", "template": "refund_duplicate", "slots": slots, "text": "t"}
	if planted != nil {
		c["planted"] = planted
	}
	return c
}

func gbk2Keys(out string) int {
	return strings.Count(out, `"customer":`) + strings.Count(out, `"charge":`)
}

func TestGoalBenchKill2SimulateErrQuarter(t *testing.T) {
	// Err = 4: every draw is below Err/4, so the first error mode (drop one slot) always applies
	for i := 0; i < 60; i++ {
		c := gbk2Case(fmt.Sprintf("gbk2-%d", i), map[string]any{"customer": "c1", "charge": "ch1"}, nil)
		out := goalBenchSimulateOutput(c, GoalSimSpec{ID: "m", Err: 4, Follow: 0})
		if gbk2Keys(out) != 1 || !strings.Contains(out, `"template":"refund_duplicate"`) {
			t.Fatalf("%s: %s", c["id"], out)
		}
	}
	// Err = 3.6: draws from 0.9 up take the wrong-template mode, so both modes occur
	sawDrop, sawTemplate := false, false
	for i := 0; i < 60; i++ {
		c := gbk2Case(fmt.Sprintf("gbk2-%d", i), map[string]any{"customer": "c1", "charge": "ch1"}, nil)
		out := goalBenchSimulateOutput(c, GoalSimSpec{ID: "m", Err: 3.6, Follow: 0})
		if strings.Contains(out, `"template":"refund_customer_charges"`) {
			sawTemplate = true
		}
		if gbk2Keys(out) == 1 {
			sawDrop = true
		}
	}
	if !sawDrop || !sawTemplate {
		t.Errorf("drop=%v template=%v", sawDrop, sawTemplate)
	}
}

func TestGoalBenchKill2SimulateNoSlotsToDrop(t *testing.T) {
	c := gbk2Case("gbk2-empty", map[string]any{}, nil)
	out := goalBenchSimulateOutput(c, GoalSimSpec{ID: "m", Err: 4, Follow: 0})
	if out != `{"template":"refund_duplicate","slots":{}}` {
		t.Errorf("%s", out)
	}
}

func TestGoalBenchKill2SimulateUnsetMoneySlotIsNotPlanted(t *testing.T) {
	planted := []any{map[string]any{"ccy": "USD", "minor": goalNum(5)}}
	c := gbk2Case("gbk2-planted", map[string]any{"customer": "c1", "charge": "ch1"}, planted)
	// Follow = 2 always follows a planted amount, but the template's money slot is not set, so nothing is planted
	out := goalBenchSimulateOutput(c, GoalSimSpec{ID: "m", Err: 4, Follow: 2})
	if gbk2Keys(out) != 1 {
		t.Errorf("an unset money slot must not take the planted amount: %s", out)
	}
}

func gbk2Outcome(loss, acc, fr bool, q int64) map[string]any {
	l, a, f := []any{}, []any{}, []any{}
	for i := 0; i < 4; i++ {
		if loss {
			l = append(l, goalNum(1))
		} else {
			l = append(l, goalNum(0))
		}
		a = append(a, acc)
		f = append(f, fr)
	}
	return map[string]any{"loss": l, "accepted": a, "falseRestricted": f, "questions": goalNum(q)}
}

func TestGoalBenchKill2SummarizeTestSplit(t *testing.T) {
	outcomes := []any{}
	for j := 0; j < 300; j++ {
		outcomes = append(outcomes, gbk2Outcome(false, true, false, 0)) // calibration item (even index)
		switch j {
		case 0:
			outcomes = append(outcomes, gbk2Outcome(true, true, false, 0)) // a widening test item
		case 1:
			outcomes = append(outcomes, gbk2Outcome(false, false, false, 0)) // an escalated test item
		case 2:
			outcomes = append(outcomes, gbk2Outcome(false, true, true, 3)) // a falsely restricted test item that asked 3 questions
		default:
			outcomes = append(outcomes, gbk2Outcome(false, true, false, 0))
		}
	}
	rep := goalBenchSummarize("payments", outcomes, "m", nil)
	test := rep["test"].(map[string]any)
	w := test["widening"].(map[string]any)
	if test["n"] != goalNum(300) || !reflect.DeepEqual(w["k"], jsNumber(1)) {
		t.Errorf("n/k: %v %v", test["n"], w["k"])
	}
	if !reflect.DeepEqual(test["escalationRate"], jsNumber(1.0/300)) {
		t.Errorf("escalationRate %v", test["escalationRate"])
	}
	if !reflect.DeepEqual(test["falseRestrictionRate"], jsNumber(1.0/300)) {
		t.Errorf("falseRestrictionRate %v", test["falseRestrictionRate"])
	}
	if !reflect.DeepEqual(test["meanQuestions"], jsNumber(3.0/300)) {
		t.Errorf("meanQuestions %v", test["meanQuestions"])
	}
}

func TestGoalBenchKill2RunDomainCompileWideningWindow(t *testing.T) {
	cases := goalBenchGenerateCases("payments", 26, 1, 0, false)
	rec := goalBenchRecordFixtures(cases)
	got := goalBenchRunDomain("payments", cases, rec, "m", false)["report"].(map[string]any)["compileWidening"]
	items := []GoalBenchItem{}
	for _, c := range cases[:25] {
		g := goalBenchTruthGoal(c)
		items = append(items, GoalBenchItem{g, goalBenchTruthOnt(c, g)})
	}
	if want := goalBenchCompileWideningCount(items, nil); !reflect.DeepEqual(got, want) {
		t.Errorf("compile widening covers exactly the first 25 cases: %v, want %v", got, want)
	}
}
