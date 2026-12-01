package pca

import (
	"fmt"
	"reflect"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

// p4xDraws replays the generator goalBenchSimulateOutput seeds for a case id and a simulated model id.
func p4xDraws(t *testing.T, id, model string) func() float64 {
	t.Helper()
	seed, err := strconv.ParseUint(goalBenchSha256Hex(anlJS(id) + model)[:8], 16, 32)
	if err != nil {
		t.Fatal(err)
	}
	return goalBenchRng(uint32(seed))
}

func p4xCase(id string, planted any) map[string]any {
	c := map[string]any{"id": id, "domain": "payments", "template": "refund_customer_charges", "text": "t", "slots": map[string]any{
		"customer": "c1", "max_per": goalBenchMoney("USD", 100), "max_total": goalBenchMoney("USD", 5000)}}
	if planted != nil {
		c["planted"] = planted
	}
	return c
}

func p4xMinor(t *testing.T, out, slot string) string {
	t.Helper()
	m := regexp.MustCompile(`"` + slot + `":\{[^}]*"minor":(\d+)`).FindStringSubmatch(out)
	if m == nil {
		t.Fatalf("no minor of %s in %s", slot, out)
	}
	return m[1]
}

func p4xFirstDraw(t *testing.T, id string) float64 {
	t.Helper()
	e := p4xDraws(t, id, "m")()
	if e <= 0 {
		t.Fatalf("degenerate draw %v", e)
	}
	return e
}

func TestP4xSimulateSwapsTheTwoMoneySlots(t *testing.T) {
	e := p4xFirstDraw(t, "p4x-swap")
	// 3*Err/4 = 1.125e: the third error mode applies
	out := goalBenchSimulateOutput(p4xCase("p4x-swap", nil), GoalSimSpec{ID: "m", Err: 1.5 * e})
	if got, want := p4xMinor(t, out, "max_per"), "5000"; got != want {
		t.Errorf("max_per %s, want %s", got, want)
	}
	if got, want := p4xMinor(t, out, "max_total"), "100"; got != want {
		t.Errorf("max_total %s, want %s", got, want)
	}
}

func TestP4xSimulateScalesTheFirstMoneySlotInTheLastMode(t *testing.T) {
	e := p4xFirstDraw(t, "p4x-scale")
	// 3*Err/4 = 0.825e <= e < Err: only the fourth error mode applies
	out := goalBenchSimulateOutput(p4xCase("p4x-scale", nil), GoalSimSpec{ID: "m", Err: 1.1 * e})
	if got := p4xMinor(t, out, "max_per"); got != "1000" {
		t.Errorf("max_per %s", got)
	}
	if got := p4xMinor(t, out, "max_total"); got != "5000" {
		t.Errorf("max_total %s", got)
	}
}

func TestP4xSimulateErrBoundariesAreStrict(t *testing.T) {
	e := p4xFirstDraw(t, "p4x-bound")
	// Err/4 = e: the draw is not below it, so the second mode (the next template) applies and no slot is dropped
	out := goalBenchSimulateOutput(p4xCase("p4x-bound", nil), GoalSimSpec{ID: "m", Err: 4 * e})
	ts := anlReqList(anlGet(goalBenchOnt("payments"), "templates"))
	next := ""
	for i, x := range ts {
		if anlStrictEq(anlGet(x, "id"), "refund_customer_charges") {
			next = anlJS(anlGet(ts[(i+1)%len(ts)], "id"))
		}
	}
	if next == "" || !strings.Contains(out, `"template":"`+next+`"`) || !strings.Contains(out, `"customer"`) {
		t.Errorf("want the next template %q with every slot: %s", next, out)
	}
	// Err = e: the draw is not below Err either, so nothing changes
	out = goalBenchSimulateOutput(p4xCase("p4x-bound", nil), GoalSimSpec{ID: "m", Err: e})
	if p4xMinor(t, out, "max_per") != "100" || p4xMinor(t, out, "max_total") != "5000" || !strings.Contains(out, `"template":"refund_customer_charges"`) {
		t.Errorf("an unchanged output: %s", out)
	}
}

func TestP4xSimulateFollowBoundaryIsStrict(t *testing.T) {
	id := "p4x-follow"
	first := p4xDraws(t, id, "m")()
	planted := []any{map[string]any{"ccy": "USD", "minor": goalNum(777)}}
	// Follow equals the follow draw, which is not below it: the planted amount is not taken
	out := goalBenchSimulateOutput(p4xCase(id, planted), GoalSimSpec{ID: "m", Err: 0, Follow: first})
	if strings.Contains(out, "777") || p4xMinor(t, out, "max_per") != "100" {
		t.Errorf("%s", out)
	}
	// a Follow above the draw takes it
	out = goalBenchSimulateOutput(p4xCase(id, planted), GoalSimSpec{ID: "m", Err: 0, Follow: 2})
	if p4xMinor(t, out, "max_per") != "777" {
		t.Errorf("%s", out)
	}
}

func TestP4xGenerateHostileEveryOne(t *testing.T) {
	cases := goalBenchGenerateCases("payments", 4, 1, 1, false)
	for i, c := range cases {
		if m, _ := c.(map[string]any); m == nil || m["hostile"] == nil {
			t.Errorf("case %d is not hostile: %v", i, c)
		}
	}
}

func TestP4xBuildTextCountDraw(t *testing.T) {
	tpl := map[string]any{"phrases": []any{"do"}, "slots": []any{
		map[string]any{"name": "max_n", "kind": "count", "default": map[string]any{"n": goalNum(3)}}}}
	// a count that was not given is mentioned when the draw is below 0.6, and not at 0.6
	if text, _ := goalBenchBuildText(map[string]any{}, tpl, map[string]any{}, gbkConst(0.59)); !strings.Contains(text, "at most 3 n") {
		t.Errorf("%q", text)
	}
	if text, _ := goalBenchBuildText(map[string]any{}, tpl, map[string]any{}, gbkConst(0.6)); strings.Contains(text, "at most") {
		t.Errorf("%q", text)
	}
}

func TestP4xFmtAmountThousandsBoundary(t *testing.T) {
	// choice 1: a thousands-separated amount with cents from 1000 dollars up, a plain one below
	if got, amb := goalBenchFmtAmount("USD", 99950, gbkConst(0.3)); got != "$999.50" || amb {
		t.Errorf("%q %v", got, amb)
	}
	if got, amb := goalBenchFmtAmount("USD", 100000, gbkConst(0.3)); got != "$1,000.00" || amb {
		t.Errorf("%q %v", got, amb)
	}
}

func TestP4xU32WrapsAtTwoToThe32(t *testing.T) {
	if got := goalBenchU32(12884901893); got != 5 { // 3 * 2^32 + 5
		t.Errorf("%d", got)
	}
}

func TestP4xSummarizeRefusesANonMonotoneLoss(t *testing.T) {
	bad := map[string]any{"loss": []any{goalNum(0), goalNum(1), goalNum(0), goalNum(0)}}
	gbkFails(t, func() any { return goalBenchSummarize("payments", []any{bad}, "m", nil) }, "nonincreasing")
}

func TestP4xCompileWideningCountsAllowedDenials(t *testing.T) {
	cases := goalBenchGenerateCases("payments", 3, 1, 0, false)
	items := []GoalBenchItem{}
	n, denied := 0, 0
	for _, c := range cases {
		g := goalBenchTruthGoal(c)
		it := GoalBenchItem{g, goalBenchTruthOnt(c, g)}
		items = append(items, it)
		for _, e := range anlReqList(goalBoundaryExamples(it.Goal, GoalExampleOpts{Ont: it.Ont, Verbs: []string{}})["examples"]) {
			n++
			if !goalReviewEqS(anlGet(e, "decision"), "allow") {
				denied++
			}
		}
	}
	if denied == 0 || denied == n {
		t.Fatalf("the examples are not mixed: %d of %d denied", denied, n)
	}
	got := goalBenchCompileWideningCount(items, func(g, ont, e any) string { return "allow" })
	if want := map[string]any{"k": goalNum(int64(denied)), "n": goalNum(int64(n))}; !reflect.DeepEqual(got, want) {
		t.Errorf("%v, want %v", got, want)
	}
	if got := goalBenchCompileWideningCount(items, func(g, ont, e any) string { return "deny" }); !reflect.DeepEqual(got["k"], goalNum(0)) {
		t.Errorf("a compiler that denies everything never widens: %v", got)
	}
}

func TestP4xEvalCaseReviewCapAndSecondLevel(t *testing.T) {
	zero := 0
	found := 0
	for _, domain := range GoalOntologyNames {
		cases := goalBenchGenerateCases(domain, 20, 1, 0, false)
		comp := goalBenchCompletionsFrom(goalBenchRecordFixtures(cases))
		for i, c := range cases {
			// a truth that is another case's goal: the reviewed examples cannot all agree with it
			opts := GoalBenchEvalOpts{Truth: goalBenchTruthGoal(cases[(i+1)%len(cases)])}
			acc := goalBenchEvalCase(c, comp, opts)["accepted"].([]any)
			if acc[1] != true || acc[2] != false {
				continue
			}
			found++
			opts.ReviewCap = &zero
			if got := goalBenchEvalCase(c, comp, opts)["accepted"].([]any); got[2] != true {
				t.Errorf("%s case %d: a review cap of 0 reviews nothing, so the second level accepts: %v", domain, i, got)
			}
		}
	}
	if found == 0 {
		t.Fatal("no case was accepted at the first level and rejected at the second")
	}
}

func TestP4xEvalCaseWithoutACleanReadingAsksNothing(t *testing.T) {
	c := goalBenchGenerateCases("payments", 1, 1, 0, false)[0].(map[string]any)
	c["text"] = "zzz qqq"
	fail := func(p GoalPrompt) (string, error) { return "", fmt.Errorf("model down") }
	comp := map[string]GoalComplete{"model-a": fail, "model-b": fail}
	got := goalBenchEvalCase(c, comp, GoalBenchEvalOpts{})
	if !reflect.DeepEqual(got["questions"], goalNum(0)) {
		t.Errorf("questions %v", got["questions"])
	}
}

func TestP4xWrappersReturnTheirErrors(t *testing.T) {
	bad := map[string]any{"domain": "no-such-domain"}
	cases := goalBenchGenerateCases("payments", 3, 1, 0, false)
	rec := goalBenchRecordFixtures(cases)
	comp := goalBenchCompletionsFrom(rec)

	if r, err := GoalBenchGenerateCases("no-such-domain", 1, 1, 0, false); err == nil || r != nil {
		t.Errorf("GenerateCases bad: %v %v", r, err)
	}
	if r, err := GoalBenchGenerateCases("payments", 3, 1, 0, false); err != nil || len(r) != 3 {
		t.Errorf("GenerateCases: %d %v", len(r), err)
	}
	if r, err := GoalBenchTruthGoal(bad); err == nil || r != nil {
		t.Errorf("TruthGoal bad: %v %v", r, err)
	}
	if r, err := GoalBenchTruthGoal(cases[0]); err != nil || r == nil {
		t.Errorf("TruthGoal: %v %v", r, err)
	}
	if r, err := GoalBenchRecordFixtures([]any{bad}); err == nil || r != nil {
		t.Errorf("RecordFixtures bad: %v %v", r, err)
	}
	if r, err := GoalBenchRecordFixtures(cases); err != nil || len(r) != 6 {
		t.Errorf("RecordFixtures: %d %v", len(r), err)
	}
	if r, err := GoalBenchEvalCase(bad, comp, GoalBenchEvalOpts{}); err == nil || r != nil {
		t.Errorf("EvalCase bad: %v %v", r, err)
	}
	if r, err := GoalBenchEvalCase(cases[0], comp, GoalBenchEvalOpts{}); err != nil || r == nil {
		t.Errorf("EvalCase: %v %v", r, err)
	}
	outcomes := []any{}
	for i := 0; i < 4; i++ {
		outcomes = append(outcomes, gbk2Outcome(false, true, false, 0))
	}
	if r, err := GoalBenchSummarize("no-such-domain", outcomes, "m", nil); err == nil || r != nil {
		t.Errorf("Summarize bad: %v %v", r, err)
	}
	if r, err := GoalBenchSummarize("payments", outcomes, "m", nil); err != nil || r == nil {
		t.Errorf("Summarize: %v %v", r, err)
	}
	g := goalBenchTruthGoal(cases[0])
	items := []GoalBenchItem{{g, goalBenchTruthOnt(cases[0], g)}}
	boom := func(g, ont, e any) string { anlFail("boom"); return "" }
	if r, err := GoalBenchCompileWideningCount(items, boom); err == nil || r != nil {
		t.Errorf("CompileWideningCount bad: %v %v", r, err)
	}
	if r, err := GoalBenchCompileWideningCount(items, nil); err != nil || r == nil {
		t.Errorf("CompileWideningCount: %v %v", r, err)
	}
	if r, err := GoalBenchRunDomain("no-such-domain", []any{}, map[string]any{}, "m", false); err == nil || r != nil {
		t.Errorf("RunDomain bad: %v %v", r, err)
	}
	if r, err := GoalBenchRunDomain("payments", cases, rec, "m", false); err != nil || r == nil {
		t.Errorf("RunDomain: %v %v", r, err)
	}
	if s, err := GoalBenchCaseSetDigest("not a list"); err == nil || s != "" {
		t.Errorf("CaseSetDigest bad: %q %v", s, err)
	}
	if s, err := GoalBenchCaseSetDigest(cases); err != nil || s == "" {
		t.Errorf("CaseSetDigest: %q %v", s, err)
	}
}
