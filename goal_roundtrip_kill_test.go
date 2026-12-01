package pca

import "testing"

type goalRtKillPanicExplainer struct{}

func (goalRtKillPanicExplainer) Explain([]string) (string, error) { panic("explainer blew up") }

func goalRtKillOntology() map[string]any {
	return map[string]any{"types": []any{}, "verbs": []any{}}
}

func TestGoalRoundtripKillCardRoundTripsReportsTrue(t *testing.T) {
	ok, err := GoalCardRoundTrips(goalCardKillGoal(jnum(0), []any{}))
	if err != nil || !ok {
		t.Fatalf("an empty goal survives the card tape: %v %v", ok, err)
	}
}

func TestGoalRoundtripKillMutateReturnsTheMutant(t *testing.T) {
	g := goalCardKillGoal(jnum(0), []any{})
	g["prohibits"] = []any{map[string]any{"pid": "a"}, map[string]any{"pid": "b"}}
	m, err := GoalMutateGoal(g, "drop_prohibit", goalRtKillOntology())
	if err != nil || m == nil {
		t.Fatalf("a goal with prohibits has something to drop: %v %v", m, err)
	}
	if l := m["prohibits"].([]any); len(l) != 1 {
		t.Fatalf("the last prohibit is dropped: %v", l)
	}
	if l := g["prohibits"].([]any); len(l) != 2 {
		t.Fatal("the input goal is not mutated")
	}
}

func TestGoalRoundtripKillMeasureDetectionListsEveryKind(t *testing.T) {
	cases := []any{map[string]any{"goal": goalCardKillGoal(jnum(0), []any{}), "text": "nothing"}}
	out, err := GoalMeasureDetection(cases, goalRtKillOntology(), GoalDeterministicExplainer, GoalLexicalComparator(goalRtKillOntology()))
	if err != nil || len(out) != len(goalMutationKinds) {
		t.Fatalf("one row per mutation kind: %v %v", out, err)
	}
	for i, k := range goalMutationKinds {
		if out[i].(map[string]any)["kind"] != k {
			t.Fatalf("row %d: %v", i, out[i])
		}
	}
}

func TestGoalRoundtripKillAThrowingExplainerEscalates(t *testing.T) {
	g := goalCardKillGoal(jnum(0), []any{})
	if got := GoalRoundTrip(g, "t", goalRtKillPanicExplainer{}, GoalLexicalComparator(goalRtKillOntology())); got != "escalate" {
		t.Fatalf("got %q", got)
	}
}

func TestGoalRoundtripKillLexicalComparesMinorUnits(t *testing.T) {
	cm := goalLexical{goalRtKillOntology()}
	res, err := cm.Equivalent("refund up to $5", "refund up to 500 USD minor units")
	if err != nil || res["equivalent"] != true {
		t.Fatalf("the stated amount matches: %v %v", res, err)
	}
	res, err = cm.Equivalent("refund up to $5", "refund up to 900 USD minor units")
	if err != nil || res["equivalent"] != false || res["reason"] != "amount USD 900 not stated by the principal" {
		t.Fatalf("an unstated amount is flagged by value: %v %v", res, err)
	}
}
