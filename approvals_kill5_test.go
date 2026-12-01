package pca

import "testing"

func TestP1xApprovalJSStringOtherValues(t *testing.T) {
	// a number is JavaScript's String(n), not Go's formatting
	if got := approvalJSString(1e-7); got != "1e-7" {
		t.Fatalf("1e-7: %q", got)
	}
	// a value that is not a number falls back to its default formatting, never to "0"
	if got := approvalJSString([]string{"a"}); got != "[a]" {
		t.Fatalf("non-number: %q", got)
	}
	if got := approvalJSString(true); got != "true" {
		t.Fatalf("true: %q", got)
	}
}

func TestP1xApprovalFormatLimitRoundsMinutesHalfUp(t *testing.T) {
	// 90 s is 1.5 minutes and rounds up to 2
	if got := approvalFormatLimit(ParsedLimit{Amount: 5, Unit: "usd", PeriodMs: 90_000}); got != "$5/2m" {
		t.Fatalf("got %q", got)
	}
}

func TestP1xApprovalSummarizeParamsEmptyAmountFieldIsNoField(t *testing.T) {
	got := approvalSummarizeParams(map[string]any{"": float64(1), "a": float64(2)}, "")
	if got != "=1, a=2" {
		t.Fatalf("got %q", got)
	}
	if got := approvalSummarizeParams(map[string]any{"a": float64(2), "b": float64(3)}, "b"); got != "b=3" {
		t.Fatalf("an amount field present is the whole summary: %q", got)
	}
}

func TestP1xApprovalRiskSmallKappaAndUnknownVerb(t *testing.T) {
	agent := &FacadeAgent{Policy: &CompiledPolicy{
		BudgetModel: "dollars",
		RiskPolicy:  map[string]any{"kappa": jsNumber(1)},
		Actions:     []CatalogAction{{Verb: "pay", AmountField: "amt", BlastRadius: 0.3}},
	}}
	if got := approvalRisk(agent, "pay", map[string]any{"amt": 0.5}); got != 0.5 {
		t.Fatalf("kappa 1 is a valid scale: %v", got)
	}
	if got := approvalRisk(agent, "unknown", map[string]any{}); got != 0.8 {
		t.Fatalf("a verb with no action spec carries the default risk: %v", got)
	}
}

func TestP1xPendingRequestsNeedsBothTheKindAndTheRequest(t *testing.T) {
	reqs := PendingRequests([]Review{{Kind: "auto", Request: &StepUpRequest{ID: "x"}}, {Kind: "step_up"}})
	if len(reqs) != 0 {
		t.Fatalf("got %v", reqs)
	}
}

func TestP1xRecordDecisionWithoutATimeUsesTheClock(t *testing.T) {
	if d := RecordDecision(StepUpRequest{ID: "r"}, "approve", "ops", nil); d.At <= 0 {
		t.Fatalf("At = %d", d.At)
	}
}

func TestP1xTimeBoxRequiresAHolderKey(t *testing.T) {
	c, err := TimeBox(map[string]any{}, nil, 1000, nil)
	if err == nil || c != nil || err.Error() != "timeBox: a holder key is required" {
		t.Fatalf("%v %v", c, err)
	}
}
