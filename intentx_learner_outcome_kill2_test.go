package pca

import "testing"

func TestN5xVerifyOutcomeUnknownVerbIsRefused(t *testing.T) {
	l := &IntentLearner{omega: map[string]any{"verbs": []any{}}}
	r, err := IntentVerifyOutcome(l, map[string]any{"verb": "x"}, nil, nil)
	if err == nil || r != nil || err.Error() != "verifyOutcome: no verb x in Ω" {
		t.Fatalf("got %v %v", r, err)
	}
}

func TestN5xResidualRiskMCFailureReturnsZeroAndError(t *testing.T) {
	l := &IntentLearner{omega: map[string]any{"verbs": []any{}}}
	v, err := IntentEstimateResidualRiskMC(l, 5, 7)
	if err == nil || v != 0 {
		t.Fatalf("got %v %v", v, err)
	}
}
