package pca

import "testing"

// predicates, tool_schema and max_spend are for the agent-native evaluator only: the stock envelope evaluator refuses them even
// when the agent-native one would accept the same caveat.
func TestP8xEnvelopeEvaluatorRefusesAgentNativeCaveats(t *testing.T) {
	cv := map[string]any{"type": CaveatMaxSpend, "usd": 5.0}
	ctx := map[string]any{"now": 1.0, "action": map[string]any{"action": map[string]any{"params": map[string]any{"amount": 1.0}}}}
	if !AgentNativeCaveatEvaluator(cv, ctx) {
		t.Fatal("precondition: the agent-native evaluator accepts this spend")
	}
	if EnvelopeCaveatEvaluator(cv, ctx) {
		t.Fatal("the envelope evaluator must refuse max_spend")
	}
}
