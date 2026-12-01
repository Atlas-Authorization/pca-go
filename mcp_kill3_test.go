package pca

import "testing"

// a null entry in the draft's verbs list is a refusal (checked before any verb is matched), not a skipped slot
func TestN5vMcpApplyDecisionsNullVerbEntry(t *testing.T) {
	draft := map[string]any{"verbs": []any{nil, map[string]any{"verb": "a", "reversibility": "irreversible"}}}
	out, err := McpApplySchemaDecisions(draft, map[string]any{"verbs": map[string]any{"a": map[string]any{"reversibility": "reversible"}}})
	if err == nil || err.Error() != "applySchemaDecisions: a verb entry must not be null" || out != nil {
		t.Fatalf("got %v %v", out, err)
	}
}
