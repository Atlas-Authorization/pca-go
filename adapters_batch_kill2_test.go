package pca

import "testing"

// With an agent each turn records its new messages before the model call; with no agent the call just runs.
func TestP4xWithPCAMessagesRecordsOnlyWithAnAgent(t *testing.T) {
	ag := l2eAgent(t)
	if ag.Provenance == nil {
		t.Fatal("precondition: the example agent records provenance")
	}
	calls := 0
	wrapped := WithPCAMessages(ag, func(p map[string]any) int { calls++; return calls })
	if got := wrapped(map[string]any{"messages": []any{l2eUser("hello")}}); got != 1 {
		t.Fatalf("the wrapped call's result is returned: %d", got)
	}
	if n := l2eCount(ag.Provenance, "principal"); n != 1 {
		t.Fatalf("the user message must be recorded: %d principal receipts", n)
	}
	bare := WithPCACompletions[int](nil, func(p map[string]any) int { return 7 })
	if got := bare(map[string]any{"messages": []any{l2eUser("hello")}}); got != 7 {
		t.Fatalf("no agent: %d", got)
	}
}
