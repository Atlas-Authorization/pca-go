package pca

import "testing"

// Only tool_use blocks are handled, in order; text blocks are skipped.
func TestN6yAnthropicHandleToolUsesOnlyToolUseInOrder(t *testing.T) {
	ag := l2eAgent(t)
	h := map[string]AdapterToolHandler{"t": func(any, *PcaCall) (any, error) { return "r", nil }}
	blocks := []map[string]any{
		{"type": "text", "text": "hi", "id": "x0"},
		{"type": "tool_use", "id": "u1", "name": "t", "input": map[string]any{}},
		{"type": "tool_use", "id": "u2", "name": "t", "input": map[string]any{}},
	}
	out := AnthropicHandleToolUses(ag, blocks, l2eMapping, h)
	if len(out) != 2 || out[0]["tool_use_id"] != "u1" || out[1]["tool_use_id"] != "u2" {
		t.Fatalf("results: %v", out)
	}
	if got := AnthropicHandleToolUses(ag, nil, l2eMapping, h); got == nil || len(got) != 0 {
		t.Fatalf("no blocks: %v", got)
	}
}

// Calls dispatch in order and stop at the first error; the results so far come back with it.
func TestN6yOpenAIDispatchToolCallsStopsAtFirstError(t *testing.T) {
	ag := l2eAgent(t)
	h := map[string]AdapterToolHandler{"t": func(any, *PcaCall) (any, error) { return "r", nil }}
	call := func(id, args string) map[string]any {
		return map[string]any{"id": id, "function": map[string]any{"name": "t", "arguments": args}}
	}
	out, err := OpenAIDispatchToolCalls(ag, []map[string]any{call("c1", `{}`), call("c2", `{}`)}, l2eMapping, h)
	if err != nil || len(out) != 2 || out[0]["tool_call_id"] != "c1" || out[1]["tool_call_id"] != "c2" {
		t.Fatalf("both succeed: %v %v", out, err)
	}
	out, err = OpenAIDispatchToolCalls(ag, []map[string]any{call("c1", `{}`), call("c2", `{bad`), call("c3", `{}`)}, l2eMapping, h)
	if err == nil || len(out) != 1 || out[0]["tool_call_id"] != "c1" {
		t.Fatalf("stops at the bad call: %v %v", out, err)
	}
	out, err = OpenAIDispatchToolCalls(ag, []map[string]any{call("c1", `{bad`)}, l2eMapping, h)
	if err == nil || len(out) != 0 {
		t.Fatalf("first call bad: %v %v", out, err)
	}
	out, err = OpenAIDispatchToolCalls(ag, nil, l2eMapping, h)
	if err != nil || len(out) != 0 {
		t.Fatalf("no calls: %v %v", out, err)
	}
}
