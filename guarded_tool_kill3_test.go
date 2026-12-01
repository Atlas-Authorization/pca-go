package pca

import (
	"context"
	"errors"
	"math"
	"testing"
)

type p8xErrTool struct{ calls int }

func (p *p8xErrTool) Metadata() ToolMetadata {
	return ToolMetadata{Name: "boom", Description: "always fails", Parameters: map[string]any{"type": "object"}}
}

func (p *p8xErrTool) Call(_ context.Context, _ map[string]any) (any, error) {
	p.calls++
	return map[string]any{"ok": true}, errors.New("tool exploded")
}

// An act that cannot be built (arguments that cannot be canonicalised) is an error and the tool never runs.
func TestP8xGuardedToolActErrorStopsTheCall(t *testing.T) {
	inner := &p8xErrTool{}
	tool, err := GuardedTool(n4xAgent(t), GuardToolSpec{Verb: "files.read", Resource: "doc:1"}, inner)
	if err != nil {
		t.Fatal(err)
	}
	out, err := tool.Call(context.Background(), map[string]any{"x": math.NaN()})
	if err == nil || out != nil || inner.calls != 0 {
		t.Fatalf("out=%v err=%v calls=%d", out, err, inner.calls)
	}
}

// The wrapped tool's own error is returned as is, with no result.
func TestP8xGuardedToolPropagatesToolError(t *testing.T) {
	inner := &p8xErrTool{}
	tool, err := GuardedTool(n4xAgent(t), GuardToolSpec{Verb: "files.read", Resource: "doc:1"}, inner)
	if err != nil {
		t.Fatal(err)
	}
	out, err := tool.Call(context.Background(), map[string]any{})
	if err == nil || err.Error() != "tool exploded" || out != nil || inner.calls != 1 {
		t.Fatalf("out=%v err=%v calls=%d", out, err, inner.calls)
	}
}

// A chat history the recorder cannot hash stops the engine before fn runs.
func TestP8xGuardedEngineChatHistoryRecordError(t *testing.T) {
	ran := false
	chat := GuardedEngine(n4xAgent(t), func(any) (any, error) { ran = true; return "ok", nil })
	out, err := chat(map[string]any{"chatHistory": []any{map[string]any{"role": "user", "content": "\xed\xa0\xbd"}}})
	if err == nil || out != nil || ran {
		t.Fatalf("out=%v err=%v ran=%v", out, err, ran)
	}
}

// A call without a chat history leaves the recorder's per-conversation progress alone: a later call that repeats the
// conversation records only the new messages.
func TestP8xGuardedEngineWithoutHistoryKeepsProgress(t *testing.T) {
	ag := n4xAgent(t)
	chat := GuardedEngine(ag, func(any) (any, error) { return "ok", nil })
	msg := func(s string) any { return map[string]any{"role": "user", "content": s} }
	if _, err := chat(map[string]any{"chatHistory": []any{msg("a"), msg("b")}}); err != nil {
		t.Fatal(err)
	}
	if n := len(ag.Provenance.Receipts()); n != 2 {
		t.Fatalf("precondition: %d receipts", n)
	}
	if _, err := chat(map[string]any{"messages": []any{msg("a"), msg("b"), msg("c")}}); err != nil {
		t.Fatal(err)
	}
	if n := len(ag.Provenance.Receipts()); n != 3 {
		t.Fatalf("only the new message is recorded: %d receipts", n)
	}
}
