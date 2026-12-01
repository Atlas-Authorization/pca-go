package pca

import (
	"context"
	"testing"
)

func n4xAgent(t *testing.T) *FacadeAgent {
	ag, err := CreateAgent(AgentOptions{Principal: mustKey(t), Goal: "g", Permissions: map[string][]string{"files": {"read"}}, Aud: "rs"})
	if err != nil {
		t.Fatal(err)
	}
	return ag
}

// An allowed call with no OnProof hook runs the tool.
func TestN4xGuardedToolNoOnProof(t *testing.T) {
	inner := &fakeRefundTool{}
	tool, err := GuardedTool(n4xAgent(t), GuardToolSpec{Verb: "files.read", Resource: "doc:1"}, inner)
	if err != nil {
		t.Fatal(err)
	}
	out, err := tool.Call(context.Background(), map[string]any{})
	if err != nil || inner.ran == nil || out == nil {
		t.Fatalf("got %v %v ran=%v", out, err, inner.ran)
	}
}

// A request the provenance recorder cannot hash (a lone surrogate) stops the engine before fn runs.
func TestN4xGuardedEngineRecordInputError(t *testing.T) {
	ran := false
	chat := GuardedEngine(n4xAgent(t), func(any) (any, error) { ran = true; return "ok", nil })
	if _, err := chat("\xed\xa0\xbd"); err == nil || ran {
		t.Fatalf("err=%v ran=%v", err, ran)
	}
}
