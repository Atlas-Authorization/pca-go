package pca

import (
	"strings"
	"testing"
)

func m1xMcpAgent(t *testing.T) *FacadeAgent {
	t.Helper()
	ag, err := CreateAgent(AgentOptions{Principal: mustKey(t), Goal: "g", Permissions: map[string][]string{"files": {"read"}}, Aud: "rs-test", Now: 1})
	if err != nil {
		t.Fatal(err)
	}
	return ag
}

func TestM1xMcpWithPCARequiresAVerb(t *testing.T) {
	h := func(map[string]any, any) (map[string]any, error) { return map[string]any{"content": []any{}}, nil }
	w, err := McpWithPCA(m1xMcpAgent(t), McpGuardSpec{Resource: "r"}, h)
	if w != nil || err == nil || err.Error() != "McpWithPCA: verb is required" {
		t.Fatalf("got %v %v", w != nil, err)
	}
}

func TestM1xMcpWithPCAResourceFnWinsInTheDenial(t *testing.T) {
	h := func(map[string]any, any) (map[string]any, error) { return map[string]any{"content": []any{}}, nil }
	w, err := McpWithPCA(m1xMcpAgent(t), McpGuardSpec{Verb: "files.write", Resource: "static", ResourceFn: func(map[string]any) string { return "from-fn" }}, h)
	if err != nil {
		t.Fatal(err)
	}
	res, err := w(map[string]any{}, nil)
	if err != nil || res["isError"] != true {
		t.Fatalf("an ungranted verb must be denied in-band: %v %v", res, err)
	}
	text, _ := res["content"].([]any)[0].(map[string]any)["text"].(string)
	if !strings.Contains(text, " on from-fn: ") {
		t.Fatalf("denial text %q", text)
	}
}

func TestM1xMcpWithPCAAgentErrorIsReturnedAndHandlerSkipped(t *testing.T) {
	ran := 0
	h := func(map[string]any, any) (map[string]any, error) { ran++; return map[string]any{"content": []any{}}, nil }
	w, err := McpWithPCA(m1xMcpAgent(t), McpGuardSpec{Verb: "files.read", Resource: "r"}, h)
	if err != nil {
		t.Fatal(err)
	}
	res, err := w(map[string]any{"bad": make(chan int)}, nil)
	if err == nil || res != nil || ran != 0 {
		t.Fatalf("an unhashable argument must fail the call: %v %v ran=%d", res, err, ran)
	}
}

func TestM1xMcpWithPCAOnProofIsOptionalAndCalled(t *testing.T) {
	ran := 0
	h := func(map[string]any, any) (map[string]any, error) { ran++; return map[string]any{"content": []any{}}, nil }
	w, err := McpWithPCA(m1xMcpAgent(t), McpGuardSpec{Verb: "files.read", Resource: "r"}, h)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w(map[string]any{}, nil); err != nil || ran != 1 {
		t.Fatalf("an allowed call without OnProof runs the handler: %v ran=%d", err, ran)
	}
	var got *PcaCall
	var gotArgs map[string]any
	w, err = McpWithPCA(m1xMcpAgent(t), McpGuardSpec{Verb: "files.read", Resource: "r", OnProof: func(c *PcaCall, a map[string]any) { got, gotArgs = c, a }}, h)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w(map[string]any{"k": "v"}, nil); err != nil || ran != 2 {
		t.Fatalf("allowed call: %v ran=%d", err, ran)
	}
	if got == nil || got.Encoded == "" || gotArgs["k"] != "v" {
		t.Fatalf("OnProof must receive the proof and the arguments: %v %v", got, gotArgs)
	}
}
