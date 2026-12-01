package pca

import (
	"errors"
	"testing"
)

// NoFailFast skips the local dry run: an ungranted verb still reaches the handler.
func TestP4xMcpWithPCANoFailFastRunsDeniedVerb(t *testing.T) {
	ran := 0
	h := func(map[string]any, any) (map[string]any, error) { ran++; return map[string]any{"content": []any{}}, nil }
	w, err := McpWithPCA(m1xMcpAgent(t), McpGuardSpec{Verb: "files.write", Resource: "r", NoFailFast: true}, h)
	if err != nil {
		t.Fatal(err)
	}
	res, err := w(map[string]any{}, nil)
	if err != nil || ran != 1 || res["isError"] == true {
		t.Fatalf("got %v %v ran=%d", res, err, ran)
	}
}

// A handler error comes back as the error, with no result.
func TestP4xMcpWithPCAHandlerErrorPropagates(t *testing.T) {
	boom := errors.New("handler boom")
	h := func(map[string]any, any) (map[string]any, error) { return map[string]any{"content": []any{}}, boom }
	w, err := McpWithPCA(m1xMcpAgent(t), McpGuardSpec{Verb: "files.read", Resource: "r"}, h)
	if err != nil {
		t.Fatal(err)
	}
	res, err := w(map[string]any{}, nil)
	if !errors.Is(err, boom) || res != nil {
		t.Fatalf("got %v %v", res, err)
	}
}

// A result the recorder refuses is an error, not an unrecorded result.
func TestP4xMcpWithPCAUnrecordableResultFails(t *testing.T) {
	h := func(map[string]any, any) (map[string]any, error) {
		return map[string]any{"content": []any{map[string]any{"type": "text", "text": l2eBad}}}, nil
	}
	w, err := McpWithPCA(m1xMcpAgent(t), McpGuardSpec{Verb: "files.read", Resource: "r"}, h)
	if err != nil {
		t.Fatal(err)
	}
	res, err := w(map[string]any{}, nil)
	if err == nil || res != nil {
		t.Fatalf("got %v %v", res, err)
	}
}
