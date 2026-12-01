package pca

import "testing"

func TestMcpWithPCAResourceFnIsCalled(t *testing.T) {
	ag, err := CreateAgent(AgentOptions{Principal: mustKey(t), Goal: "g", Permissions: map[string][]string{"files": {"read"}}, Aud: "rs-test", Now: 1})
	if err != nil {
		t.Fatal(err)
	}
	var seen map[string]any
	w, err := McpWithPCA(ag, McpGuardSpec{
		Verb:       "files.read",
		Resource:   "static",
		ResourceFn: func(args map[string]any) string { seen = args; return "from-fn" },
	}, func(map[string]any, any) (map[string]any, error) { return map[string]any{"content": []any{}}, nil })
	if err != nil {
		t.Fatal(err)
	}
	args := map[string]any{"path": "p"}
	_, _ = w(args, nil)
	if seen == nil || seen["path"] != "p" {
		t.Fatalf("the resource function must be called with the call's arguments: %v", seen)
	}
}
