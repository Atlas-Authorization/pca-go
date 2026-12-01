package pca

import (
	"bytes"
	"testing"
)

// The unsharded limit is 4096 defs: the literal, not whatever the constant holds.
func TestN4xPackLimitIsTheLiteral4096(t *testing.T) {
	const limit = "defs must be a list within the unsharded limit"
	at := ActionPackConsistencyError(map[string]any{"kind": actionPackKind, "v": jsNumber(1), "defs": make([]any, 4096)}, coreRegistry)
	if at == limit || at == "" {
		t.Fatalf("4096 defs are within the limit: %q", at)
	}
	over := ActionPackConsistencyError(map[string]any{"kind": actionPackKind, "v": jsNumber(1), "defs": make([]any, 4097)}, coreRegistry)
	if over != limit {
		t.Fatalf("4097 defs are over it: %q", over)
	}
}

// Keys of other kids are skipped: the signer's own key is found among them, and without it the kid is unknown.
func TestN4xVerifyPackFindsTheKeyByKid(t *testing.T) {
	pack := l4Pack(t)
	seed1, seed2 := bytes.Repeat([]byte{1}, 32), bytes.Repeat([]byte{2}, 32)
	signed, err := ActionSignPack(pack, "k1", seed1, coreRegistry)
	if err != nil {
		t.Fatal(err)
	}
	k1, err := ActionPackKeyOf("k1", seed1)
	if err != nil {
		t.Fatal(err)
	}
	other, err := ActionPackKeyOf("zz", seed2)
	if err != nil {
		t.Fatal(err)
	}
	if r := ActionBuildVerifyPack(signed, []any{other, k1}, coreRegistry); r["ok"] != true {
		t.Fatalf("the key with the signer's kid verifies: %v", r)
	}
	if r := ActionBuildVerifyPack(signed, []any{other}, coreRegistry); r["ok"] != false || r["reason"] != "no registry key with kid 'k1'" {
		t.Fatalf("no key with the kid: %v", r)
	}
}

// A null mcp binding names no tool, so the build lists none.
func TestN4xBuildSkipsANullMcpBinding(t *testing.T) {
	d := l4Def()
	d["bindings"] = map[string]any{"mcp": map[string]any(nil)}
	out, err := ActionBuildArtifacts([]any{d}, map[string]any{}, coreRegistry, nil)
	if err != nil {
		t.Fatal(err)
	}
	mcp, _ := out["mcp"].(map[string]any)
	tools, _ := mcp["tools"].(map[string]any)
	if tools == nil || len(tools) != 0 {
		t.Fatalf("tools: %v", mcp["tools"])
	}
}
