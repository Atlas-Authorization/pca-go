package pca

import (
	"bytes"
	"strings"
	"testing"
)

func l4Def() map[string]any {
	return map[string]any{"v": 1, "kind": "pca-action-def", "verb": "a.b", "title": "t", "effects": []any{"read"},
		"resource": map[string]any{"type": "rt", "id": "*", "scope": "one"}, "params": map[string]any{},
		"review": map[string]any{"state": "unreviewed"}}
}

func l4Pack(t *testing.T) map[string]any {
	t.Helper()
	d := l4Def()
	dg, err := defDigest(d)
	if err != nil {
		t.Fatal(err)
	}
	root, err := packRoot([]string{dg})
	if err != nil {
		t.Fatal(err)
	}
	td, err := traitsDigest(coreRegistry)
	if err != nil {
		t.Fatal(err)
	}
	return map[string]any{"v": jsNumber(1), "kind": actionPackKind, "defs": []any{d}, "root": root, "traits_digest": td}
}

func TestL4BuildRefusesARepeatedVerbByName(t *testing.T) {
	_, err := ActionBuildArtifacts([]any{l4Def(), l4Def()}, map[string]any{}, coreRegistry, nil)
	if err == nil || err.Error() != "verb 'a.b' appears twice" {
		t.Fatalf("got %v", err)
	}
}

func TestL4PackLimitIsInclusive(t *testing.T) {
	got := ActionPackConsistencyError(map[string]any{"kind": actionPackKind, "v": jsNumber(1), "defs": make([]any, maxInlinePackDefs)}, coreRegistry)
	if got == "" || got == "defs must be a list within the unsharded limit" {
		t.Fatalf("4096 defs are within the limit, so the first def is judged: %q", got)
	}
	got = ActionPackConsistencyError(map[string]any{"kind": actionPackKind, "v": jsNumber(1), "defs": make([]any, maxInlinePackDefs+1)}, coreRegistry)
	if got != "defs must be a list within the unsharded limit" {
		t.Fatalf("got %q", got)
	}
}

func TestL4VerifyPackUsesTheFirstKeyOfAKid(t *testing.T) {
	pack := l4Pack(t)
	if bad := ActionPackConsistencyError(pack, coreRegistry); bad != "" {
		t.Fatalf("fixture pack: %s", bad)
	}
	seed1, seed2 := bytes.Repeat([]byte{1}, 32), bytes.Repeat([]byte{2}, 32)
	signed, err := ActionSignPack(pack, "k1", seed1, coreRegistry)
	if err != nil {
		t.Fatal(err)
	}
	k1, err := ActionPackKeyOf("k1", seed1)
	if err != nil {
		t.Fatal(err)
	}
	k2, err := ActionPackKeyOf("k1", seed2)
	if err != nil {
		t.Fatal(err)
	}
	if r := ActionBuildVerifyPack(signed, []any{k1, k2}, coreRegistry); r["ok"] != true {
		t.Fatalf("the first key of the kid verifies: %v", r)
	}
	if r := ActionBuildVerifyPack(signed, []any{k2, k1}, coreRegistry); r["ok"] != false || !strings.Contains(r["reason"].(string), "signature invalid") {
		t.Fatalf("the first key of the kid is the only one tried: %v", r)
	}
}
